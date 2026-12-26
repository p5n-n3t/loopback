"""Ingress management: Tailscale Serve/Funnel, Cloudflare Tunnel and ngrok.

Exposure model (stated explicitly, never softened):

* Tailscale ``serve``  -> exposure ``tailnet`` (private, governed by tailnet ACLs).
* Tailscale ``funnel`` -> exposure ``public`` (anyone on the internet).
* ngrok                -> exposure ``public`` with a fixed account hostname.
* Cloudflare Tunnel    -> exposure ``public`` unless ``access_policy`` is
  ``cloudflare-access`` (then ``access-protected``). A tunnel is never private.

Loopback only touches the Serve/Funnel handler for its own HTTPS port (never
``serve reset`` / ``funnel reset``) and manages a single detached
``cloudflared`` process via ``cfg_dir/cloudflared.pid`` and
``cfg_dir/cloudflared.log``. Tunnel tokens are passed with ``--token-file`` so
they never appear in process listings, and no credential is ever returned.

No side effects at import time.
"""
from __future__ import annotations

import copy
import datetime as _dt
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path
from ngrok_provider import NgrokMixin, process_identity
from typing import Any

from optional_tools import find_cloudflared

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
TUNNEL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
FQDN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.I)
CLOUDFLARE_ID = re.compile(r"[0-9a-f]{32}")
CLOUDFLARE_PROBE_PATH = "/healthz/cloudflare"
ACCESS_POLICIES = ("oauth", "cloudflare-access", "both")
TAILSCALE_PORTS = (443, 8443, 10000)
LOG_MAX_BYTES = 5 * 1024 * 1024

CLOUDFLARE_NETS = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32",
)]
TAILSCALE_NETS = [ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48")]

_SECRETISH = [
    (re.compile(r"(?i)(token|secret|password|credential|authorization)([\"'=:\s]+)([^\s\"',]{8,})"), r"\1\2[redacted]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(\.[A-Za-z0-9_-]+)?"), "[redacted-jwt]"),
    (re.compile(r"\b([0-9a-f]{8})-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), r"\1-…"),
    (re.compile(r"(?<![/\w.-])[A-Za-z0-9+_-]{40,}={0,2}"), "[redacted]"),
]


class IngressError(ValueError):
    """Validation/apply failure; ``diagnostics`` carries structured checks for the API."""

    def __init__(self, message: str, diagnostics: list[dict[str, Any]] | None = None):
        super().__init__(message)
        self.diagnostics = diagnostics or []


# --------------------------------------------------------------------------- helpers
def redact(text: str) -> str:
    """Remove token-like material and shorten UUIDs in log/diagnostic text."""
    out = str(text or "")
    for pattern, repl in _SECRETISH:
        out = pattern.sub(repl, out)
    return out


def _clip(text: Any, limit: int = 800) -> str:
    s = redact(str(text or "")).strip()
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def _run(args: list[str], timeout: float = 20.0) -> dict[str, Any]:
    """Run a CLI command; never raises. Returns {ok, returncode, stdout, stderr, cmd}."""
    display = " ".join(args[:6])
    if not args or not shutil.which(args[0]):
        return {"ok": False, "returncode": None, "stdout": "", "stderr": f"{args[0] if args else '?'} is not installed",
                "cmd": display, "missing": True}
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                              errors="replace")
    except subprocess.TimeoutExpired:
        return {"ok": False, "returncode": None, "stdout": "", "stderr": f"timed out after {timeout}s", "cmd": display}
    except OSError as exc:
        return {"ok": False, "returncode": None, "stdout": "", "stderr": str(exc), "cmd": display}
    return {"ok": proc.returncode == 0, "returncode": proc.returncode, "stdout": proc.stdout[:262144],
            "stderr": proc.stderr[:65536], "cmd": display}


def _cmd_summary(res: dict[str, Any]) -> dict[str, Any]:
    return {"cmd": res.get("cmd"), "ok": res.get("ok"), "returncode": res.get("returncode"),
            "output": _clip((res.get("stderr") or "") + ("\n" + res["stdout"] if res.get("stdout") else ""), 600)}


def http_health(url: str, timeout: float = 5.0) -> dict[str, Any]:
    """GET *url*; returns {ok, status, latency_ms, error, url}. Never raises."""
    import httpx

    started = time.monotonic()
    try:
        resp = httpx.get(url, timeout=timeout, follow_redirects=False, headers={"User-Agent": "Loopback-Health/1"})
        latency = int((time.monotonic() - started) * 1000)
        ok = 200 <= resp.status_code < 300
        return {"ok": ok, "status": resp.status_code, "latency_ms": latency,
                "error": None if ok else f"HTTP {resp.status_code}", "url": url, "checked_at": time.time()}
    except httpx.HTTPError as exc:
        return {"ok": False, "status": None, "latency_ms": None, "url": url, "checked_at": time.time(),
                "error": _clip(str(exc) or exc.__class__.__name__, 300)}


def resolve(host: str) -> list[str]:
    try:
        return sorted({str(i[4][0]).split("%")[0] for i in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)})
    except (OSError, UnicodeError):
        return []


def _in_nets(addr: str, nets: list[Any]) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return any(ip.version == n.version and ip in n for n in nets)


def cert_days_left(host: str, port: int = 443, timeout: float = 5.0) -> dict[str, Any]:
    """Return {ok, days_left, not_after, issuer, error} for the TLS certificate of host:port."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
        not_after = cert.get("notAfter")
        if not not_after:
            return {"ok": False, "days_left": None, "error": "certificate has no expiry"}
        expires = ssl.cert_time_to_seconds(not_after)
        days = int((expires - time.time()) // 86400)
        issuer = ""
        for rdn in cert.get("issuer") or ():
            for key, value in rdn:
                if key in ("organizationName", "commonName"):
                    issuer = value
        return {"ok": days > 7, "days_left": days, "not_after": _dt.datetime.fromtimestamp(expires, tz=_dt.UTC).isoformat(),
                "issuer": issuer, "error": None}
    except (OSError, ssl.SSLError, ValueError) as exc:
        return {"ok": False, "days_left": None, "error": _clip(str(exc), 300)}


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        if stat.rsplit(")", 1)[-1].split()[0] == "Z":
            return False
    except (OSError, IndexError):
        pass
    return True


def _dedicated_connector(pid: int | None) -> bool:
    """Recognize our independently supervised systemd connector, not other tunnels."""
    if not pid or not sys.platform.startswith("linux"):
        return False
    try:
        groups = Path(f"/proc/{pid}/cgroup").read_text().splitlines()
        return any(line.rsplit(":", 1)[-1].rstrip("/").endswith("/loopback-tunnel.service")
                   for line in groups)
    except OSError:
        return False


def parse_serve_status(data: Any, https_port: int, local_port: int) -> dict[str, Any]:
    """Interpret ``tailscale serve status --json`` for *our* port only.

    Returns {serve_active, funnel_active, host_port, proxy}. ``serve_active``
    means a handler on ``<host>:<https_port>`` proxies to 127.0.0.1/localhost:<local_port>.
    """
    out = {"serve_active": False, "funnel_active": False, "host_port": None, "proxy": None, "other_target": None}
    if not isinstance(data, dict):
        return out
    targets = {f"http://127.0.0.1:{local_port}", f"http://localhost:{local_port}", f"127.0.0.1:{local_port}",
               f"localhost:{local_port}", f"http://[::1]:{local_port}"}
    webs: list[dict[str, Any]] = []
    if isinstance(data.get("Web"), dict):
        webs.append(data["Web"])
    allow: dict[str, Any] = dict(data.get("AllowFunnel") or {}) if isinstance(data.get("AllowFunnel"), dict) else {}
    for fg in (data.get("Foreground") or {}).values() if isinstance(data.get("Foreground"), dict) else []:
        if isinstance(fg, dict):
            if isinstance(fg.get("Web"), dict):
                webs.append(fg["Web"])
            if isinstance(fg.get("AllowFunnel"), dict):
                allow.update(fg["AllowFunnel"])
    for web in webs:
        for host_port, cfg in web.items():
            if not str(host_port).endswith(f":{https_port}") or not isinstance(cfg, dict):
                continue
            for handler in (cfg.get("Handlers") or {}).values():
                proxy = str((handler or {}).get("Proxy") or "").rstrip("/")
                if proxy in targets:
                    out.update(serve_active=True, host_port=host_port, proxy=proxy)
                    out["funnel_active"] = bool(allow.get(host_port))
                elif proxy:
                    out["other_target"] = proxy
    return out


# --------------------------------------------------------------------------- manager

class IngressManager(NgrokMixin):
    """Status, apply, diagnostics and process management for ingress paths."""

    def __init__(self, ctx: Any):
        self.ctx = ctx
        self._lock = threading.RLock()
        self._proc: subprocess.Popen[Any] | None = None
        self._log_start = 0
        self._cloudflare_probe: tuple[str, str] | None = None
        self._recover_config: dict[str, Any] | None = None
        self._retry_at = 0.0
        self._retry_delay = 30.0
        self._last_error: dict[str, str | None] = {"cloudflare": None, "tailscale": None}

    # ---------------------------------------------------------------- paths / config
    @property
    def cfg_dir(self) -> Path:
        return Path(self.ctx.cfg_dir)

    @property
    def pid_path(self) -> Path:
        return self.cfg_dir / "cloudflared.pid"

    @property
    def log_path(self) -> Path:
        return self.cfg_dir / "cloudflared.log"

    @property
    def yml_path(self) -> Path:
        return self.cfg_dir / "cloudflared.yml"

    @property
    def home(self) -> Path:
        return Path(getattr(self.ctx.identity, "home", "") or os.path.expanduser("~"))

    def _cfg(self, name: str) -> dict[str, Any]:
        return copy.deepcopy(((self.ctx.config.data or {}).get("ingress") or {}).get(name) or {})

    @property
    def local_port(self) -> int:
        return int((self.ctx.config.data or {}).get("port") or 2026)

    def _expand(self, value: str) -> Path:
        raw = str(value).strip()
        if raw == "~" or raw.startswith("~/"):
            raw = str(self.home) + raw[1:]
        return Path(raw)

    # ---------------------------------------------------------------- tailscale
    @staticmethod
    def _tailscale_status() -> dict[str, Any] | None:
        try:
            from ssh_targets import tailscale_status_json

            return tailscale_status_json(timeout=5.0, max_age=2.0)
        except ImportError:  # pragma: no cover - sibling module missing
            res = _run(["tailscale", "status", "--json"], timeout=5)
            try:
                return json.loads(res["stdout"]) if res["ok"] or res["stdout"] else None
            except (json.JSONDecodeError, ValueError):
                return None

    def _invalidate_ts_cache(self) -> None:
        try:
            import ssh_targets

            with ssh_targets._TS_CACHE_LOCK:  # noqa: SLF001 - sibling module cache
                ssh_targets._TS_CACHE.update(ts=0.0, data=None)  # noqa: SLF001
        except Exception:  # noqa: BLE001
            pass

    def _serve_status(self, https_port: int) -> dict[str, Any]:
        res = _run(["tailscale", "serve", "status", "--json"], timeout=8)
        data: Any = None
        try:
            data = json.loads(res.get("stdout") or "null")
        except (json.JSONDecodeError, ValueError):
            data = None
        return parse_serve_status(data, https_port, self.local_port)

    def tailscale_status(self, check_health: bool = True) -> dict[str, Any]:
        cfg = self._cfg("tailscale")
        mode = cfg.get("mode") or "serve"
        port = int(cfg.get("https_port") or 443)
        out: dict[str, Any] = {
            "enabled": bool(cfg.get("enabled")), "mode": mode, "https_port": port,
            "exposure": "public" if mode == "funnel" else "tailnet",
            "installed": bool(shutil.which("tailscale")), "backend_state": None,
            "dns_name": cfg.get("dns_name"), "self_ips": [], "serve_active": False, "funnel_active": False,
            "peers_count": 0, "public_health": None, "last_error": self._last_error.get("tailscale"),
        }
        if not out["installed"]:
            out["status"] = "not-installed" if out["enabled"] else "disabled"
            return out
        st = self._tailscale_status()
        if isinstance(st, dict):
            self_node = st.get("Self") or {}
            out["backend_state"] = st.get("BackendState")
            dns = str(self_node.get("DNSName") or "").rstrip(".")
            if dns:
                out["dns_name"] = dns
            out["self_ips"] = [str(ip) for ip in (self_node.get("TailscaleIPs") or [])][:4]
            out["peers_count"] = len(st.get("Peer") or {})
        serve = self._serve_status(port)
        out["serve_active"] = serve["serve_active"]
        out["funnel_active"] = serve["funnel_active"]
        if serve.get("other_target") and not serve["serve_active"]:
            out["port_conflict"] = f"https port {port} is served to another target"
        if out["enabled"] and check_health and out["dns_name"]:
            sfx = "" if port == 443 else f":{port}"
            out["public_health"] = http_health(f"https://{out['dns_name']}{sfx}/healthz")
        if not out["enabled"]:
            out["status"] = "disabled"
        elif out["backend_state"] != "Running":
            out["status"] = "backend-down"
        elif not (out["funnel_active"] if mode == "funnel" else out["serve_active"]):
            out["status"] = "not-configured"
        elif out["public_health"] and out["public_health"].get("ok"):
            out["status"] = "healthy"
        else:
            out["status"] = "active" if mode == "serve" else "degraded"
        return out

    def apply_tailscale(self, enabled: bool, mode: str = "serve", https_port: int = 443,
                        confirm_public: bool = False, *, use_sudo: bool = False) -> dict[str, Any]:
        """Configure Tailscale Serve/Funnel for Loopback's port only.

        Raises IngressError (a ValueError) on invalid input or command failure;
        configuration is restored on failure.
        """
        mode = str(mode or "serve")
        if mode not in ("serve", "funnel"):
            raise IngressError("mode must be 'serve' (tailnet only) or 'funnel' (public internet)")
        try:
            https_port = int(https_port)
        except (TypeError, ValueError):
            raise IngressError("https_port must be an integer") from None
        if https_port not in TAILSCALE_PORTS:
            raise IngressError("https_port must be 443, 8443 or 10000")
        if enabled and mode == "funnel" and not confirm_public:
            raise IngressError("Funnel exposes Loopback to the public internet. Resend with confirm_public=true to confirm")
        commands: list[dict[str, Any]] = []
        local = f"http://127.0.0.1:{self.local_port}"
        with self._lock:
            prev = self._cfg("tailscale")
            prev_port = int(prev.get("https_port") or 443)
            if (enabled or prev.get("enabled")) and not shutil.which("tailscale"):
                raise IngressError("tailscale is not installed", self.diagnostics("tailscale"))
            removed = False
            if enabled:
                st = self._tailscale_status() or {}
                if st.get("BackendState") != "Running":
                    raise IngressError(f"Tailscale backend is not running (state: {st.get('BackendState') or 'unknown'})",
                                       self.diagnostics("tailscale"))
                current = self._assert_ts_ownership(https_port, allow_owned=bool(prev.get("enabled") and prev_port == https_port))
                # Turn off our previous handler if the port moved.
                if prev.get("enabled") and prev_port != https_port:
                    commands += self._ts_off(prev_port, use_sudo=use_sudo)
                elif mode == "serve" and current.get("funnel_active"):
                    commands += self._ts_off(https_port, use_sudo=use_sudo)
                removed = bool(commands)
                try:
                    commands.append(self._ts_change(mode, "--bg", f"--https={https_port}", local, use_sudo=use_sudo))
                    self._check_ts_rule(https_port, mode)
                except IngressError as exc:
                    self._rollback_ts_change(prev, https_port, current, removed, use_sudo, exc)
                    raise
                self._invalidate_ts_cache()
                st = self._tailscale_status() or {}
                dns_name = str((st.get("Self") or {}).get("DNSName") or "").rstrip(".") or prev.get("dns_name")
                updates = {"enabled": True, "mode": mode, "https_port": https_port, "dns_name": dns_name}
            else:
                if prev.get("enabled"):
                    commands += self._ts_off(prev_port, use_sudo=use_sudo)
                    removed = bool(commands)
                updates = {"enabled": False, "mode": mode, "https_port": https_port, "dns_name": prev.get("dns_name")}
            marker = self._backup_marker()
            try:
                self.ctx.config.save({"ingress": {"tailscale": updates}}, actor="dashboard")
                self.ctx.refresh_auth_urls()
            except Exception as exc:  # noqa: BLE001
                self._restore_section("tailscale", prev, marker)
                if enabled:
                    self._rollback_ts_change(prev, https_port, current, removed, use_sudo, exc)
                elif removed:
                    self._restore_tailscale(prev, use_sudo=use_sudo)
                raise IngressError(f"could not save tailscale configuration: {exc}") from exc
            self._last_error["tailscale"] = None
        verification: dict[str, Any] = {"state": "disabled"}
        if enabled and updates.get("dns_name"):
            sfx = "" if https_port == 443 else f":{https_port}"
            health = http_health(f"https://{updates['dns_name']}{sfx}/healthz", timeout=8)
            verification = {"state": "ok" if health["ok"] else "unverified", "health": health}
            if not health["ok"]:
                verification["note"] = ("Serve endpoints are reachable inside the tailnet; the gateway host may not be "
                                        "able to reach its own MagicDNS name. Verify from another tailnet device.")
        elif enabled:
            verification = {"state": "unverified", "note": "MagicDNS name unknown"}
        return {"ok": True, "commands": commands, "verification": verification,
                "tailscale": self.tailscale_status(check_health=False)}

    def _assert_ts_ownership(self, port: int, *, allow_owned: bool) -> dict[str, Any]:
        from node_agent import listeners

        response = _run(["tailscale", "serve", "status", "--json"], timeout=8)
        if not response["ok"]:
            raise IngressError("Cannot inspect existing Tailscale listeners; refusing to change them")
        try:
            raw = json.loads(response["stdout"])
            if not isinstance(raw, dict):
                raise ValueError("missing listener data")
            configured = listeners(raw, port)
            current = parse_serve_status(raw, port, self.local_port)
            foreground = any(listeners(config, port) for config in (raw.get("Foreground") or {}).values())
        except (ValueError, TypeError, AttributeError):
            raise IngressError("Invalid Tailscale listener status; refusing to change it") from None
        expected = {"/": {"Proxy": f"http://127.0.0.1:{self.local_port}"}}
        if foreground or (configured and (not allow_owned or len(configured) != 1 or not isinstance(configured[0][1], dict)
                                          or configured[0][1].get("Handlers") != expected)):
            raise IngressError("Tailscale port is occupied by an existing listener; choose another port. Existing routes are protected")
        return current

    def _ts_change(self, mode: str, *args: str, use_sudo: bool) -> dict[str, Any]:
        # Only the installer can request this. Never prompt or store privileges in the gateway.
        prefix = ["sudo", "-n", "--"] if use_sudo else []
        result = _run([*prefix, "tailscale", mode, *args], timeout=30)
        if not result["ok"]:
            msg = f"tailscale {mode} failed: {_clip(result['stderr'] or result['stdout'], 400)}"
            self._last_error["tailscale"] = msg
            raise IngressError(msg)
        return _cmd_summary(result)

    def _check_ts_rule(self, port: int, mode: str) -> None:
        actual = self._assert_ts_ownership(port, allow_owned=True)
        if not actual["serve_active"] or actual["funnel_active"] != (mode == "funnel"):
            raise IngressError(f"Tailscale did not apply the requested {mode} rule on port {port}")

    def _rollback_ts_change(self, prev: dict[str, Any], port: int, before: dict[str, Any],
                            removed: bool, use_sudo: bool, cause: Exception) -> None:
        """A failed CLI can already have changed state. Recover ports independently."""
        failures = []
        restore = removed
        try:
            actual = self._assert_ts_ownership(port, allow_owned=True)
            if actual["serve_active"] and (not before["serve_active"] or
                                           actual["funnel_active"] != before["funnel_active"]):
                self._ts_off(port, use_sudo=use_sudo)
                restore = restore or before["serve_active"]
            elif actual["serve_active"] and before["serve_active"]:
                restore = False
            elif before["serve_active"]:
                restore = True
        except IngressError as exc:
            failures.append(str(exc))
        if restore:
            try:
                self._restore_tailscale(prev, use_sudo=use_sudo)
            except IngressError as exc:
                failures.append(str(exc))
        if failures:
            raise IngressError(f"{cause}. Tailscale rollback incomplete: {' / '.join(failures)}") from cause

    def _ts_off(self, port: int, *, use_sudo: bool = False) -> list[dict[str, Any]]:
        """Remove just the verified Loopback listener, never clear the Serve configuration."""
        current = self._assert_ts_ownership(port, allow_owned=True)
        if not current.get("serve_active"):
            return []
        mode = "funnel" if current.get("funnel_active") else "serve"
        result = self._ts_change(mode, f"--https={port}", "off", use_sudo=use_sudo)
        self._invalidate_ts_cache()
        self._assert_ts_ownership(port, allow_owned=False)
        return [result]

    def _restore_tailscale(self, prev: dict[str, Any], *, use_sudo: bool = False) -> None:
        if not prev.get("enabled"):
            return
        mode = prev.get("mode") or "serve"
        port = int(prev.get("https_port") or 443)
        self._assert_ts_ownership(port, allow_owned=False)
        self._ts_change(mode, "--bg", f"--https={port}", f"http://127.0.0.1:{self.local_port}", use_sudo=use_sudo)
        self._invalidate_ts_cache()
        self._check_ts_rule(port, mode)

    def _backup_marker(self) -> tuple[tuple[str, int], ...]:
        """Snapshot of config backups, used to tell whether our save created one."""
        bdir = getattr(self.ctx.config, "backup_dir", None)
        if not bdir:
            return ()
        try:
            return tuple(sorted((p.name, p.stat().st_mtime_ns) for p in Path(bdir).glob("config-*.json")))
        except OSError:
            return ()

    def _restore_section(self, name: str, prev: dict[str, Any], marker: tuple[tuple[str, int], ...] | None) -> None:
        """Restore ``ingress.<name>`` to *prev*: ConfigStore.rollback() when our save made a backup,
        otherwise (or if the rollback result differs) save the previous section explicitly."""
        if marker is not None and self._backup_marker() != marker:
            try:
                self.ctx.config.rollback()
            except Exception:  # noqa: BLE001 - fall through to explicit restore
                pass
        if self._cfg(name) != prev:
            try:
                self.ctx.config.save({"ingress": {name: prev}}, actor="dashboard")
            except Exception:  # noqa: BLE001
                pass
        try:
            self.ctx.refresh_auth_urls()
        except Exception:  # noqa: BLE001
            pass

    # ---------------------------------------------------------------- cloudflare process
    def _read_pid(self) -> int | None:
        try:
            return int(self.pid_path.read_text().strip())
        except (OSError, ValueError):
            return None

    def _systemd_connector(self, pid: int | None) -> bool:
        """An installed independent unit retains ownership even while stopped."""
        if not sys.platform.startswith("linux"):
            return False
        if _dedicated_connector(pid):
            return True
        unit = "loopback-tunnel.service"
        cfg = Path(os.environ.get("XDG_CONFIG_HOME") or self.home / ".config")
        for root in (cfg, self.home / ".config", self.home / ".local/share", Path("/etc"), Path("/usr/lib")):
            path = root / "systemd/user" / unit
            if path.exists() or path.is_symlink():
                return True
        if not pid and Path("/run/systemd/system").is_dir():
            from service import _run as run_service

            state = run_service(["systemctl", "--user", "show", "--property=LoadState", "--value", unit], timeout=3)
            return state.stdout.strip() in {"loaded", "masked", "bad-setting", "error", "merged"}
        return False

    def _remember_process(self, pid: int) -> None:
        birth = process_identity(pid)
        if not birth:
            raise IngressError("Could not verify the new connector's process identity.")
        _atomic_write(self.cfg_dir / "cloudflared-process.json", json.dumps({"pid": pid, "birth": birth}))
        _atomic_write(self.pid_path, f"{pid}\n")

    def _owned_cloudflared(self, pid: int) -> bool:
        if self._proc is not None and self._proc.pid == pid and self._proc.poll() is None:
            return True
        try:
            marker = json.loads((self.cfg_dir / "cloudflared-process.json").read_text())
            birth = process_identity(pid)
            return bool(birth and marker["pid"] == pid and marker["birth"] == birth
                        and (not sys.platform.startswith("linux") or self._matches_cloudflared(Path(f"/proc/{pid}"))))
        except (OSError, TypeError, KeyError, ValueError):
            return False

    def cloudflared_pid(self) -> int | None:
        """Find a live owned or matching external connector. Discovery grants no stop rights."""
        with self._lock:
            if self._proc is not None:
                if self._proc.poll() is None:
                    return self._proc.pid
                self._proc = None
            pid = self._read_pid()
            if pid and pid > 0 and self._owned_cloudflared(pid):
                return pid
            if self._cfg("cloudflare").get("enabled"):
                return self._matching_cloudflared_pid()
            return None

    def _matches_cloudflared(self, entry: Path) -> bool:
        try:
            if entry.stat().st_uid != os.getuid():
                return False
            argv = (entry / "cmdline").read_bytes().decode().rstrip("\0").split("\0")
            if Path(argv[0]).name != "cloudflared" or "tunnel" not in argv or "run" not in argv:
                return False
            cfg = self._cfg("cloudflare")
            flag = "--token-file" if cfg.get("token_file") else "--config"
            if flag == "--config" and cfg.get("tunnel_id") and argv[argv.index("run") + 1:] != [str(cfg["tunnel_id"])]:
                return False
            expected = self._expand(cfg.get("token_file") or cfg.get("config_file") or self.yml_path).resolve()
            values = [arg.split("=", 1)[1] for arg in argv if arg.startswith(flag + "=")]
            values.extend(argv[i + 1] for i, arg in enumerate(argv) if arg == flag)
            return len(values) == 1 and Path(values[0]).is_absolute() and Path(values[0]).resolve() == expected
        except (OSError, ValueError, IndexError, UnicodeError):
            return False

    def _matching_cloudflared_pid(self) -> int | None:
        if not sys.platform.startswith("linux"):
            return None
        return next((int(p.name) for p in Path("/proc").iterdir() if p.name.isdigit() and self._matches_cloudflared(p)), None)

    def _rotate_log(self) -> None:
        try:
            if self.log_path.exists() and self.log_path.stat().st_size > LOG_MAX_BYTES:
                os.replace(self.log_path, self.log_path.with_name(self.log_path.name + ".1"))
        except OSError:
            pass

    def _cloudflared_cmd(self, cfg: dict[str, Any]) -> list[str]:
        binary = find_cloudflared(self.home)
        if not binary:
            raise IngressError("cloudflared is not installed")
        if cfg.get("token_file"):
            tf = self._expand(cfg["token_file"])
            if not tf.is_file() or not os.access(tf, os.R_OK):
                raise IngressError(f"token_file is missing or unreadable: {tf}")
            return [binary, "tunnel", "--no-autoupdate", "run", "--token-file", str(tf)]
        tid = cfg.get("tunnel_id")
        conf = self._expand(cfg["config_file"]) if cfg.get("config_file") else self.yml_path
        if not conf.is_file() or not os.access(conf, os.R_OK) or not (tid or cfg.get("config_file")):
            raise IngressError("Cloudflare needs a readable config_file, or token_file, or tunnel_id with cloudflared.yml")
        return [binary, "tunnel", "--no-autoupdate", "--config", str(conf), "run", *([str(tid)] if tid else [])]

    def start_cloudflare(self) -> dict[str, Any]:
        """Start the detached cloudflared process if it is not running."""
        with self._provider_guard("cloudflare"):
            pid = self.cloudflared_pid()
            if pid:
                self._recover_config = self._cfg("cloudflare") if self._owned_cloudflared(pid) else None
                return {"ok": True, "pid": pid, "already_running": True}
            if self._systemd_connector(None):
                self._recover_config = None
                error = "Connector is supervised by loopback-tunnel.service. Inspect its configuration and start it with systemctl --user."
                self._last_error["cloudflare"] = error
                return {"ok": False, "supervisor": "systemd-user", "error": error}
            cfg = self._cfg("cloudflare")
            self._recover_config = cfg if cfg.get("enabled") else None
            self._retry_at = time.monotonic() + self._retry_delay
            self._retry_delay = min(600, self._retry_delay * 2)
            try:
                cmd = self._cloudflared_cmd(cfg)
            except IngressError as exc:
                self._last_error["cloudflare"] = str(exc)
                return {"ok": False, "error": str(exc)}
            self._rotate_log()
            fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                self._log_start = os.fstat(fd).st_size
                os.chmod(self.log_path, 0o600)
                kwargs: dict[str, Any] = {}
                if sys.platform != "win32":
                    kwargs["start_new_session"] = True
                proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=fd, stderr=fd, cwd=str(self.cfg_dir),
                                        close_fds=True, **kwargs)
            except OSError as exc:
                self._last_error["cloudflare"] = f"failed to start cloudflared: {exc}"
                return {"ok": False, "error": self._last_error["cloudflare"]}
            finally:
                os.close(fd)
            self._proc = proc
            time.sleep(0.5)
            if proc.poll() is not None:
                err = self._log_errors(5) or [f"cloudflared exited with code {proc.returncode}"]
                self._last_error["cloudflare"] = err[-1]
                self._proc = None
                return {"ok": False, "error": err[-1], "log": err}
            try:
                self._remember_process(proc.pid)
            except (OSError, IngressError):
                proc.terminate()
                proc.wait(timeout=5)
                self._proc = None
                raise
            self._last_error["cloudflare"] = None
            return {"ok": True, "pid": proc.pid}

    def recover_cloudflare(self) -> None:
        """Retry only a connector this gateway was asked to run, with bounded backoff."""
        with self._lock:
            if not self._recover_config or self._recover_config != self._cfg("cloudflare"):
                self._recover_config = None
                return
            if time.monotonic() < self._retry_at:
                return
            with self._provider_guard("cloudflare"):
                pid = self.cloudflared_pid()
                if pid:
                    if not self._owned_cloudflared(pid):
                        self._recover_config = None
                    self._retry_delay = 30.0
                    return
                # start_cloudflare checks the unit and matching external processes again.
                self.start_cloudflare()

    def _signal_connector(self, pid: int, birth: str, sig: int) -> None:
        """Pin a Linux process across the final identity check and signal."""
        fd = None
        try:
            if hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
                fd = os.pidfd_open(pid)
            if process_identity(pid) != birth or not self._owned_cloudflared(pid):
                raise IngressError("Connector identity changed before shutdown.")
            if fd is None:
                os.kill(pid, sig)
            else:
                signal.pidfd_send_signal(fd, sig)
        finally:
            if fd is not None:
                os.close(fd)

    def stop_cloudflare(self, timeout: float = 8.0, *, preserve_external: bool = False) -> dict[str, Any]:
        """Stop the managed process, without killing an independent service on upgrade."""
        with self._provider_guard("cloudflare"):
            pid = self.cloudflared_pid()
            if self._systemd_connector(pid):
                if preserve_external:
                    return {"ok": True, "stopped": False, "pid": pid, "supervisor": "systemd-user"}
                raise IngressError("Connector is supervised by loopback-tunnel.service; manage it with systemctl --user.")
            stopped = False
            if pid:
                if not self._owned_cloudflared(pid):
                    if preserve_external:
                        return {"ok": True, "stopped": False, "pid": pid, "supervisor": "external"}
                    raise IngressError("Matching connector is externally owned. Stop it through its original supervisor.")
                birth = process_identity(pid)
                if not birth or not self._owned_cloudflared(pid):
                    raise IngressError("Connector identity changed before shutdown.")
                try:
                    self._signal_connector(pid, birth, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    if self._proc is not None and self._proc.pid == pid:
                        if self._proc.poll() is not None:
                            break
                    elif process_identity(pid) != birth:
                        break
                    time.sleep(0.2)
                else:
                    try:
                        if process_identity(pid) == birth and self._owned_cloudflared(pid):
                            self._signal_connector(pid, birth, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    if self._proc is not None:
                        try:
                            self._proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            pass
                stopped = True
            self._proc = None
            self._recover_config = None
            self._retry_delay = 30.0
            for marker in (self.pid_path, self.cfg_dir / "cloudflared-process.json"):
                marker.unlink(missing_ok=True)
            return {"ok": True, "stopped": stopped, "pid": pid}

    def restart(self, name: str) -> dict[str, Any]:
        """Restart an ingress path: 'cloudflare' (process) or 'tailscale' (re-apply handler)."""
        if name == "ngrok":
            cfg = self._cfg("ngrok")
            if not cfg.get("enabled"):
                raise IngressError("ngrok ingress is not enabled")
            return self.apply_ngrok(True, confirm_public=True)
        if name == "cloudflare":
            if not self._cfg("cloudflare").get("enabled"):
                raise IngressError("Cloudflare ingress is not enabled")
            pid = self.cloudflared_pid()
            if self._systemd_connector(pid) and not _dedicated_connector(pid):
                raise IngressError("Connector is supervised by loopback-tunnel.service. Verify its configuration before restarting it.")
            if _dedicated_connector(pid):
                result = _run(["systemctl", "--user", "restart", "loopback-tunnel.service"], timeout=30)
                if result.get("returncode") != 0:
                    raise IngressError("Systemd tunnel restart failed; inspect loopback-tunnel.service.")
                return {"ok": True, "supervisor": "systemd-user", "cloudflare": self.cloudflare_status(check_health=False)}
            self.stop_cloudflare()
            res = self.start_cloudflare()
            if not res.get("ok"):
                raise IngressError(res.get("error") or "cloudflared failed to start", self.diagnostics("cloudflare"))
            return {**res, "cloudflare": self.cloudflare_status(check_health=False)}
        if name == "tailscale":
            cfg = self._cfg("tailscale")
            if not cfg.get("enabled"):
                raise IngressError("Tailscale ingress is not enabled")
            return self.apply_tailscale(True, cfg.get("mode") or "serve", int(cfg.get("https_port") or 443),
                                        confirm_public=(cfg.get("mode") == "funnel"))
        raise KeyError(f"unknown ingress: {name}")

    def _log_errors(self, limit: int = 5) -> list[str]:
        try:
            size = self.log_path.stat().st_size
            with open(self.log_path, "rb") as f:
                f.seek(max(0, size - 65536))
                tail = f.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            return []
        errs = [_clip(line, 300) for line in tail if " ERR " in line or "error" in line.lower()]
        return errs[-limit:]

    def _log_has_connection(self) -> bool:
        try:
            size = self.log_path.stat().st_size
            with open(self.log_path, "rb") as f:
                f.seek(max(self._log_start, size - 65536))
                tail = f.read().decode("utf-8", errors="replace")
        except OSError:
            return False
        idx = tail.rfind("Registered tunnel connection")
        return idx >= 0 and idx > tail.rfind("Starting tunnel")

    # ---------------------------------------------------------------- cloudflare config
    def cloudflare_status(self, check_health: bool = True) -> dict[str, Any]:
        cfg = self._cfg("cloudflare")
        tid = str(cfg.get("tunnel_id") or "")
        host = cfg.get("hostname")
        pid = self.cloudflared_pid()
        token_present = bool(cfg.get("token_file")) and self._expand(cfg["token_file"]).is_file()
        conf = Path(cfg.get("config_file") or self.yml_path)
        out: dict[str, Any] = {
            "enabled": bool(cfg.get("enabled")), "hostname": host, "tunnel_id_prefix": tid[:8] or None,
            "access_policy": cfg.get("access_policy") or "oauth",
            "exposure": "access-protected" if cfg.get("access_policy") == "cloudflare-access" else "public",
            "installed": bool(find_cloudflared(self.home)), "running": bool(pid), "pid": pid,
            "supervisor": ("systemd-user" if self._systemd_connector(pid) else
                           "external" if pid and not self._owned_cloudflared(pid) else "loopback"),
            "config_file": conf.is_file(), "token_file": token_present,
            "credentials_file": bool(tid) and (self.home / ".cloudflared" / f"{tid}.json").is_file(),
            "last_error": self._last_error.get("cloudflare"), "dns_ok": None, "public_health": None,
        }
        if not out["last_error"] and out["enabled"] and not pid:
            errs = self._log_errors(1)
            out["last_error"] = errs[-1] if errs else None
        if out["enabled"] and host and check_health:
            addrs = resolve(str(host))
            out["dns_ok"] = bool(addrs)
            out["public_health"] = http_health(f"https://{host}/healthz") if addrs else {
                "ok": False, "status": None, "latency_ms": None, "error": "hostname does not resolve",
                "url": f"https://{host}/healthz", "checked_at": time.time()}
        if not out["enabled"]:
            out["status"] = "disabled"
        elif not out["installed"]:
            out["status"] = "not-installed"
        elif not pid:
            out["status"] = "stopped"
        elif out["public_health"] is None:
            out["status"] = "running"
        else:
            out["status"] = "healthy" if out["public_health"].get("ok") else "degraded"
        return out

    def _cloudflared_yml(self, tunnel_id: str, hostname: str) -> str:
        creds = self.home / ".cloudflared" / f"{tunnel_id}.json"
        lines = [
            "# Generated by Loopback. Changes are overwritten when ingress is reconfigured.",
            f"tunnel: {json.dumps(tunnel_id)}",
        ]
        if creds.is_file():
            lines.append(f"credentials-file: {json.dumps(str(creds))}")
        lines += [
            "ingress:",
            f"  - hostname: {json.dumps(hostname)}",
            f"    service: {json.dumps(f'http://127.0.0.1:{self.local_port}')}",
            "  - service: http_status:404",
            "",
        ]
        return "\n".join(lines)

    def _write_cloudflared_yml(self, tunnel_id: str, hostname: str) -> Path:
        _atomic_write(self.yml_path, self._cloudflared_yml(tunnel_id, hostname))
        return self.yml_path

    def cloudflare_probe_response(self, nonce: str) -> str | None:
        probe = self._cloudflare_probe
        return probe[1] if probe and nonce.isascii() and secrets.compare_digest(probe[0], nonce) else None

    @staticmethod
    def _verify_cloudflare_hostname(host: str, nonce: str, expected: str) -> dict[str, Any]:
        import httpx

        if not (addresses := resolve(host)) or not all(_in_nets(addr, CLOUDFLARE_NETS) for addr in addresses):
            return {"ok": False, "error": "The hostname must resolve to Cloudflare's proxy."}
        url = f"https://{host}{CLOUDFLARE_PROBE_PATH}/{nonce}"
        try:
            with httpx.stream("GET", url, timeout=4, follow_redirects=False, trust_env=False, headers={"User-Agent": "Loopback-Health/1"}) as response:
                if response.status_code != 200:
                    return {"ok": False, "error": f"Public verification returned HTTP {response.status_code}."}
                body = b""
                for chunk in response.iter_bytes(chunk_size=128):
                    body += chunk
                    if len(body) > 128:
                        break
                if secrets.compare_digest(body, expected.encode("ascii")):
                    return {"ok": True, "status": 200}
                return {"ok": False, "error": "The hostname did not reach this Loopback instance."}
        except httpx.HTTPError:
            return {"ok": False, "error": "Public verification could not complete over HTTPS."}

    def _cloudflare_api(self, method: str, path: str, **params) -> Any:
        import httpx

        # Keep the credential out of child process environments.
        secret = self.cfg_dir / "cloudflare-dns.token"
        try:
            if secret.is_symlink() or not secret.is_file() or (os.name == "posix" and secret.stat().st_mode & 0o077):
                raise ValueError
            token = secret.read_text(encoding="ascii").strip()
            if not token or not token.isprintable():
                raise ValueError
        except (ValueError, OSError):
            raise IngressError("Provide a private cloudflare-dns.token file in the Loopback configuration directory (mode 600) with zone read and DNS edit access.") from None
        try:
            response = httpx.request(method, "https://api.cloudflare.com/client/v4" + path,
                                     headers={"Authorization": f"Bearer {token}"}, timeout=8,
                                     follow_redirects=False, trust_env=False, **params)
            response.raise_for_status()
            data = response.json()
            if data.get("success") is True:
                return data.get("result")
        except (httpx.HTTPError, ValueError, AttributeError):
            pass
        raise IngressError(f"Cloudflare DNS {method} failed. Check the token permissions and active zone.")

    def active_zones(self) -> list[dict[str, str]]:
        zones = []
        for page in range(1, 6):
            batch = self._cloudflare_api("GET", "/zones", params={"status": "active", "per_page": 50, "page": page})
            if not isinstance(batch, list):
                raise IngressError("Malformed zone inventory.")
            zones.extend({"id": z["id"], "name": z["name"]} for z in batch
                         if isinstance(z, dict) and z.get("status") == "active" and not z.get("paused")
                         and CLOUDFLARE_ID.fullmatch(str(z.get("id"))) and isinstance(z.get("name"), str))
            if len(batch) < 50:
                break
        return zones

    def _prepare_cloudflare_dns(self, zone: str, host: str, tid: str) -> tuple[str, dict] | None:
        if not CLOUDFLARE_ID.fullmatch(zone):
            raise IngressError("Cloudflare zone ID must be 32 lowercase hexadecimal characters.")
        info = self._cloudflare_api("GET", f"/zones/{zone}") or {}
        domain = str(info.get("name") or "").lower().rstrip(".")
        if not domain or not host.endswith("." + domain) or info.get("status") != "active" or info.get("paused"):
            raise IngressError("Choose an active Cloudflare zone that contains the new subdomain.")
        path = f"/zones/{zone}/dns_records"
        records = self._cloudflare_api("GET", path, params={"name.exact": host, "per_page": 2})
        target = f"{tid}.cfargotunnel.com"
        if not isinstance(records, list):
            raise IngressError("Cloudflare DNS lookup returned an unexpected response.")
        if records:
            if (len(records) == 1 and records[0].get("type") == "CNAME" and records[0].get("proxied") is True
                    and str(records[0].get("content") or "").lower().rstrip(".") == target):
                return None
            raise IngressError("The hostname already has DNS records. Review them in Cloudflare before proceeding.")
        return path, {"name": host, "type": "CNAME", "content": target, "proxied": True, "ttl": 1,
                      "comment": "Loopback hostname change " + secrets.token_hex(8)}

    def _rollback_cloudflare_change(self, prev: dict, running: bool, original_yml: str | None,
                                    rewrite_yml: bool, dns_record: tuple[str, str, dict] | None) -> list[str]:
        problems = []
        try:
            self.stop_cloudflare()
        except (OSError, ValueError, RuntimeError):
            problems.append("could not stop the replacement connector")
        try:
            if rewrite_yml and original_yml is None:
                self.yml_path.unlink(missing_ok=True)
            elif rewrite_yml:
                _atomic_write(self.yml_path, original_yml)
        except OSError:
            problems.append("could not restore the previous connector configuration file")
        try:
            if self._cfg("cloudflare") != prev:
                self.ctx.config.save({"ingress": {"cloudflare": prev}}, actor="dashboard")
            self.ctx.refresh_auth_urls()
        except (OSError, ValueError, RuntimeError):
            problems.append("could not restore the previous gateway settings")
        if running and not problems:
            try:
                if not self.start_cloudflare().get("ok"):
                    problems.append("could not restart the previous connector")
            except (OSError, ValueError, RuntimeError):
                problems.append("could not restart the previous connector")
        if dns_record:
            path, record_id, values = dns_record
            try:
                current = self._cloudflare_api("GET", f"{path}/{record_id}") or {}
                if all(current.get(key) == values[key] for key in ("name", "type", "content", "proxied", "comment")):
                    self._cloudflare_api("DELETE", f"{path}/{record_id}")
                else:
                    problems.append("the newly created DNS record changed before rollback")
            except (OSError, ValueError, RuntimeError):
                problems.append("could not remove the newly created DNS record")
        return problems

    def apply_cloudflare(self, enabled: bool, hostname: str | None = None, tunnel_id: str | None = None,
                         token_file: str | None = None, access_policy: str = "oauth",
                         *, confirm_hostname: str | None = None, dns_zone: str | None = None) -> dict[str, Any]:
        """Apply the Loopback-managed connector, rolling back on failure."""
        with self._provider_guard("cloudflare"):
            prev = self._cfg("cloudflare")
            pid = self.cloudflared_pid()
            if self._systemd_connector(pid):
                raise IngressError("This tunnel is independently supervised by loopback-tunnel.service. Edit its config and restart that service.")
            if pid and not self._owned_cloudflared(pid):
                raise IngressError("Matching connector is externally owned. Manage it through its original supervisor.")
            if not enabled:
                stop = self.stop_cloudflare()
                try:
                    self.ctx.config.save({"ingress": {"cloudflare": {"enabled": False}}}, actor="dashboard")
                    self.ctx.refresh_auth_urls()
                except (OSError, ValueError, RuntimeError) as exc:
                    problems = self._rollback_cloudflare_change(prev, bool(pid and prev.get("enabled")), None, False, None)
                    detail = f". Rollback incomplete: {', '.join(problems)}" if problems else ""
                    raise IngressError(_clip(exc) + detail) from exc
                return {"ok": True, "stopped": stop, "cloudflare": self.cloudflare_status(check_health=False)}

            host = str(hostname or "").strip().lower().rstrip(".")
            if not FQDN_RE.fullmatch(host):
                raise IngressError("hostname must be a fully-qualified domain name (e.g. loopback.example.com)")
            previous_host = str(prev.get("hostname") or "").lower().rstrip(".")
            changed = bool(previous_host and previous_host != host)
            strict = changed or bool(dns_zone)
            if strict and confirm_hostname != host:
                raise IngressError(f"Confirm the new public hostname {host} before applying it.")
            if not tunnel_id and not token_file:
                tunnel_id, token_file = prev.get("tunnel_id"), prev.get("token_file")
            tid = str(tunnel_id).strip().lower() if tunnel_id else None
            if tid and not UUID_RE.fullmatch(tid):
                raise IngressError("tunnel_id must be a tunnel UUID")
            tf: str | None = None
            if token_file:
                tpath = self._expand(str(token_file))
                if not tpath.is_absolute():
                    raise IngressError("token_file must be an absolute path (or start with ~/)")
                if not tpath.is_file() or not os.access(tpath, os.R_OK):
                    raise IngressError(f"token_file does not exist or is not readable: {tpath}")
                tf = str(tpath)
            if dns_zone and (not tid or tf or access_policy != "oauth"):
                raise IngressError("Automatic DNS creation requires a named tunnel with Loopback OAuth. Configure Access-protected routes in Cloudflare.")
            if not tid and not tf:
                raise IngressError("provide tunnel_id (named tunnel) or token_file")
            if tid and tf:
                raise IngressError("Choose either a named tunnel or a token file.")
            if access_policy not in ACCESS_POLICIES:
                raise IngressError("access_policy must be oauth, cloudflare-access or both")
            if not find_cloudflared(self.home):
                raise IngressError("cloudflared is not installed", self.diagnostics("cloudflare"))
            if tid and not (self.home / ".cloudflared" / f"{tid}.json").is_file():
                raise IngressError(f"tunnel credentials ~/.cloudflared/{tid[:8]}….json not found. Run "
                                   "'cloudflared tunnel login' and 'cloudflared tunnel create', or provide token_file",
                                   self.diagnostics("cloudflare"))
            existing_file = prev.get("config_file")
            if existing_file and self._expand(existing_file).resolve() != self.yml_path.resolve():
                raise IngressError("The connector uses an externally managed configuration. Update its route through its original supervisor.")
            original_yml = self.yml_path.read_text() if tid and self.yml_path.exists() else None
            if strict and original_yml is not None:
                old_tunnel = prev.get("tunnel_id")
                if not old_tunnel or original_yml != self._cloudflared_yml(old_tunnel, previous_host):
                    raise IngressError("The connector configuration has custom routes. Update it through its original supervisor.")
            dns_plan = self._prepare_cloudflare_dns(dns_zone, host, tid) if dns_zone else None

            config_file = str(self.yml_path) if tid else None
            updates = {"enabled": True, "hostname": host, "tunnel_id": tid, "token_file": tf,
                       "access_policy": access_policy, "config_file": config_file}
            dns_record = None
            health = None
            attempted_dns_creation = False
            try:
                self.stop_cloudflare()
                if tid:
                    self._write_cloudflared_yml(tid, host)
                self.ctx.config.save({"ingress": {"cloudflare": updates}}, actor="dashboard")
                self.ctx.refresh_auth_urls()
                start = self.start_cloudflare()
                if not start.get("ok"):
                    raise IngressError(start.get("error") or "cloudflared failed to start")
                if dns_plan:
                    path, values = dns_plan
                    attempted_dns_creation = True
                    result = self._cloudflare_api("POST", path, json=values)
                    record_id = str((result or {}).get("id") or "")
                    if not CLOUDFLARE_ID.fullmatch(record_id):
                        raise IngressError("Cloudflare returned no DNS record ID. Check the zone before retrying.")
                    dns_record = path, record_id, values

                nonce, expected = secrets.token_urlsafe(18), secrets.token_urlsafe(18)
                if strict:
                    self._cloudflare_probe = nonce, expected
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    if not self.cloudflared_pid():
                        errs = self._log_errors(3)
                        raise IngressError(errs[-1] if errs else "cloudflared exited")
                    health = (self._verify_cloudflare_hostname(host, nonce, expected) if strict else
                              http_health(f"https://{host}/healthz", timeout=4))
                    if health["ok"]:
                        break
                    time.sleep(2)
                if not (health and health["ok"]) and (strict or not self._log_has_connection()):
                    raise IngressError((health or {}).get("error") or "The tunnel did not become healthy within 20 seconds.")
            except (OSError, ValueError, RuntimeError) as exc:
                self._cloudflare_probe = None
                problems = self._rollback_cloudflare_change(prev, bool(pid and prev.get("enabled")),
                                                            original_yml, bool(tid), dns_record)
                if attempted_dns_creation and dns_record is None:
                    problems.append("Cloudflare did not return a record ID. Check the zone for a new record")
                failure = _clip(exc, 400)
                self._last_error["cloudflare"] = failure
                rollback = f"Rollback incomplete: {', '.join(problems)}." if problems else "Previous configuration restored."
                raise IngressError(f"Cloudflare apply failed. {rollback} {failure}") from exc
            finally:
                self._cloudflare_probe = None
            verification = {"state": "ok" if health and health.get("ok") else "unverified", "health": health}
            if verification["state"] == "unverified":
                verification["note"] = "Connector registered with Cloudflare. Public HTTPS has not been verified."
            reconnect = {"url": f"https://{host}/mcp", "previous_hostname": previous_host} if changed else None
            return {"ok": True, "verification": verification, "reconnect": reconnect,
                    "dns_created": dns_record is not None, "cloudflare": self.cloudflare_status(check_health=False)}

    def list_tunnels(self) -> dict[str, Any]:
        """``cloudflared tunnel list --output json`` as {ok, tunnels:[{id_prefix,id,name,created_at,connections}]}."""
        res = _run(["cloudflared", "tunnel", "list", "--output", "json"], timeout=20)
        if not res["ok"]:
            return {"ok": False, "error": _clip(res["stderr"] or "cloudflared tunnel list failed", 400)}
        try:
            rows = json.loads(res["stdout"] or "[]")
        except (json.JSONDecodeError, ValueError):
            return {"ok": False, "error": "unexpected cloudflared output"}
        tunnels = []
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict):
                tunnels.append({"id": row.get("id"), "id_prefix": str(row.get("id") or "")[:8], "name": row.get("name"),
                                "created_at": row.get("created_at"), "connections": len(row.get("connections") or [])})
        return {"ok": True, "tunnels": tunnels[:200]}

    def create_tunnel(self, name: str) -> dict[str, Any]:
        """``cloudflared tunnel create NAME``; returns {ok, id, name, credentials_file_present}. Never returns credentials."""
        if not TUNNEL_NAME_RE.match(str(name or "")):
            return {"ok": False, "error": "tunnel name must be 1-63 letters, digits, '.', '_' or '-'"}
        res = _run(["cloudflared", "tunnel", "--output", "json", "create", str(name)], timeout=30)
        if not res["ok"]:
            return {"ok": False, "error": _clip(res["stderr"] or res["stdout"] or "cloudflared tunnel create failed", 400)}
        tid = None
        try:
            doc = json.loads(res["stdout"] or "{}")
            tid = doc.get("id") if isinstance(doc, dict) else None
        except (json.JSONDecodeError, ValueError):
            pass
        if not tid:
            m = re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", res["stdout"] + res["stderr"], re.I)
            tid = m.group(0) if m else None
        return {"ok": bool(tid), "id": tid, "name": name, "error": None if tid else "could not parse tunnel id",
                "credentials_file_present": bool(tid) and (self.home / ".cloudflared" / f"{tid}.json").is_file()}

    def route_dns(self, tunnel_id: str, hostname: str) -> dict[str, Any]:
        """``cloudflared tunnel route dns ID HOSTNAME`` as {ok, output|error}."""
        if not UUID_RE.match(str(tunnel_id or "")):
            return {"ok": False, "error": "tunnel_id must be a tunnel UUID"}
        if not FQDN_RE.match(str(hostname or "")):
            return {"ok": False, "error": "hostname must be a fully-qualified domain name"}
        res = _run(["cloudflared", "tunnel", "route", "dns", str(tunnel_id), str(hostname)], timeout=30)
        if not res["ok"]:
            return {"ok": False, "error": _clip(res["stderr"] or res["stdout"] or "route dns failed", 400)}
        return {"ok": True, "output": _clip(res["stderr"] + res["stdout"], 400)}

    # ---------------------------------------------------------------- aggregate status
    def status(self, check_health: bool = True) -> dict[str, Any]:
        """Ingress status as documented for ``GET /api/admin/ingress``."""
        local = (self.ctx.config.data or {}).get("ingress", {}).get("local", {}) or {}
        return {
            "local": {"enabled": bool(local.get("enabled", True)), "url": f"http://127.0.0.1:{self.local_port}",
                      "bind": (self.ctx.config.data or {}).get("bind"), "exposure": "local"},
            "ngrok": self.ngrok_status(check_health=check_health),
            "cloudflare": self.cloudflare_status(check_health=check_health),
            "tailscale": self.tailscale_status(check_health=check_health),
        }

    def ensure_started(self) -> dict[str, Any]:
        """Start each configured owned agent. Never change external ingress routes."""
        results = {}
        for name, start in (("cloudflare", self.start_cloudflare), ("ngrok", self.start_ngrok)):
            if not self._cfg(name).get("enabled"):
                continue
            try:
                results[name] = start()
            except Exception as exc:  # noqa: BLE001
                self._last_error[name] = _clip(str(exc), 300)
                results[name] = {"ok": False, "error": self._last_error[name]}
        errors = [r.get("error") or "Ingress agent failed to start" for r in results.values() if not r.get("ok")]
        return {"ok": not errors, "providers": results, **({"error": "; ".join(errors)} if errors else {})}

    # ---------------------------------------------------------------- diagnostics
    def _local_port_check(self) -> dict[str, Any]:
        try:
            with socket.create_connection(("127.0.0.1", self.local_port), timeout=2):
                return {"name": "Local listener", "ok": True, "detail": f"127.0.0.1:{self.local_port} accepts connections",
                        "fix": None}
        except OSError as exc:
            return {"name": "Local listener", "ok": False, "detail": f"127.0.0.1:{self.local_port}: {exc}",
                    "fix": "Start Loopback (loopback start) and check server.log"}

    def diagnostics(self, name: str) -> list[dict[str, Any]]:
        """Human-readable checks ``[{name, ok, detail, fix}]`` for 'cloudflare' or 'tailscale'."""
        if name == "ngrok":
            status = self.ngrok_status(False)
            return [{"name": "ngrok installed", "ok": status["installed"], "detail": "Official ngrok agent required"},
                    {"name": "Owned process", "ok": status["running"], "detail": status["status"]},
                    {"name": "Stable hostname", "ok": bool(status["hostname"]), "detail": status["hostname"] or "Configure your reserved ngrok hostname"}]
        if name == "cloudflare":
            return self._cloudflare_diagnostics()
        if name == "tailscale":
            return self._tailscale_diagnostics()
        raise KeyError(f"unknown ingress: {name}")

    def _cloudflare_diagnostics(self) -> list[dict[str, Any]]:
        cfg = self._cfg("cloudflare")
        checks: list[dict[str, Any]] = []
        installed = bool(find_cloudflared(self.home))
        ver = _run(["cloudflared", "--version"], timeout=5) if installed else {}
        checks.append({"name": "cloudflared installed", "ok": installed,
                       "detail": _clip(ver.get("stdout") or ver.get("stderr") or "", 120) if installed else "not found in PATH",
                       "fix": None if installed else "Install cloudflared: https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/"})
        tid = str(cfg.get("tunnel_id") or "")
        cert = (self.home / ".cloudflared" / "cert.pem").is_file()
        # Running an existing tunnel needs its credentials, not an origin certificate.
        checks.append({"name": "Cloudflare login (cert.pem)", "ok": True,
                       "detail": "origin certificate present" if cert else "not needed to run an existing tunnel",
                       "fix": None})
        if cfg.get("token_file"):
            tf = self._expand(cfg["token_file"])
            ok = tf.is_file() and os.access(tf, os.R_OK)
            checks.append({"name": "Tunnel token file", "ok": ok, "detail": "present and readable" if ok else "missing or unreadable",
                           "fix": None if ok else "Save the tunnel token to a file (mode 0600) and set token_file"})
        elif cfg.get("config_file"):
            conf = self._expand(cfg["config_file"])
            ok = conf.is_file() and os.access(conf, os.R_OK)
            checks.append({"name": "Tunnel config", "ok": ok,
                           "detail": "existing config readable; cloudflared validates its credentials at startup" if ok else "missing or unreadable",
                           "fix": None if ok else "Restore the saved config file or import another with loopback up --cloudflare-config PATH --host HOST"})
        elif tid:
            creds = (self.home / ".cloudflared" / f"{tid}.json").is_file()
            checks.append({"name": "Tunnel credentials", "ok": creds,
                           "detail": f"credentials for tunnel {tid[:8]}… {'present' if creds else 'missing'}",
                           "fix": None if creds else "Run: cloudflared tunnel create <name> (or provide token_file)"})
            conf = Path(cfg.get("config_file") or self.yml_path).is_file()
            checks.append({"name": "Tunnel config", "ok": conf, "detail": "cloudflared.yml present" if conf else "cloudflared.yml missing",
                           "fix": None if conf else "Re-save the Cloudflare settings in the dashboard"})
        else:
            checks.append({"name": "Tunnel credentials", "ok": False, "detail": "no tunnel_id or token_file configured",
                           "fix": "Configure a named tunnel id or a token file"})
        pid = self.cloudflared_pid()
        errs = self._log_errors(3)
        checks.append({"name": "Tunnel process", "ok": bool(pid),
                       "detail": f"running (pid {pid})" if pid else ("stopped" + (f": {errs[-1]}" if errs else "")),
                       "fix": None if pid else "Restart the tunnel from the dashboard; see cloudflared.log"})
        if pid:
            conn = self._log_has_connection()
            checks.append({"name": "Edge connection", "ok": conn,
                           "detail": "tunnel connection registered" if conn else "no registered connection in recent log",
                           "fix": None if conn else "Check outbound connectivity to Cloudflare (port 7844) and the token/credentials"})
        checks.append(self._local_port_check())
        host = cfg.get("hostname")
        if host:
            addrs = resolve(str(host))
            cf_ok = bool(addrs) and all(_in_nets(a, CLOUDFLARE_NETS) for a in addrs)
            checks.append({"name": "DNS", "ok": cf_ok,
                           "detail": (f"{host} -> {', '.join(addrs[:4])}" + ("" if cf_ok else " (not Cloudflare edge addresses)")) if addrs else f"{host} does not resolve",
                           "fix": None if cf_ok else (f"Run: cloudflared tunnel route dns {tid[:8] + '…' if tid else '<tunnel>'} {host} "
                                                      "(or create a proxied CNAME to <tunnel-id>.cfargotunnel.com)")})
            if addrs:
                health = http_health(f"https://{host}/healthz")
                checks.append({"name": "Public health", "ok": health["ok"],
                               "detail": f"HTTP {health['status']} in {health['latency_ms']} ms" if health["status"] else health["error"],
                               "fix": None if health["ok"] else "Check the tunnel ingress rule points to the local listener"})
                cert_info = cert_days_left(str(host))
                checks.append({"name": "TLS certificate", "ok": bool(cert_info["ok"]),
                               "detail": (f"{cert_info['days_left']} days left (issuer {cert_info.get('issuer') or 'unknown'})"
                                          if cert_info.get("days_left") is not None else cert_info.get("error")),
                               "days_left": cert_info.get("days_left"),
                               "fix": None if cert_info["ok"] else "Check the Cloudflare edge certificate for this hostname"})
        else:
            checks.append({"name": "Hostname", "ok": False, "detail": "no public hostname configured",
                           "fix": "Set a hostname in the Cloudflare ingress settings"})
        exposure = "access-protected" if cfg.get("access_policy") == "cloudflare-access" else "public"
        checks.append({"name": "Exposure", "ok": True, "detail": f"{exposure}: a Cloudflare tunnel is reachable from the "
                       "internet; clients still authenticate with Loopback OAuth/API tokens", "fix": None})
        return checks

    def _tailscale_diagnostics(self) -> list[dict[str, Any]]:
        cfg = self._cfg("tailscale")
        mode = cfg.get("mode") or "serve"
        port = int(cfg.get("https_port") or 443)
        checks: list[dict[str, Any]] = []
        installed = bool(shutil.which("tailscale"))
        checks.append({"name": "tailscale installed", "ok": installed,
                       "detail": "found in PATH" if installed else "not found in PATH",
                       "fix": None if installed else "Install Tailscale: https://tailscale.com/download"})
        if not installed:
            checks.append(self._local_port_check())
            return checks
        st = self._tailscale_status() or {}
        state = st.get("BackendState")
        checks.append({"name": "Logged in", "ok": state not in (None, "NeedsLogin", "NoState"),
                       "detail": f"backend state: {state or 'unknown'}",
                       "fix": None if state not in (None, "NeedsLogin", "NoState") else "Run: tailscale up"})
        checks.append({"name": "Backend running", "ok": state == "Running", "detail": f"backend state: {state or 'unknown'}",
                       "fix": None if state == "Running" else "Run: tailscale up (or start tailscaled)"})
        dns = str((st.get("Self") or {}).get("DNSName") or "").rstrip(".")
        checks.append({"name": "MagicDNS name", "ok": bool(dns), "detail": dns or "no MagicDNS name",
                       "fix": None if dns else "Enable MagicDNS and HTTPS certificates in the Tailscale admin console"})
        serve = self._serve_status(port)
        active = serve["funnel_active"] if mode == "funnel" else serve["serve_active"]
        user = getattr(self.ctx.identity, "username", "") or "$USER"
        fix = None
        if not active:
            fix = (f"Re-apply from the dashboard. If tailscale reports 'Access denied', run: sudo tailscale set --operator={user}"
                   + ("; Funnel must also be allowed in the tailnet policy (nodeAttrs funnel)" if mode == "funnel" else ""))
        checks.append({"name": f"{mode.capitalize()} handler", "ok": bool(active),
                       "detail": (f"https://{serve['host_port']} -> {serve['proxy']}" if serve["serve_active"]
                                  else (f"port {port} serves another target ({serve['other_target']})" if serve.get("other_target")
                                        else f"no handler for port {port}")),
                       "fix": fix})
        if mode == "serve" and serve["funnel_active"]:
            checks.append({"name": "Exposure mismatch", "ok": False, "detail": "Funnel is enabled but configured mode is serve",
                           "fix": f"Run: tailscale funnel --https={port} off"})
        checks.append(self._local_port_check())
        if dns:
            sfx = "" if port == 443 else f":{port}"
            health = http_health(f"https://{dns}{sfx}/healthz")
            ok = bool(health["ok"])
            checks.append({"name": "Health via MagicDNS", "ok": ok or mode == "serve",
                           "detail": (f"HTTP {health['status']} in {health['latency_ms']} ms" if health["status"]
                                      else ("unverified from this host: " if mode == "serve" else "") + str(health["error"])),
                           "fix": None if ok or mode == "serve" else "Check Funnel is permitted and the handler is active"})
            cert_info = cert_days_left(dns, port)
            if cert_info.get("days_left") is not None or mode == "funnel":
                checks.append({"name": "TLS certificate", "ok": bool(cert_info["ok"]),
                               "detail": (f"{cert_info['days_left']} days left" if cert_info.get("days_left") is not None
                                          else cert_info.get("error")),
                               "days_left": cert_info.get("days_left"),
                               "fix": None if cert_info["ok"] else "Tailscale renews certificates automatically; check tailscaled logs"})
            addrs = resolve(dns)
            if addrs:
                in_tailnet = any(_in_nets(a, TAILSCALE_NETS) for a in addrs)
                checks.append({"name": "DNS", "ok": True, "detail": f"{dns} -> {', '.join(addrs[:4])}"
                               + (" (tailnet address)" if in_tailnet else " (public Funnel relay)"), "fix": None})
        checks.append({"name": "Exposure", "ok": True,
                       "detail": "public: anyone on the internet can reach the endpoint" if mode == "funnel"
                       else "tailnet: only devices allowed by your tailnet ACLs can reach the endpoint", "fix": None})
        return checks

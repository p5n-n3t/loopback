"""Bounded, read-only installer inventory. Never contacts an SSH target."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from optional_tools import find_cloudflared


def inventory(home: Path) -> dict[str, Any]:
    cloudflared = find_cloudflared(home)
    cert = home / ".cloudflared" / "cert.pem"
    result: dict[str, Any] = {
        "binaries": {**{name: bool(shutil.which(name)) for name in ("tailscale", "ngrok", "ssh")},
                     "cloudflared": bool(cloudflared)},
        "cloudflare_auth": ("not-installed" if not cloudflared else
                            "certificate-present" if cert.is_file() and not cert.is_symlink() else
                            "needs-oauth-login"),
        "tailscale": {"state": "not-installed", "routes": "unknown"},
        "ssh_aliases": [], "ssh_config": "not-found", "scope": "local read-only; no remote connections",
        "cloudflare_configs": [],
    }
    for root in (home / ".cloudflared", home / ".config" / "cloudflared", home / ".config" / "loopback"):
        for name in ("loopback.yml", "config.yml", "config.yaml", "cloudflared.yml"):
            path = root / name
            if path.is_file() and not path.is_symlink():
                result["cloudflare_configs"].append(str(path))
    if result["binaries"]["tailscale"]:
        for command, field in ((["status", "--json"], "state"), (["serve", "status", "--json"], "routes")):
            try:
                proc = subprocess.run(["tailscale", *command], capture_output=True, text=True, timeout=4)
                data = json.loads(proc.stdout)
                # A logged-out daemon can emit useful JSON and exit nonzero.
                if not isinstance(data, dict) or (proc.returncode and not (
                        field == "state" and data.get("BackendState") == "NeedsLogin")):
                    result["tailscale"][field] = "unavailable"
                    continue
                if field == "state":
                    result["tailscale"].update(state=str(data.get("BackendState") or "unknown"),
                                               peers=len(data.get("Peer") or {}))
                else:
                    result["tailscale"]["routes"] = "present" if data.get("Web") or data.get("TCP") else "none observed"
            except (OSError, TypeError, ValueError, subprocess.TimeoutExpired):
                result["tailscale"][field] = "unavailable"
    try:
        cfg = home / ".ssh" / "config"
        # Only Host aliases enter the report. No keys, options, addresses or proxy commands are copied.
        with cfg.open(encoding="utf-8") as stream:
            for number, line in enumerate(stream):
                if number > 10000:
                    break
                match = re.match(r"^\s*Host\s+(.+?)(?:\s+#.*)?$", line, re.I)
                if match:
                    result["ssh_aliases"].extend(alias for alias in match[1].split()
                                                 if re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", alias))
        result["ssh_aliases"] = sorted(set(result["ssh_aliases"]))[:100]
        result["ssh_config"] = "read"
    except FileNotFoundError:
        pass
    except OSError:
        result["ssh_config"] = "unavailable"
    return result


def cloudflare_tunnel_id(prefix: list[str], name: str) -> str | None:
    """Return the unique active tunnel ID after a successful inventory."""
    try:
        result = subprocess.run([*prefix, "list", "--output", "json", "--name", name], stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=30, text=True)
    except (OSError, subprocess.TimeoutExpired, KeyboardInterrupt):
        raise ValueError("Cloudflare tunnel listing was unavailable or interrupted.") from None
    if result.returncode:
        raise ValueError("Cloudflare tunnel listing failed.")
    try:
        rows = json.loads(result.stdout)
    except (ValueError, TypeError):
        raise ValueError("Cloudflare returned an invalid tunnel inventory.") from None
    if rows is None:  # cloudflared serializes its empty Go slice as JSON null.
        return None
    if not isinstance(rows, list) or any(not isinstance(row, dict) or not isinstance(row.get("name"), str)
                                         for row in rows):
        raise ValueError("Cloudflare returned an invalid tunnel inventory.")
    matches = [row.get("id") for row in rows if row["name"] == name]
    if not matches:
        return None
    if len(matches) != 1 or not isinstance(matches[0], str) or not re.fullmatch(
            r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", matches[0], re.I):
        raise ValueError(f"Cloudflare returned an ambiguous or invalid ID for tunnel {name}.")
    return matches[0].lower()


def verify_cloudflare_config(path: Path, host: str, port: int) -> None:
    """Delegate YAML and route matching to cloudflared without launching a tunnel."""
    if not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
        raise ValueError("Select a readable Cloudflare configuration smaller than 2 MiB")
    binary = find_cloudflared()
    if not binary:
        raise ValueError("cloudflared is required to validate the existing YAML")
    from config import HOSTNAME_RE

    if not HOSTNAME_RE.fullmatch(host) or "." not in host:
        raise ValueError("Provide the existing hostname with --host")
    prefix = [binary, "tunnel", "--config", str(path), "ingress"]
    # Report only the predeclared route, never arbitrary YAML or credentials.
    def check(*args):
        try:
            result = subprocess.run([*prefix, *args], stdin=subprocess.DEVNULL, capture_output=True,
                                    timeout=10, text=True, errors="replace")
        except (OSError, subprocess.TimeoutExpired):
            raise ValueError("Cloudflare configuration validation unavailable") from None
        if result.returncode:
            raise ValueError("cloudflared rejected this ingress configuration")
        return result.stdout

    check("validate")
    for route in ("/admin", "/admin/login", "/admin/static/app.js", "/api/admin/session", "/mcp", "/healthz",
                  "/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server",
                  "/oauth/authorize", "/oauth/token", "/oauth/register", "/oauth/revoke"):
        matched = check("rule", "https://" + host + route)
        service = re.search(r"(?m)^\s*service:\s*(\S+)", matched)
        if not service or service[1].rstrip("/") not in {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}:
            raise ValueError(f"Cloudflare rule for {route} must point at the gateway on loopback port {port}")

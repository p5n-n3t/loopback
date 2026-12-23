#!/usr/bin/env python3
"""Oracle lab smoke client – compact standalone."""
import argparse, base64, hashlib, json, os, re, secrets, sys, urllib.parse as up
from pathlib import Path
try:
    import httpx
except ImportError:
    sys.exit("httpx required: pip install httpx")

APPROVED = "https://loopback-lab.ziopsyop.tech"
LAB_DEVICE = "loopback-arm-lab"
LOCAL = "http://127.0.0.1:2026"
MCP_H = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-06-18"}
CDIR = Path(os.environ.get("LB_CRED_DIR", Path.home() / ".config" / "loopback"))
results: list[str] = []

def cred(name: str) -> str:
    p = CDIR / name
    if not p.is_file() or p.is_symlink(): sys.exit("Missing dedicated lab credential file")
    if p.stat().st_mode & 0o177: sys.exit(f"Credential file not mode 0600: {p}")
    return p.read_text().strip()

def chk(label: str, ok: bool, note: str = "") -> bool:
    tag = "PASS" if ok else "FAIL"
    results.append(tag)
    print(f"[{tag}] {label}" + (f" – {note}" if note and not ok else ""))
    return ok

def unk(label: str, note: str = "") -> None:
    results.append("UNKNOWN")
    print(f"[UNKNOWN] {label}" + (f" – {note}" if note else ""))

def consent_fields(html: str):
    r = re.search(r'name="request_id"[^>]*value="([^"]+)"', html)
    c2 = re.search(r'name="csrf"[^>]*value="([^"]+)"', html)
    return (r.group(1) if r else None), (c2.group(1) if c2 else None)

def sse_or_json(r) -> dict:
    if "text/event-stream" in r.headers.get("content-type", ""):
        lines = [l[5:] for l in r.text.splitlines() if l.startswith("data:")]
        return json.loads(lines[0]) if lines else {}
    return r.json()

def main() -> None:
    ap = argparse.ArgumentParser(description="Oracle lab smoke client")
    ap.add_argument("--base", default=APPROVED)
    b = ap.parse_args().base.rstrip("/")
    parsed = up.urlparse(b)
    ts_base = os.getenv("LB_APPROVED_TAILSCALE_URL")
    if b not in {APPROVED, LOCAL} and not (
        b == ts_base and parsed.scheme == "https" and parsed.hostname
        and re.fullmatch(rf"{re.escape(LAB_DEVICE)}(?:-[0-9]+)?\.[a-z0-9.-]+\.ts\.net", parsed.hostname)
        and not parsed.username and not parsed.password and not parsed.path
    ):
        sys.exit("URL does not identify the authorized lab endpoint")
    provider = "Cloudflare" if b == APPROVED else "Local" if b == LOCAL else "Tailscale Serve"
    host = parsed.netloc
    redirect = f"{LOCAL}/lab-callback"
    resource = b + "/mcp"
    conn_key = cred("connector-key")
    username, password = cred("dashboard-username"), cred("dashboard-password")

    with httpx.Client(base_url=b, timeout=20, follow_redirects=False, trust_env=False) as c:
        try:
            chk("healthz", c.get("/healthz").status_code == 200)
        except Exception as e:
            chk("healthz", False, type(e).__name__); sys.exit(1)
        try:
            r = c.get("/admin/login")
            chk("login page provider and hostname", r.status_code == 200 and
                f'data-testid="endpoint-provider">{provider}</b>' in r.text and
                f"<code>{host}</code>" in r.text)
            r = c.post("/admin/login", data={"username": username, "credential": password, "next": "/admin"})
            if not chk("dashboard sign-in", r.status_code == 303 and r.headers.get("location") == "/admin"):
                raise RuntimeError
            session = c.get("/api/admin/session")
            chk("dashboard session endpoint identity", session.status_code == 200 and
                session.json().get("endpoint") == {"provider": provider, "host": host})
            chk("dashboard logout", c.get("/admin/logout").status_code == 303)
            chk("dashboard session revoked", c.get("/api/admin/session").status_code == 401)
            c.cookies.clear()
        except Exception as e:
            unk("dashboard authentication", type(e).__name__)
        try:
            r = c.post("/mcp", headers=MCP_H, json={"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})
            chk("MCP unauthorized 401", r.status_code == 401)
        except Exception as e:
            chk("MCP unauthorized 401", False, type(e).__name__)
        try:
            reg_r = c.post("/oauth/register", json={"redirect_uris": [redirect],
                "client_name": "oracle-smoke", "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"]})
            if not chk("DCR 201", reg_r.status_code == 201, f"got {reg_r.status_code}"): raise RuntimeError
            reg = reg_r.json()
            verifier = secrets.token_urlsafe(48)
            chal = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
            ar = c.get("/oauth/authorize", params={"client_id": reg["client_id"], "redirect_uri": redirect,
                "response_type": "code", "code_challenge": chal, "code_challenge_method": "S256",
                "resource": resource, "scope": "loopback:read", "state": "oracle"})
            chk("authorize page", ar.status_code == 200)
            rid, csrf = consent_fields(ar.text)
            if not rid: raise RuntimeError("No consent form fields in authorize response")
            consent = c.post("/oauth/authorize", data={"request_id": rid, "csrf": csrf,
                "decision": "approve", "credential": conn_key})
            chk("consent 302", consent.status_code == 302)
            loc = consent.headers.get("location", "")
            ploc = up.urlparse(loc)
            chk("exact callback", loc.split("?", 1)[0] == redirect and up.parse_qs(ploc.query).get("state") == ["oracle"])
            code = (up.parse_qs(ploc.query).get("code") or [None])[0]
            if not chk("auth code received", bool(code)): raise RuntimeError("No code in redirect")
            tok = c.post("/oauth/token", data={"grant_type": "authorization_code", "code": code,
                "code_verifier": verifier, "redirect_uri": redirect, "resource": resource,
                "client_id": reg["client_id"]}).json()
            if not chk("token exchange", bool(tok.get("access_token"))): raise RuntimeError("No access_token")
            headers = {**MCP_H, "Authorization": f"Bearer {tok['access_token']}"}
            initial = sse_or_json(c.post("/mcp", headers=headers,
                json={"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                    "protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"oracle-lab","version":"1"}}}))
            chk("authenticated MCP initialize", bool(initial.get("result", {}).get("protocolVersion")))
            pl = sse_or_json(c.post("/mcp", headers=headers,
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}))
            chk("MCP tools/list scoped", bool((pl.get("result") or {}).get("tools")))
            machine = sse_or_json(c.post("/mcp", headers=headers,
                json={"jsonrpc":"2.0","id":3,"method":"tools/call",
                      "params":{"name":"machine_info","arguments":{}}}))
            chk("MCP machine_info", bool(machine.get("result")) and not machine["result"].get("isError"))
            tok2 = c.post("/oauth/token", data={"grant_type": "refresh_token",
                "refresh_token": tok["refresh_token"], "resource": resource,
                "client_id": reg["client_id"]}).json()
            chk("token refresh", bool(tok2.get("access_token")))
            if not tok2.get("refresh_token"):
                raise RuntimeError("Refresh token missing")
            rev = c.post("/oauth/revoke", data={"token": tok2["refresh_token"],
                "token_type_hint": "refresh_token", "client_id": reg["client_id"]})
            chk("token family revoke", rev.status_code == 200)
            denied = c.post("/mcp", headers={**MCP_H, "Authorization": f"Bearer {tok2['access_token']}"},
                            json={"jsonrpc":"2.0","id":4,"method":"tools/list","params":{}})
            chk("revoked access rejected", denied.status_code == 401)
        except RuntimeError:
            pass
        except Exception as e:
            unk("OAuth/MCP flow", type(e).__name__)
    p, f, u = results.count("PASS"), results.count("FAIL"), results.count("UNKNOWN")
    print(f"\nSummary: {p} PASS  {f} FAIL  {u} UNKNOWN")
    sys.exit(0 if f == 0 and u == 0 else 1)

if __name__ == "__main__":
    main()

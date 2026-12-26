"""HTTP surface for authentication: OAuth 2.1 AS endpoints, RFC 9728 metadata,
dashboard login/enrollment and session helpers.

Credentials are only ever accepted in POST bodies or headers, never in query
strings. Error responses before client/redirect validation are returned
directly (never redirected) per OAuth 2.1 §4.1.2.1.
"""
from __future__ import annotations

import base64
import hashlib
import html
import ipaddress
import json
import socket
import urllib.parse
from pathlib import Path
from typing import Any

import httpx
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from auth import (
    CLIENT_AUTH_METHODS,
    DEFAULT_CLIENT_SCOPES,
    SCOPES,
    SUPPORTED_GRANT_TYPES,
    AuthError,
    b64url,
    normalize_scopes,
    redirect_uri_matches,
    scope_string,
)
from context import AppContext

SESSION_COOKIE = "loopback_admin"
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


# --------------------------------------------------------------------------- helpers
def client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    if peer in {"127.0.0.1", "::1"}:
        # A configured loopback proxy supplies a rate-limit hint. It is not an
        # authenticated machine or principal identity.
        candidates = (request.headers.get("cf-connecting-ip", ""),
                      request.headers.get("x-forwarded-for", "").split(",")[0])
        for candidate in candidates:
            try:
                return str(ipaddress.ip_address(candidate.strip()))
            except ValueError:
                continue
    return peer[:64]


def request_base(ctx: AppContext, request: Request) -> str:
    """Pick the issuer/base URL matching the Host header, falling back to primary."""
    host = (request.headers.get("host") or "").strip().lower()
    for base in ctx.auth.base_urls:
        parsed = urllib.parse.urlparse(base)
        if parsed.netloc == host or (parsed.scheme == "https" and parsed.port is None and host == f"{parsed.netloc}:443"):
            return base
    return ctx.auth.base_urls[0]


def is_secure_request(ctx: AppContext, request: Request) -> bool:
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    return proto == "https"


def session_from_request(ctx: AppContext, request: Request) -> dict[str, Any] | None:
    return ctx.auth.get_session(request.cookies.get(SESSION_COOKIE))


def csrf_ok(session: dict[str, Any] | None, request: Request, supplied: str | None = None) -> bool:
    if not session:
        return False
    token = supplied if supplied is not None else request.headers.get("x-loopback-csrf", "")
    if not token or token != session["csrf"]:
        return False
    site = request.headers.get("sec-fetch-site")
    if site and site not in {"same-origin", "none"}:
        return False
    return True


def www_authenticate(ctx: AppContext, request: Request, *, error: str | None = None, scope: str | None = None,
                     description: str | None = None) -> str:
    base = request_base(ctx, request)
    parts = ['realm="loopback"', f'resource_metadata="{base}/.well-known/oauth-protected-resource/mcp"']
    if error:
        parts.append(f'error="{error}"')
    if scope:
        parts.append(f'scope="{scope}"')
    if description:
        parts.append(f'error_description="{description}"')
    return "Bearer " + ", ".join(parts)


def unauthorized(ctx: AppContext, request: Request, *, error: str | None = None, description: str | None = None,
                 scope: str | None = None) -> JSONResponse:
    return JSONResponse({"error": error or "invalid_token", "error_description": description or "authentication required"},
                        status_code=401, headers={"WWW-Authenticate": www_authenticate(ctx, request, error=error, scope=scope, description=description), **NO_STORE})


def forbidden_scope(ctx: AppContext, request: Request, required: str, description: str) -> JSONResponse:
    scope_label = SCOPES.get(required, required)
    body = {
        "error": "insufficient_scope",
        "error_description": description,
        "scope": required,
        "scope_description": scope_label,
        "scope_hint": (
            f"To perform this action your token must include the '{required}' scope. "
            f"Create a new API token with this scope from the dashboard, or reauthorize "
            f"your OAuth client to request '{required}'."
        ),
    }
    return JSONResponse(body, status_code=403,
                        headers={"WWW-Authenticate": www_authenticate(ctx, request, error="insufficient_scope", scope=required, description=description), **NO_STORE})


def oauth_error(error: str, description: str = "", status: int = 400,
                headers: dict[str, str] | None = None) -> JSONResponse:
    body: dict[str, Any] = {"error": error}
    if description:
        body["error_description"] = description
    return JSONResponse(body, status_code=status, headers={**NO_STORE, **(headers or {})})


# --------------------------------------------------------------------------- HTML
_STYLE = """
:root{--bg:#ffffff;--bg2:#fafafa;--panel:#ffffff;--line:#e6e6e6;--text:#171717;--muted:#6e6e6e;--accent:#171717;--accent-ink:#ffffff;--bad:#c93f45;--bad-soft:#fdf2f4;--ok:#19804a;--info:#356cda;--brand-soft:#fff5ec;--grad:linear-gradient(135deg,#FFF0A8 0%,#FFB249 33%,#FF6B68 67%,#EA55B9 100%);--sans:Inter,"Inter Variable",system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif}
@media(prefers-color-scheme:dark){:root{--bg:#141414;--bg2:#191919;--panel:#191919;--line:#2b2b2b;--text:#eeeeee;--muted:#ababab;--accent:#eeeeee;--accent-ink:#171717;--bad:#ef9294;--bad-soft:#332125;--ok:#75d399;--info:#a5bcff;--brand-soft:#2a211c}}
*{box-sizing:border-box}html{color-scheme:light dark}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--text);font:14px/1.5 var(--sans);padding:24px;-webkit-font-smoothing:antialiased}
body::before{content:"";position:fixed;inset:auto -20vw -30vh auto;width:60vw;height:60vh;background:var(--grad);opacity:.08;filter:blur(80px);pointer-events:none}
.card{position:relative;width:min(440px,100%);background:var(--panel);border:1px solid var(--line);border-radius:20px;padding:32px 28px 26px;box-shadow:0 20px 60px #0000000f}
.brand{display:flex;align-items:center;gap:10px;margin-bottom:22px;letter-spacing:0;font-size:12px;font-weight:600;color:var(--muted)}
.brand img{display:block}.brand .symbol{width:36px;height:36px}.brand .wordmark{height:32px;width:auto}.brand .ctx{margin-left:auto;font-size:11px;text-transform:uppercase;letter-spacing:.08em}
h1{font-size:22px;letter-spacing:-.5px;margin:0 0 6px;font-weight:700}h1::after{content:"";display:block;width:28px;height:3px;border-radius:3px;background:var(--grad);margin-top:8px}
p{color:var(--muted);margin:6px 0 14px}
label{display:block;font-size:12px;font-weight:600;margin:14px 0 6px;color:var(--muted)}input{width:100%;padding:11px 13px;border:1px solid var(--line);border-radius:10px;background:var(--bg);color:var(--text);font:inherit}
input:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px var(--brand-soft)}
button{width:100%;margin-top:18px;padding:12px 18px;border:1px solid var(--accent);border-radius:999px;background:var(--accent);color:var(--accent-ink);font:600 14px/1 var(--sans);cursor:pointer;transition:filter .12s}
button:hover{filter:brightness(1.12)}button:focus-visible{outline:none;box-shadow:0 0 0 2px var(--bg),0 0 0 4px #FF6B68}
button.secondary{background:transparent;color:var(--muted);border-color:var(--line);margin-top:10px}
.err{padding:10px 12px;border:1px solid var(--bad);background:var(--bad-soft);border-radius:10px;color:var(--bad);margin:12px 0;font-weight:500}
.meta{display:grid;grid-template-columns:96px 1fr;gap:6px 12px;padding:12px 14px;border:1px solid var(--line);border-radius:12px;font-size:13px;margin:14px 0;background:var(--bg2)}
.meta b{color:var(--muted);font-weight:600}.meta span{overflow-wrap:anywhere}ul.scopes{margin:0;padding:0 0 0 18px;font-size:13px;color:var(--muted)}ul.scopes code{color:var(--text)}.scope-id{font-size:11.5px;color:var(--muted);margin-left:3px}
.small{font-size:12px;color:var(--muted);margin-top:18px;overflow-wrap:anywhere}code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px}a{color:var(--info)}
@media(max-width:480px){body{padding:12px;align-items:start}.card{padding:24px 18px 20px;border-radius:16px}.brand .ctx{display:none}}
@media(prefers-reduced-motion:reduce){*{transition:none!important}}
"""

BRAND_SYMBOL = "/admin/static/loopback-symbol.png"
BRAND_WORDMARK = "/admin/static/loopback-wordmark.png"


def _brand(context: str = "") -> str:
    ctx = f'<span class="ctx">{html.escape(context)}</span>' if context else ""
    if not (Path(__file__).resolve().parent / "static" / "loopback-wordmark.png").is_file():
        return f'<div class="brand" data-testid="brand"><strong>Loopback</strong>{ctx}</div>'
    return (f'<div class="brand" data-testid="brand"><img class="symbol" src="{BRAND_SYMBOL}" alt="" width="36" height="36">'
            f'<img class="wordmark" src="{BRAND_WORDMARK}" alt="Loopback" height="32">{ctx}</div>')


def _page(title: str, body: str) -> str:
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><title>{html.escape(title)}</title><style>{_STYLE}</style></head><body><main class="card">{body}</main></body></html>"""


def render_worker_connection(name: str, endpoint: str) -> str:
    return _page("Loopback · Service connection", f"""{_brand("Service")}
<h1>Service access is ready</h1><p>Connect to <b>{html.escape(name)}</b> from your MCP client.</p>
<label for="mcp-url">MCP URL</label><input id="mcp-url" value="{html.escape(endpoint, quote=True)}" readonly>
<p class="small">Add this URL to your MCP client and choose OAuth. Authorize with this service's password.</p>
<p class="small">This worker serves only its configured MCP upstream. Manage its service settings from the controller.</p>
<a href="/admin/logout">Sign out</a>""")


def render_login(host: str, error: str = "", next_path: str = "/admin", password_set: bool = True,
                 provider: str = "Dashboard") -> str:
    err = f'<div class="err">{html.escape(error)}</div>' if error else ""
    hint = ("Sign in with your dashboard username and password. Older installations can leave the username empty until they set one. Use the machine token for recovery." if password_set
            else "No dashboard password is set yet. Run <code>loopback auth enroll</code> on this machine to open the one-time setup link, or sign in with the machine token for recovery.")
    return _page("Loopback · Sign in", f"""{_brand("Dashboard")}<h1>Sign in</h1><p>{hint}</p>{err}
<form method="post" action="/admin/login" autocomplete="off"><input type="hidden" name="next" value="{html.escape(next_path, quote=True)}">
<label for="username">Dashboard username</label><input id="username" name="username" autocomplete="username">
<label for="credential">Password or machine token</label><input id="credential" type="password" name="credential" autocomplete="current-password" autofocus required>
<button>Open dashboard</button></form><div class="small"><b data-testid="endpoint-provider">{html.escape(provider)}</b> · <code>{html.escape(host)}</code></div>""")


def render_enroll(error: str = "") -> str:
    err = f'<div class="err">{html.escape(error)}</div>' if error else ""
    return _page("Loopback · First-run setup", f"""{_brand("Setup")}<h1>Create the dashboard password</h1>
<p>This one-time link came from <code>loopback auth enroll</code>. Choose a password (10+ characters). The machine token remains a local recovery credential.</p>{err}
<form method="post" action="/admin/enroll" id="f" autocomplete="off"><input type="hidden" name="code" id="code">
<label for="p1">New password</label><input id="p1" type="password" name="password" minlength="10" autocomplete="new-password" required autofocus>
<label for="p2">Repeat password</label><input id="p2" type="password" name="password2" minlength="10" autocomplete="new-password" required>
<button>Save and open dashboard</button></form>
<script>document.getElementById('code').value=(location.hash||'').replace(/^#code=/,'');if(!document.getElementById('code').value){{document.getElementById('f').insertAdjacentHTML('afterbegin','<div class="err">The enrollment code is missing from the link. Run loopback auth enroll again.</div>')}}</script>""")


def render_consent(*, client_name: str, redirect_uri: str, scopes: list[str], host: str, request_id: str, csrf: str,
                   need_credential: bool, error: str = "") -> str:
    err = f'<div class="err">{html.escape(error)}</div>' if error else ""
    scope_items = "".join(
        f"<li>{html.escape(SCOPES.get(s, s))}"
        f"<span class=\"scope-id\">(<code>{html.escape(s)}</code>)</span></li>"
        for s in scopes
    )
    cred = ("" if not need_credential else
            '<label for="username">Dashboard username (for password sign-in)</label><input id="username" name="username" autocomplete="username"><label for="credential">Connector setup key, dashboard password, or machine token</label><input id="credential" type="password" name="credential" autocomplete="current-password" required>')
    return _page("Loopback · Authorize", f"""{_brand("Authorization")}<h1>Authorize {html.escape(client_name)}</h1>
<p>The client will receive a short-lived OAuth credential scoped to this Loopback instance. Your setup key, password, and machine token are never shared with it. Reuse the connector setup key here to authorize additional clients. Review the redirect and scopes before you approve.</p>{err}
<div class="meta"><b>Client</b><span>{html.escape(client_name)}</span><b>Redirect</b><span>{html.escape(redirect_uri)}</span><b>Resource</b><span>{html.escape(host)}</span></div>
<ul class="scopes">{scope_items}</ul>
<form method="post" action="/oauth/authorize" autocomplete="off"><input type="hidden" name="request_id" value="{html.escape(request_id, quote=True)}"><input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">{cred}
<button name="decision" value="approve">Approve</button><button name="decision" value="deny" class="secondary">Deny</button></form>""")


def render_message(title: str, text: str) -> str:
    return _page(f"Loopback · {title}", f'{_brand()}<h1>{html.escape(title)}</h1><p>{html.escape(text)}</p>')


# --------------------------------------------------------------------------- metadata
def _prm(ctx: AppContext, base: str) -> dict[str, Any]:
    return {
        "resource": f"{base}/mcp",
        "authorization_servers": [base],
        "scopes_supported": DEFAULT_CLIENT_SCOPES,
        "bearer_methods_supported": ["header"],
        "resource_name": "Loopback MCP",
        "resource_documentation": "https://github.com/p5n-n3t/loopback/blob/main/docs/AUTHENTICATION.md",
    }


def _as_metadata(ctx: AppContext, base: str) -> dict[str, Any]:
    auth_cfg = ctx.config.data.get("auth", {})
    meta = {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "revocation_endpoint": f"{base}/oauth/revoke",
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": list(SUPPORTED_GRANT_TYPES),
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": list(CLIENT_AUTH_METHODS),
        "revocation_endpoint_auth_methods_supported": list(CLIENT_AUTH_METHODS),
        "scopes_supported": list(SCOPES),
        "authorization_response_iss_parameter_supported": True,
        "client_id_metadata_document_supported": bool(auth_cfg.get("allow_client_id_metadata_documents", True)),
        "service_documentation": "https://github.com/p5n-n3t/loopback/blob/main/docs/AUTHENTICATION.md",
    }
    if auth_cfg.get("allow_dynamic_registration", True):
        meta["registration_endpoint"] = f"{base}/oauth/register"
    return meta


async def _fetch_client_metadata_document(ctx: AppContext, client_id: str) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(client_id)
    if parsed.scheme != "https" or not parsed.hostname or parsed.fragment or parsed.username:
        raise AuthError("invalid_client", "client_id URL must be https without fragment or userinfo")
    try:
        infos = socket.getaddrinfo(parsed.hostname, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise AuthError("invalid_client", "client_id host does not resolve") from exc
    for info in infos:
        addr = ipaddress.ip_address(info[4][0])
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
            raise AuthError("invalid_client", "client_id host resolves to a non-public address")
    async with httpx.AsyncClient(timeout=5.0, follow_redirects=False, headers={"Accept": "application/json"}) as client:
        response = await client.get(client_id)
    if response.status_code != 200 or len(response.content) > 65536:
        raise AuthError("invalid_client", "client metadata document unavailable")
    try:
        doc = response.json()
    except json.JSONDecodeError as exc:
        raise AuthError("invalid_client", "client metadata document is not JSON") from exc
    if not isinstance(doc, dict) or doc.get("client_id") != client_id:
        raise AuthError("invalid_client", "client metadata document client_id mismatch")
    return doc


async def _resolve_client(ctx: AppContext, client_id: str) -> dict[str, Any] | None:
    client = ctx.auth.get_client(client_id)
    if client:
        if client.get("kind") == "cimd" and client["created_at"] < __import__("time").time() - 3600:
            client = None  # refresh cached document hourly
        else:
            return client
    if client_id.startswith("https://") and ctx.config.data.get("auth", {}).get("allow_client_id_metadata_documents", True):
        doc = await _fetch_client_metadata_document(ctx, client_id)
        record = ctx.auth.register_client(doc, kind="cimd", client_id=client_id)
        return ctx.auth.get_client(record["client_id"])
    return None


# --------------------------------------------------------------------------- client authentication
def _basic_credentials(request: Request) -> tuple[str, str] | None:
    """Decode an HTTP Basic ``client_id:client_secret`` header (RFC 6749 §2.3.1, form-urlencoded parts)."""
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("basic "):
        return None
    try:
        raw = base64.b64decode(header[6:].strip() + "=" * (-len(header[6:].strip()) % 4)).decode("utf-8")
        cid, _, secret = raw.partition(":")
        return urllib.parse.unquote(cid), urllib.parse.unquote(secret)
    except (ValueError, UnicodeDecodeError):
        return None


class ClientAuthFailure(Exception):
    def __init__(self, description: str, *, method: str):
        super().__init__(description)
        self.description = description
        self.method = method


def authenticate_client(ctx: AppContext, request: Request, form: Any) -> dict[str, Any]:
    """Resolve and authenticate the client for the token and revocation endpoints.

    The registered ``token_endpoint_auth_method`` decides what is required:
    ``none`` → the ``client_id`` form field identifies a public client (a stray secret is
    ignored); ``client_secret_basic`` → the Basic header must carry the secret;
    ``client_secret_post`` → the ``client_secret`` form field must carry it. The secret is
    checked in constant time before any code or refresh token is consumed, so a failed
    attempt never burns a grant. Raises ``ClientAuthFailure`` (→ 401 ``invalid_client``).
    """
    if "client_assertion" in form or "client_assertion_type" in form:
        raise ClientAuthFailure("client assertions are not supported; use the registered authentication method", method="private_key_jwt")
    basic = _basic_credentials(request)
    form_id = str(form.get("client_id") or "")
    form_secret = str(form.get("client_secret") or "")
    client_id = basic[0] if basic and basic[0] else form_id
    if basic and form_id and form_id != basic[0]:
        raise ClientAuthFailure("client_id in the Basic header and the form differ", method="client_secret_basic")
    if not client_id:
        raise ClientAuthFailure("client_id is required", method="none")
    client = ctx.auth.get_client(client_id)
    if not client:
        raise ClientAuthFailure("unknown client", method="none")
    method = client.get("token_endpoint_auth_method") or "none"
    if method == "none":
        return client
    if method == "client_secret_basic":
        if not basic:
            raise ClientAuthFailure("this client is registered for client_secret_basic; send HTTP Basic credentials", method=method)
        secret = basic[1]
    else:  # client_secret_post
        if basic:
            raise ClientAuthFailure("this client is registered for client_secret_post; send client_secret in the body", method=method)
        secret = form_secret
    if not ctx.auth.verify_client_secret(client_id, secret):
        raise ClientAuthFailure("client authentication failed", method=method)
    return client


def _client_auth_error(ctx: AppContext, request: Request, failure: ClientAuthFailure) -> Response:
    ctx.auth.limiter.failure("token", client_ip(request), threshold=30)
    ctx.auth.record_event("client_auth_failed", str(_basic_credentials(request) and _basic_credentials(request)[0] or "") or None,
                          client_ip(request), {"method": failure.method})
    headers = dict(NO_STORE)
    if failure.method == "client_secret_basic":
        headers["WWW-Authenticate"] = 'Basic realm="loopback"'
    return JSONResponse({"error": "invalid_client", "error_description": failure.description}, status_code=401, headers=headers)


# --------------------------------------------------------------------------- handlers
def routes(ctx: AppContext) -> list[Route]:
    async def prm(request: Request) -> Response:
        return JSONResponse(_prm(ctx, request_base(ctx, request)), headers={"Cache-Control": "public, max-age=300"})

    async def as_metadata(request: Request) -> Response:
        return JSONResponse(_as_metadata(ctx, request_base(ctx, request)), headers={"Cache-Control": "public, max-age=300"})

    async def register(request: Request) -> Response:
        if not ctx.config.data.get("auth", {}).get("allow_dynamic_registration", True):
            return oauth_error("invalid_request", "dynamic client registration is disabled; use a client ID metadata document", 403)
        if not ctx.auth.limiter.allow("register", client_ip(request), 20, 3600):
            return oauth_error("invalid_request", "too many registrations from this address", 429)
        try:
            body = await request.json()
        except Exception:
            return oauth_error("invalid_client_metadata", "body must be JSON")
        if not isinstance(body, dict):
            return oauth_error("invalid_client_metadata", "body must be a JSON object")
        try:
            record = ctx.auth.register_client(body, kind="dcr")
        except AuthError as exc:
            return oauth_error(exc.error, exc.description, exc.status)
        return JSONResponse(record, status_code=201, headers=NO_STORE)

    async def authorize_get(request: Request) -> Response:
        q = request.query_params
        client_id = q.get("client_id", "")
        redirect_uri = q.get("redirect_uri", "")
        if not ctx.auth.limiter.allow("authorize", client_ip(request), 60, 600):
            return oauth_error("invalid_request", "too many authorization requests", 429)
        try:
            client = await _resolve_client(ctx, client_id) if client_id else None
        except AuthError as exc:
            return oauth_error(exc.error, exc.description, exc.status)
        if not client:
            return oauth_error("invalid_client", "unknown client_id")
        if not redirect_uri or not redirect_uri_matches(client["redirect_uris"], redirect_uri):
            return oauth_error("invalid_request", "redirect_uri is not registered for this client")

        base = request_base(ctx, request)

        def redirect_err(error: str, description: str) -> Response:
            params = {"error": error, "error_description": description, "iss": base}
            if q.get("state"):
                params["state"] = q["state"]
            sep = "&" if "?" in redirect_uri else "?"
            return RedirectResponse(redirect_uri + sep + urllib.parse.urlencode(params), status_code=302, headers=NO_STORE)

        if q.get("response_type", "code") != "code":
            return redirect_err("unsupported_response_type", "only response_type=code is supported")
        if q.get("code_challenge_method", "") != "S256" or len(q.get("code_challenge", "")) < 43:
            return redirect_err("invalid_request", "PKCE with code_challenge_method=S256 is required")
        try:
            resource = ctx.auth.canonical_resource(q.get("resource"))
        except AuthError as exc:
            return redirect_err(exc.error, exc.description)
        try:
            scopes = normalize_scopes(q.get("scope") or DEFAULT_CLIENT_SCOPES)
        except AuthError as exc:
            return redirect_err("invalid_scope", exc.description)
        if "loopback:admin" in scopes:
            return redirect_err("invalid_scope", "loopback:admin cannot be granted to OAuth clients; use the dashboard")
        params = {
            "client_id": client["client_id"], "redirect_uri": redirect_uri, "state": q.get("state", ""),
            "code_challenge": q["code_challenge"], "resource": resource, "scope": scope_string(scopes), "base": base,
        }
        rid, csrf = ctx.auth.stash_authz_request(params)
        session = session_from_request(ctx, request)
        need_cred = session is None or bool(ctx.config.data.get("auth", {}).get("require_password_for_consent", True))
        return HTMLResponse(render_consent(client_name=client["client_name"], redirect_uri=redirect_uri, scopes=sorted(scopes),
                                           host=resource, request_id=rid, csrf=csrf, need_credential=need_cred), headers=NO_STORE)

    async def authorize_post(request: Request) -> Response:
        form = await request.form()
        rid = str(form.get("request_id") or "")
        csrf = str(form.get("csrf") or "")
        decision = str(form.get("decision") or "deny")
        params = ctx.auth.pop_authz_request(rid, csrf)
        if not params:
            return HTMLResponse(render_message("Request expired", "The authorization request is no longer valid. Start again from your MCP client."), status_code=400, headers=NO_STORE)
        redirect_uri = params["redirect_uri"]
        base = params["base"]

        def redirect(payload: dict[str, str]) -> Response:
            payload["iss"] = base
            if params.get("state"):
                payload["state"] = params["state"]
            sep = "&" if "?" in redirect_uri else "?"
            return RedirectResponse(redirect_uri + sep + urllib.parse.urlencode(payload), status_code=302, headers=NO_STORE)

        if decision != "approve":
            ctx.auth.record_event("oauth_consent_denied", params["client_id"], client_ip(request))
            return redirect({"error": "access_denied", "error_description": "the user denied the request"})
        ip = client_ip(request)
        if ctx.auth.limiter.locked("login", ip):
            return HTMLResponse(render_message("Locked", "Too many failed attempts. Try again later."), status_code=429, headers=NO_STORE)
        session = session_from_request(ctx, request)
        credential = str(form.get("credential") or "")
        need_cred = session is None or bool(ctx.config.data.get("auth", {}).get("require_password_for_consent", True))
        if need_cred:
            method = ("connector-key" if ctx.auth.verify_connector_key(credential) else
                      ctx.auth.verify_dashboard_login(str(form.get("username") or ""), credential))
            if not method:
                locked = ctx.auth.limiter.failure("login", ip)
                ctx.auth.record_event("oauth_consent_bad_credential", params["client_id"], ip, {"locked": locked})
                client = ctx.auth.get_client(params["client_id"]) or {"client_name": params["client_id"]}
                rid2, csrf2 = ctx.auth.stash_authz_request(params)
                return HTMLResponse(render_consent(client_name=client["client_name"], redirect_uri=redirect_uri, scopes=params["scope"].split(),
                                                   host=params["resource"], request_id=rid2, csrf=csrf2, need_credential=True,
                                                   error="Invalid credentials or connector setup key."), status_code=401, headers=NO_STORE)
            ctx.auth.limiter.success("login", ip)
        code = ctx.auth.create_code(client_id=params["client_id"], redirect_uri=redirect_uri, code_challenge=params["code_challenge"],
                                    resource=params["resource"], scope=params["scope"])
        ctx.auth.record_event("oauth_code_issued", params["client_id"], ip, {"scope": params["scope"]})
        return redirect({"code": code})

    async def token(request: Request) -> Response:
        ip = client_ip(request)
        if not ctx.auth.limiter.allow("token", ip, 120, 60):
            return oauth_error("invalid_request", "rate limited", 429, headers={**NO_STORE, "Retry-After": "60"})
        form = await request.form()
        grant_type = str(form.get("grant_type") or "")
        try:
            client = authenticate_client(ctx, request, form)
        except ClientAuthFailure as failure:
            return _client_auth_error(ctx, request, failure)
        client_id = client["client_id"]
        if grant_type in SUPPORTED_GRANT_TYPES and grant_type not in (client.get("grant_types") or SUPPORTED_GRANT_TYPES):
            return oauth_error("unauthorized_client", f"this client was not registered for the {grant_type} grant")
        try:
            resource = ctx.auth.canonical_resource(str(form.get("resource") or "") or None)
        except AuthError as exc:
            return oauth_error(exc.error, exc.description)

        if grant_type == "authorization_code":
            code = str(form.get("code") or "")
            verifier = str(form.get("code_verifier") or "")
            redirect_uri = str(form.get("redirect_uri") or "")
            if not code or not verifier:
                return oauth_error("invalid_request", "code and code_verifier are required")
            try:
                entry = ctx.auth.consume_code(code)
            except AuthError as exc:
                ctx.auth.limiter.failure("token", ip, threshold=30)
                return oauth_error(exc.error, exc.description)
            if entry["client_id"] != client_id or entry["redirect_uri"] != redirect_uri or entry["resource"] != resource:
                return oauth_error("invalid_grant", "code was issued to a different client, redirect_uri or resource")
            calc = b64url(hashlib.sha256(verifier.encode()).digest())
            if not __import__("hmac").compare_digest(calc, entry["code_challenge"]):
                ctx.auth.record_event("pkce_failure", client_id, ip)
                return oauth_error("invalid_grant", "PKCE verification failed")
            scopes = normalize_scopes(entry["scope"])
            refresh, family = ctx.auth.issue_refresh_token(client_id=client_id, resource=resource, scopes=scopes)
            access, claims = ctx.auth.issue_access_token(client_id=client_id, resource=resource, scopes=scopes, family_id=family)
            ctx.auth.touch_client(client_id)
            ctx.auth.record_event("oauth_tokens_issued", client_id, ip, {"grant": "authorization_code"})
            return JSONResponse({"access_token": access, "token_type": "Bearer", "expires_in": ctx.auth.access_ttl,
                                 "refresh_token": refresh, "scope": claims["scope"]}, headers=NO_STORE)

        if grant_type == "refresh_token":
            refresh = str(form.get("refresh_token") or "")
            if not refresh:
                return oauth_error("invalid_request", "refresh_token is required")
            requested = str(form.get("scope") or "")
            try:
                new_refresh, access, scopes, family, claims = ctx.auth.rotate_refresh_token(
                    refresh, client_id=client_id, resource=resource, requested_scope=requested)
            except AuthError as exc:
                if exc.error != "invalid_scope":
                    ctx.auth.limiter.failure("token", ip, threshold=30)
                ctx.auth.record_event("oauth_refresh_failed", client_id, ip, {"error": exc.error})
                return oauth_error(exc.error, exc.description)
            ctx.auth.touch_client(client_id)
            ctx.auth.record_event("oauth_tokens_issued", client_id, ip, {"grant": "refresh_token"})
            return JSONResponse({"access_token": access, "token_type": "Bearer", "expires_in": ctx.auth.access_ttl,
                                 "refresh_token": new_refresh, "scope": claims["scope"]}, headers=NO_STORE)

        return oauth_error("unsupported_grant_type", "use authorization_code or refresh_token")

    async def revoke(request: Request) -> Response:
        form = await request.form()
        value = str(form.get("token") or "")
        hint = str(form.get("token_type_hint") or "") or None
        # RFC 7009 §2.1: confidential clients authenticate; public clients only identify themselves.
        if _basic_credentials(request) or form.get("client_id"):
            try:
                client = authenticate_client(ctx, request, form)
            except ClientAuthFailure as failure:
                return _client_auth_error(ctx, request, failure)
            who = client["client_id"]
        else:
            who = "client"
        if value:
            ctx.auth.revoke_token(value, hint)
            ctx.auth.record_event("token_revoked", who, client_ip(request))
        return Response(status_code=200, headers=NO_STORE)

    # ---------------------------------------------------------------- dashboard auth
    def _set_cookie(response: Response, request: Request, sid: str, max_age: int) -> None:
        response.set_cookie(SESSION_COOKIE, sid, max_age=max_age, httponly=True, secure=is_secure_request(ctx, request),
                            samesite="strict", path="/")

    def _safe_next(value: str) -> str:
        return value if value.startswith("/admin") and "//" not in value else "/admin"

    async def login(request: Request) -> Response:
        endpoint = ctx.config.dashboard_endpoint(request.headers.get("host", ""))
        if request.method == "GET":
            return HTMLResponse(render_login(**endpoint, next_path=_safe_next(request.query_params.get("next", "/admin")),
                                             password_set=ctx.auth.has_password()), headers=NO_STORE)
        ip = client_ip(request)
        if ctx.auth.limiter.locked("login", ip):
            return HTMLResponse(render_login(**endpoint, error="Too many failed attempts. Try again in 15 minutes.", password_set=ctx.auth.has_password()), status_code=429, headers=NO_STORE)
        form = await request.form()
        credential = str(form.get("credential") or form.get("token") or "")
        method = ctx.auth.verify_dashboard_login(str(form.get("username") or ""), credential)
        if not method:
            locked = ctx.auth.limiter.failure("login", ip)
            ctx.auth.record_event("login_failed", None, ip, {"locked": locked})
            return HTMLResponse(render_login(**endpoint, error="Invalid credential.", password_set=ctx.auth.has_password()), status_code=401, headers=NO_STORE)
        ctx.auth.limiter.success("login", ip)
        sid, _csrf = ctx.auth.create_session(user_agent=request.headers.get("user-agent", ""), ip=ip)
        ctx.auth.record_event("login", method, ip)
        response = RedirectResponse(_safe_next(str(form.get("next") or "/admin")), status_code=303, headers=NO_STORE)
        _set_cookie(response, request, sid, ctx.auth.session_ttl)
        return response

    async def logout(request: Request) -> Response:
        ctx.auth.destroy_session(request.cookies.get(SESSION_COOKIE))
        response = RedirectResponse("/admin/login", status_code=303, headers=NO_STORE)
        response.delete_cookie(SESSION_COOKIE, path="/")
        return response

    async def enroll(request: Request) -> Response:
        if request.method == "GET":
            return HTMLResponse(render_enroll(), headers=NO_STORE)
        ip = client_ip(request)
        if ctx.auth.limiter.locked("login", ip) or not ctx.auth.limiter.allow("enroll", ip, 10, 600):
            return HTMLResponse(render_enroll("Too many attempts."), status_code=429, headers=NO_STORE)
        form = await request.form()
        code = str(form.get("code") or "")
        password = str(form.get("password") or "")
        if password != str(form.get("password2") or ""):
            return HTMLResponse(render_enroll("Passwords do not match."), status_code=400, headers=NO_STORE)
        if not code or not ctx.auth.consume_enrollment(code):
            ctx.auth.limiter.failure("login", ip)
            return HTMLResponse(render_enroll("The enrollment code is invalid or expired. Run loopback auth enroll again."), status_code=400, headers=NO_STORE)
        try:
            ctx.auth.set_password(password)
        except AuthError as exc:
            return HTMLResponse(render_enroll(exc.description), status_code=400, headers=NO_STORE)
        sid, _csrf = ctx.auth.create_session(user_agent=request.headers.get("user-agent", ""), ip=ip)
        ctx.auth.record_event("enrolled", "password", ip)
        response = RedirectResponse("/admin#/welcome", status_code=303, headers=NO_STORE)
        _set_cookie(response, request, sid, ctx.auth.session_ttl)
        return response

    async def session_info(request: Request) -> Response:
        session = session_from_request(ctx, request)
        if not session:
            return JSONResponse({"authenticated": False}, status_code=401, headers=NO_STORE)
        return JSONResponse({"authenticated": True, "csrf": session["csrf"], "expires_at": session["expires_at"],
                             "password_set": ctx.auth.has_password(),
                             "endpoint": ctx.config.dashboard_endpoint(request.headers.get("host", ""))}, headers=NO_STORE)

    return [
        Route("/.well-known/oauth-protected-resource", prm, methods=["GET"]),
        Route("/.well-known/oauth-protected-resource/mcp", prm, methods=["GET"]),
        Route("/.well-known/oauth-authorization-server", as_metadata, methods=["GET"]),
        Route("/.well-known/openid-configuration", as_metadata, methods=["GET"]),
        Route("/oauth/register", register, methods=["POST"]),
        Route("/oauth/authorize", authorize_get, methods=["GET"]),
        Route("/oauth/authorize", authorize_post, methods=["POST"]),
        Route("/oauth/token", token, methods=["POST"]),
        Route("/oauth/revoke", revoke, methods=["POST"]),
        Route("/admin/login", login, methods=["GET", "POST"]),
        Route("/admin/logout", logout, methods=["GET", "POST"]),
        Route("/admin/enroll", enroll, methods=["GET", "POST"]),
        Route("/api/admin/session", session_info, methods=["GET"]),
    ]


__all__ = ["routes", "session_from_request", "csrf_ok", "unauthorized", "forbidden_scope", "www_authenticate",
           "client_ip", "SESSION_COOKIE", "NO_STORE", "render_login"]

# Cloudflare Tunnel ingress

Cloudflare Tunnel gives Loopback a public HTTPS hostname backed by
`cloudflared`, without opening an inbound port, and lets you layer
Cloudflare Access in front of it.

## Prerequisites

- A domain on Cloudflare. The installer checks for `cloudflared` and offers to
  install it when it is missing.
- Either a **named tunnel** (created with `cloudflared tunnel create`, with
  a `config_file` and credentials file) or a **token tunnel** (a tunnel
  token from the Cloudflare dashboard, stored in a `token_file`).

## Configuration

`config.json`'s `ingress.cloudflare`:

```json
{
  "enabled": true,
  "hostname": "loopback.example.com",
  "tunnel_id": null,
  "tunnel_name": null,
  "token_file": null,
  "config_file": null,
  "access_policy": "oauth"
}
```

Use `tunnel_id`/`tunnel_name`/`config_file` for a named tunnel, or
`token_file` for a token tunnel — not both. `token_file` should point at a
file containing only the tunnel token; never put the token directly in
`config.json`.

## Access policy

`access_policy` controls what sits in front of Loopback's own
authentication:

- `"oauth"` (default) — Cloudflare just proxies; Loopback's OAuth/API-token
  auth is the only gate.
- `"cloudflare-access"` — Cloudflare Access (its own SSO/identity check) is
  required before a request reaches Loopback at all; Loopback's own auth
  still applies on top of that for `/mcp` and the admin API.
- `"both"` — both are active simultaneously. This is the strictest option:
  useful when the hostname needs to be reachable by a user through a
  browser (gated by Access) while an MCP client reaches the same hostname
  with its own OAuth/API token.

A resource exposed through `"both"` or `"cloudflare-access"` can have two
valid resource URIs/audiences in play (the Cloudflare-fronted one and
Loopback's own) — see [AUTHENTICATION.md](AUTHENTICATION.md) for how
protected-resource metadata advertises this.

## Enabling

For a new named tunnel, the interactive installer can complete the Cloudflare
browser OAuth flow and route the requested host in one pass:

```bash
./install.sh --ingress cloudflare --host loopbackora1.ziopsyop.tech --cloudflare-oauth
```

The installer checks local configuration and write access before provisioning.
If `~/.cloudflared/cert.pem` is missing, the installer runs
`cloudflared tunnel login` and waits for browser authorization. On an SSH
session with a terminal, open the URL printed by `cloudflared` on a separate
device and select the zone that owns the requested hostname. If an existing
certificate fails authentication or belongs to another account, move it to a
private location and rerun to authorize again.

The installer creates a tunnel named after the hostname's first label.
On retry, it reuses the existing named tunnel when the matching local
credential is available. If the hostname already has a conflicting record,
review that record in the Cloudflare dashboard and rerun after resolving the
conflict. If the existing tunnel has no local credentials, restore the
matching credentials or choose a different hostname. The certificate and
tunnel credential remain in
`~/.cloudflared`; Loopback stores only the tunnel ID and generated YAML path in
its config. The flow requires an interactive terminal. Non-interactive
installs must supply an existing tunnel ID, token file, or YAML file. Existing
Cloudflare routes and tunnels are never removed by the installer.

The `cert.pem` created by Cloudflare OAuth is an account credential. Keep it
private; the installer restricts the certificate and tunnel credentials to the
owning user.

The installer prints the public MCP and dashboard URLs after public
`/healthz` identifies the installed Loopback version and the public OAuth
challenge and discovery checks pass. Check `loopback report` if DNS or the
connector is still coming online. Client authorization remains unknown until
a client completes enrollment.

```bash
loopback install --ingress cloudflare --cloudflare-token-file /path/to/token
# or, after install, edit ingress.cloudflare in config.json / the
# dashboard's Cloudflare section, then:
loopback restart
```

`loopback doctor` checks that `cloudflared` is installed, authenticated,
and that the tunnel named in `config.json` is actually running.
`loopback logs --file cloudflared` tails its log.

## Reusing a tunnel after reinstall or OS migration

Preserve the existing Cloudflare tunnel credentials and YAML separately from the
Loopback state backup. The public hostname must still point to that tunnel in
Cloudflare DNS. Do not create a replacement tunnel just because the gateway has
been reinstalled. After restoring the YAML and credentials, validate the YAML
with `cloudflared tunnel --config /path/to/cloudflared.yml ingress validate`.
Stop only the foreground connector you are replacing, then import the YAML and
let Loopback manage the connector:

```bash
loopback up --cloudflare-config "$HOME/.cloudflared/loopback.yml" --host loopback.example.com
```

For an intentionally MCP-only public hostname (dashboard remains local), the
ingress rule must include health and OAuth paths, not just `/mcp`:

```yaml
ingress:
  - hostname: loopback.example.com
    path: ^/(healthz|mcp(/.*)?|[.]well-known/oauth-protected-resource(/mcp)?|[.]well-known/oauth-authorization-server|[.]well-known/openid-configuration|oauth/(authorize|token|revoke|register))$
    service: http://127.0.0.1:2026
  - service: http_status:404
```

Use the actual configured port and preserve any unrelated ingress rules in a
shared tunnel. The example deliberately excludes dashboard and admin API routes.
Do not disable Loopback OAuth or expose private credentials.

A healthy connector or HTTP 200 from `/healthz` is not sufficient to establish
MCP readiness. An unauthenticated public request to `/mcp` should challenge
with HTTP 401 and the public HTTPS resource metadata URL. The four discovery
documents should return JSON with the public HTTPS issuer/resource, not a
loopback address. Install and upgrade reports check these separately. They do
not certify that a particular MCP client's OAuth grant is still valid; after an
OS migration, reauthorize the client if necessary.

## Preserve an existing public dashboard

Do not replace an existing hostname or restrict an existing tunnel to MCP-only
routes during recovery unless the operator requests that change. If the
authenticated dashboard is already public on the same hostname, preserve
`/admin`, `/admin/*` (including static assets) and `/api/admin/*` together with
MCP, health and OAuth routes. Authentication and CSRF protections remain required.

For Linux installations where the owner already uses a dedicated
`loopback-tunnel.service` user unit, enable linger and order the connector before
the gateway. The gateway recognizes this connector and preserves it during
upgrade/stop operations rather than spawning another instance. The Public tunnels
page reports its supervisor; manage the external YAML through the existing service.

## Fleet classification

A target reached only through a Cloudflare-fronted hostname is classified
`via: public` in the topology view (see [FLEET.md](FLEET.md)) — it's
treated the same as any other public-internet path for probing purposes.

## See also

- [TAILSCALE.md](TAILSCALE.md) — the tailnet-first alternative.
- [SECURITY.md](../SECURITY.md) — network-boundary guidance before
  exposing anything publicly.
- [DEPLOYMENT.md](DEPLOYMENT.md)

## Changing a managed hostname

Open Connections → Public tunnels. For optional DNS creation, place a zone-limited Cloudflare token with Zone Read and DNS Edit in the gateway configuration directory as cloudflare-dns.token (owner only, mode 600). Keep this separate from the tunnel credentials. Load authorized domains, select the active zone, enter the full hostname and explicitly select DNS creation. The picker lists up to 250 active zones.

Review the hostname and confirm. The gateway requires an HTTPS response from this instance when switching names. Access policies blocking /healthz/cloudflare/ will prevent verification. On failure verify the previous route and check DNS for incomplete cleanup after provider timeouts. Existing records are preserved. On success reconnect clients at the new /mcp URL and authorize again.

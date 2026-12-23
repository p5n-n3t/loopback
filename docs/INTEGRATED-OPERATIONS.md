# Loopback Integration Operations Guide

## Quick Start

From a release checkout:

    bash ./install.sh

The interactive installer guides you through ingress mode selection (local, Tailscale, Cloudflare, both, or ngrok), connector ownership verification, and provider consent. The installer also supports explicit non-interactive flags for repeat deployments.

## Signed APT and Provider Consent

Loopback uses standard signed APT repositories. Installation explicitly requests your consent for each integration:

- Cloudflare tunnel configuration or token file import
- Tailscale enrollment and private Serve rule using normal `sudo` authorization
- Service ownership and lifecycle management

Review each prompt, including provisioning, public hostname selection and user service persistence.

## Tailscale Private Serve (Recommended)

Enroll your machine into your Tailscale network with private endpoint access:

    bash ./install.sh --ingress tailscale

If Tailscale shows `NeedsLogin`, you are prompted:

    Enroll this computer with sudo tailscale up using your browser?

Accept and follow the Tailscale sign-in URL displayed in the installer terminal. Loopback uses private **Serve** mode by default. For public Funnel exposure:

    bash ./install.sh --ingress tailscale --tailscale-mode funnel --yes

Public Funnel requires confirmation; OAuth and login remain required.

## Cloudflare Tunnel Configuration

Import existing Cloudflare tunnel credentials. Never paste tokens into prompts; use files only:

    bash ./install.sh --ingress cloudflare --cloudflare-config /path/to/tunnel.yaml
    bash ./install.sh --ingress cloudflare --cloudflare-token-file ~/.cloudflare/token
    bash ./install.sh --ingress cloudflare --cloudflare-tunnel-id <UUID>

Enter the public hostname configured for that tunnel. Loopback validates the imported ingress rule; retain control of its DNS record and credentials.

## Mixed Ingress

Serve on both Tailscale and Cloudflare:

    bash ./install.sh --ingress both --tailscale-mode serve --cloudflare-config config.yaml

## Health Checks and Authenticated MCP

After installation, verify status:

    loopback status

Open the dashboard at the configured HTTPS hostname and sign in with the generated dashboard account. Check that the ingress provider and hostname displayed before and after sign-in agree with the endpoint. For MCP, enroll a client via OAuth 2.1 with PKCE or use a scoped API token.

## Backup and Lifecycle

Create a backup from the dashboard or CLI:

    loopback backup

The dashboard Restore action applies validated settings and policy to the live process. It refuses changes to protected fields, including tunnel ownership and sandbox configuration. For full archive recovery, including credentials and database files, use the offline CLI restore command below.

Upgrade automatically backs up before swapping runtimes:

    loopback upgrade

Failed upgrades recover the previous runtime and environment. To select the prior runtime yourself, run:

    loopback rollback

Restore from archive:

    loopback restore /path/to/backup.tar.gz

## Diagnostics and Service Management

Inspect installation state:

    loopback doctor
    loopback logs

Repair permissions and service unit:

    loopback repair

Control startup behavior:

    bash ./install.sh --no-autostart
    bash ./install.sh --enable-linger

Installation preserves existing owner and service configuration during upgrades. Use `LOOPBACK_VERSION=<tag>` to pin a specific release.

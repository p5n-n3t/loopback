from __future__ import annotations

import asyncio
import ipaddress
import json
import threading
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, urlsplit

from ssh_targets import NAME_RE, atomic_write_json


NODE_DISPATCH_TOOLS = frozenset({"node_call", "node_read_file", "node_execute", "node_diagnostics"})


def node_endpoint(url: str) -> SplitResult:
    """Validate an endpoint before looking up credentials or opening a connection."""
    parts = urlsplit(url)
    if (parts.scheme not in {"http", "https"} or not parts.hostname or parts.port == 0
            or parts.username is not None or parts.password is not None or parts.query or parts.fragment
            or any(character.isspace() for character in url)):
        raise ValueError("Node endpoint must be an absolute HTTP(S) URL without credentials, query or fragment")
    return parts


def is_self_route(config: dict[str, Any], url: str) -> bool:
    from config import public_authorities

    endpoint = node_endpoint(url)
    host = endpoint.hostname.lower().rstrip(".")
    port = endpoint.port or (443 if endpoint.scheme == "https" else 80)
    try:
        address = ipaddress.ip_address(host)
        address = getattr(address, "ipv4_mapped", None) or address
        local = address.is_loopback or address.is_unspecified
    except ValueError:
        local = host == "localhost"
    bind = str(config.get("bind") or "127.0.0.1").strip("[]").lower()
    if endpoint.scheme == "http" and port == int(config.get("port") or 2026) and (local or host == bind):
        return True
    authority = host if port == 443 else f"{host}:{port}"
    return (endpoint.scheme == "https" and authority in public_authorities(config)
            and endpoint.path.rstrip("/") in {"", "/mcp"})


async def call_remote_tool(url: str, token: str | None, tool: str, arguments: dict[str, Any],
                           timeout: int) -> dict[str, Any]:
    import httpx2
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client
    from mcp.shared.exceptions import MCPError

    node_endpoint(url)
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    limit = max(1, min(int(timeout), 3600))
    try:
        async with asyncio.timeout(limit):
            async with httpx2.AsyncClient(headers=headers, timeout=limit, trust_env=False) as client:
                async with streamable_http_client(url, http_client=client) as (reader, writer):
                    async with ClientSession(reader, writer) as session:
                        await session.initialize()
                        result = await session.call_tool(tool, arguments)
    except (TimeoutError, httpx2.TimeoutException) as exc:
        raise TimeoutError(f"Node call timed out after {limit}s; remote outcome may be unknown") from exc
    except (MCPError, httpx2.HTTPError, ExceptionGroup) as exc:
        # SDK transport errors can include response headers, redirects or URLs.
        raise RuntimeError("Node request failed; check reachability and the registered credential") from exc
    return result.model_dump(by_alias=True, exclude_none=True)


class FleetStore:
    """Small durable registry for Loopback nodes.

    v2 starts with direct nodes: each remote node keeps its own Cloudflare,
    Tailscale, or reverse-proxy endpoint and bearer token. A gateway can then
    proxy MCP calls to those nodes. A future hosted relay can reuse the same
    node identity model without making cloud infrastructure mandatory.
    """

    def __init__(self, config_dir: Path):
        self._lock = threading.RLock()
        self.path = config_dir / "nodes.json"
        self.secret_path = config_dir / "nodes.secrets.json"

    def _read(self, path: Path, default: Any) -> Any:
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return default
        except (OSError, ValueError) as exc:
            raise ValueError(f"Cannot read {path.name}. Restore it from backup before editing nodes.") from exc
        if not isinstance(value, type(default)):
            raise ValueError(f"Invalid {path.name}. Restore it from backup before editing nodes.")
        return value

    def list(self) -> list[dict[str, Any]]:
        rows = self._read(self.path, [])
        if any(not isinstance(row, dict) or not isinstance(row.get("name"), str) for row in rows):
            raise ValueError("Invalid node registry. Restore nodes.json before editing nodes.")
        return rows

    def get(self, name: str) -> tuple[dict[str, Any], str | None]:
        with self._lock:
            node = next((n for n in self.list() if n.get("name") == name), None)
            if not node:
                raise KeyError("node not found")
            node_endpoint(node.get("url") or "")
            secrets = self._read(self.secret_path, {})
        # A mixed pair of files during rotation must never send an old
        # credential to a new origin. Legacy files have no revision on either side.
        if secrets.get(":" + name) != node.get("credential_revision"):
            raise ValueError("Node credentials changed during an update. Re-save the intended node credential.")
        token = secrets.get(name)
        if token is not None and not isinstance(token, str):
            raise ValueError("Invalid node credential. Re-save it before contacting this node.")
        return node, token

    def upsert(
        self,
        name: str,
        url: str,
        token: str | None = None,
        *,
        enabled: bool = True,
        description: str = "",
    ) -> dict[str, Any]:
        if not NAME_RE.fullmatch(name) or name.lower() == "local":
            raise ValueError("invalid or reserved node name")
        node_endpoint(url)
        with self._lock:
            current = self.list()
            previous = next((n for n in current if n.get("name") == name), {})
            rows = [n for n in current if n.get("name") != name]
            node = {"name": name, "url": url.rstrip("/"), "enabled": bool(enabled), "description": description}
            rotate = token is not None or previous.get("url") != node["url"]
            if rotate:
                node["credential_revision"] = uuid.uuid4().hex
                secrets = self._read(self.secret_path, {})
                secrets.pop(name, None)
                if token:
                    secrets[name] = token
                # A colon is outside the registry's name grammar.
                secrets[":" + name] = node["credential_revision"]
                atomic_write_json(self.secret_path, secrets)
            elif previous.get("credential_revision"):
                node["credential_revision"] = previous["credential_revision"]
            atomic_write_json(self.path, [*rows, node])
            return node

    def remove(self, name: str) -> bool:
        with self._lock:
            before = self.list()
            after = [n for n in before if n.get("name") != name]
            if len(after) == len(before):
                return False
            secrets = self._read(self.secret_path, {})
            atomic_write_json(self.path, after)
            secrets.pop(name, None)
            secrets.pop(":" + name, None)
            atomic_write_json(self.secret_path, secrets)
            return True

from __future__ import annotations

import json
import threading
import uuid
from pathlib import Path
from typing import Any

from ssh_targets import NAME_RE, atomic_write_json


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

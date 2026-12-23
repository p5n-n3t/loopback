"""Scoped pause controls for grants, tools, targets and gateway admission.

Controls persist across restarts in a local SQLite store.  Every admitted
MCP action is checked against all active controls before dispatch; a single
matching active control raises ``ControlDenied``.  Restrictions are
cumulative: pausing a grant AND a tool means both must be resumed before
either kind of work is allowed.

Public contract::

    controls = SecurityControls(config_dir)

    # Pause new work from one OAuth grant family.
    cid = controls.pause("grant", family_id, reason="investigating anomaly")

    # Pause a specific tool across all callers.
    cid = controls.pause("tool", "execute", reason="maintenance window",
                          expires_at=time.time() + 3600)

    # Pause all new remote MCP work (scope="gateway", ref="*").
    cid = controls.pause("gateway", "*", reason="emergency stop")

    # Lift a control.
    controls.resume(control_id)

    # List active controls for a scope/ref pair.
    controls.active("grant", family_id)   # list[Control]
    controls.list_controls()              # all active → list[dict]
"""
from __future__ import annotations

import os
import math
from contextlib import closing
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

VALID_SCOPES = frozenset({"grant", "api_token", "tool", "target", "gateway"})

SCHEMA = """
CREATE TABLE IF NOT EXISTS security_controls (
    control_id  TEXT PRIMARY KEY,
    scope       TEXT NOT NULL,
    ref         TEXT NOT NULL,
    reason      TEXT NOT NULL,
    created_at  REAL NOT NULL,
    expires_at  REAL,
    resumed_at  REAL,
    created_by  TEXT
);
CREATE INDEX IF NOT EXISTS idx_sc_scope_ref ON security_controls(scope, ref);
CREATE INDEX IF NOT EXISTS idx_sc_active    ON security_controls(resumed_at, expires_at);
"""


class ControlDenied(Exception):
    """Raised when a security control blocks an MCP action.

    ``str(exc)`` returns only a safe public message (scope type, no owner
    text) so it can be forwarded to MCP clients and audit records without
    leaking owner-authored free text.  The full owner reason is stored in the
    controls database and readable only via the admin API.
    """

    def __init__(self, public_message: str, control_id: str) -> None:
        super().__init__(public_message)
        self.control_id = control_id


@dataclass
class Control:
    control_id: str
    scope: str
    ref: str
    reason: str
    created_at: float
    expires_at: float | None
    resumed_at: float | None
    created_by: str | None

    def is_active(self, now: float | None = None) -> bool:
        t = now if now is not None else time.time()
        if self.resumed_at is not None:
            return False
        if self.expires_at is not None and self.expires_at <= t:
            return False
        return True

    def as_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "scope": self.scope,
            "ref": self.ref,
            "reason": self.reason,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "resumed_at": self.resumed_at,
            "created_by": self.created_by,
            "active": self.is_active(),
        }


class SecurityControls:
    """Persistent scoped pause controls reloaded before every admission decision."""

    def __init__(self, config_dir: Path | str) -> None:
        self._dir = Path(config_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._db_path = self._dir / "security_controls.db"
        self._lock = threading.RLock()
        if not self._db_path.exists():
            os.close(os.open(self._db_path, os.O_CREAT | os.O_WRONLY, 0o600))
        try:
            os.chmod(self._db_path, 0o600)
        except OSError:
            pass
        with closing(self._connect()) as db:
            db.executescript(SCHEMA)

    # ------------------------------------------------------------------ infra

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self._db_path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    @staticmethod
    def _row(row: sqlite3.Row) -> Control:
        return Control(
            control_id=row["control_id"],
            scope=row["scope"],
            ref=row["ref"],
            reason=row["reason"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            resumed_at=row["resumed_at"],
            created_by=row["created_by"],
        )

    # ---------------------------------------------------------------- writes

    def pause(
        self,
        scope: str,
        ref: str,
        reason: str,
        *,
        expires_at: float | None = None,
        created_by: str | None = None,
        idempotency_key: str | None = None,
    ) -> str:
        """Create a scoped pause control.  Returns the new ``control_id``.

        ``scope`` must be one of ``grant``, ``tool``, ``target``, ``gateway``.
        ``ref`` is the specific identifier within that scope (e.g. the OAuth
        grant ``family_id``, tool name, target name, or ``"*"`` for gateway).
        An existing row with the same ``idempotency_key`` is kept as-is
        (INSERT OR IGNORE semantics).
        """
        if scope not in VALID_SCOPES:
            raise ValueError(f"unknown scope {scope!r}; valid: {', '.join(sorted(VALID_SCOPES))}")
        ref = str(ref).strip()[:200]
        reason = str(reason).strip()[:500]
        if not ref or not reason:
            raise ValueError("ref and reason are required")
        if scope == "gateway" and ref != "*":
            raise ValueError("gateway reference must be *")
        now = time.time()
        # Reject clearly past expiry conservatively to avoid confusion on clock skew.
        if expires_at is not None and (not math.isfinite(expires_at) or expires_at <= now):
            raise ValueError("expires_at must be in the future")
        control_id = idempotency_key or ("sc_" + secrets.token_urlsafe(12))
        with self._lock, closing(self._connect()) as db:
            db.execute(
                "INSERT OR IGNORE INTO security_controls"
                "(control_id, scope, ref, reason, created_at, expires_at, resumed_at, created_by)"
                " VALUES (?, ?, ?, ?, ?, ?, NULL, ?)",
                (control_id, scope, ref, reason, now, expires_at, created_by),
            )
        return control_id

    def resume(self, control_id: str) -> bool:
        """Lift a pause control.  Returns ``True`` if it was active."""
        now = time.time()
        with self._lock, closing(self._connect()) as db:
            cur = db.execute(
                "UPDATE security_controls SET resumed_at=?"
                " WHERE control_id=? AND resumed_at IS NULL",
                (now, control_id),
            )
        return cur.rowcount > 0

    # ----------------------------------------------------------------- reads

    def active(self, scope: str, ref: str) -> list[Control]:
        """Return active controls matching ``scope`` and ``ref``."""
        now = time.time()
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT * FROM security_controls"
                " WHERE scope=? AND ref=?"
                "   AND resumed_at IS NULL"
                "   AND (expires_at IS NULL OR expires_at > ?)"
                " ORDER BY created_at ASC",
                (scope, ref, now),
            ).fetchall()
        return [self._row(r) for r in rows]

    def get(self, control_id: str) -> Control | None:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT * FROM security_controls WHERE control_id=?", (control_id,)
            ).fetchone()
        return self._row(row) if row else None

    def list_controls(self, *, include_inactive: bool = False) -> list[dict[str, Any]]:
        """Return controls as dicts.  Active only by default."""
        now = time.time()
        with closing(self._connect()) as db:
            if include_inactive:
                rows = db.execute(
                    "SELECT * FROM security_controls ORDER BY created_at DESC"
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM security_controls"
                    " WHERE resumed_at IS NULL"
                    "   AND (expires_at IS NULL OR expires_at > ?)"
                    " ORDER BY created_at DESC",
                    (now,),
                ).fetchall()
        return [self._row(r).as_dict() for r in rows]

    # ------------------------------------------------------------ enforcement

    def check_grant(self, family_id: str) -> None:
        """Raise ``ControlDenied`` if the OAuth grant family is paused."""
        if not family_id:
            return
        controls = self.active("grant", family_id)
        if controls:
            raise ControlDenied("grant_paused", controls[0].control_id)

    def check_api_token(self, token_id: str) -> None:
        """Raise ``ControlDenied`` if the API token is paused."""
        if not token_id:
            return
        controls = self.active("api_token", token_id)
        if controls:
            raise ControlDenied("api_token_paused", controls[0].control_id)

    def check_tool(self, tool_name: str) -> None:
        """Raise ``ControlDenied`` if the tool name is paused."""
        controls = self.active("tool", tool_name)
        if controls:
            raise ControlDenied("tool_paused", controls[0].control_id)

    def check_target(self, target_name: str) -> None:
        """Raise ``ControlDenied`` if the target is paused."""
        controls = self.active("target", target_name)
        if controls:
            raise ControlDenied("target_paused", controls[0].control_id)

    def check_gateway(self) -> None:
        """Raise ``ControlDenied`` if all new remote work is paused."""
        controls = self.active("gateway", "*")
        if controls:
            raise ControlDenied("gateway_paused", controls[0].control_id)

    def check_all(
        self,
        tool_name: str,
        *,
        family_id: str | None = None,
        api_token_id: str | None = None,
        target: str | None = None,
    ) -> None:
        """Run all cumulative gate checks before dispatching a tool call.

        Order: gateway → grant / api_token → tool → target.  Raises
        ``ControlDenied`` on the first active restriction encountered.  All
        checks read fresh state from the persistent store on every call so a
        resume takes effect immediately.

        Only the scope type (e.g. ``"grant_paused"``) and ``control_id`` are
        exposed in the exception — the owner-authored reason stays in the DB.
        """
        candidates = [("gateway", "*"), ("grant", family_id),
                      ("api_token", api_token_id), ("tool", tool_name), ("target", target)]
        candidates = [(scope, ref) for scope, ref in candidates if ref]
        predicates = " OR ".join("(scope=? AND ref=?)" for _ in candidates)
        params = [value for candidate in candidates for value in candidate]
        # A single SQLite statement gives every scope the same admission snapshot.
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT scope,ref,control_id FROM security_controls WHERE resumed_at IS NULL"
                " AND (expires_at IS NULL OR expires_at > ?) AND (" + predicates + ")"
                " ORDER BY created_at ASC",
                [time.time(), *params],
            ).fetchall()
        for scope, ref in candidates:
            for row in rows:
                if row["scope"] == scope and row["ref"] == ref:
                    raise ControlDenied(scope + "_paused", row["control_id"])

    # ------------------------------------------------------------ maintenance

    def prune(self) -> int:
        """Delete resumed and expired controls older than 30 days."""
        cutoff = time.time() - 30 * 86400
        with self._lock, closing(self._connect()) as db:
            cur = db.execute(
                "DELETE FROM security_controls WHERE"
                "  (resumed_at IS NOT NULL AND resumed_at < ?) OR"
                "  (expires_at IS NOT NULL AND expires_at < ?)",
                (cutoff, cutoff),
            )
        return cur.rowcount

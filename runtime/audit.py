"""Local SQLite audit history.

Stores *who* (principal display name and kind) did *what* (tool/method) with
*which outcome* and *how long it took*. It never stores credentials, request
bodies, file contents or command output.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from redaction import redact, redact_obj


_VALID_NAME_RE = re.compile(r'^[A-Za-z0-9._/\-]+$')
_MAX_TARGET_CHARS = 500
_MAX_LEGACY_DETAIL_BYTES = 8000


def _safe_name(value: str, fallback: str = "unknown") -> str:
    """Return *value* unchanged when it looks like a valid structured name
    (alphanumeric, dots, hyphens, underscores, forward-slashes), otherwise
    return *fallback* so callers never store a fully-redacted token as the
    tool or status column value.
    """
    if isinstance(value, str) and len(value) <= 120 and _VALID_NAME_RE.fullmatch(value):
        return value
    return fallback


def _create_private_file(path: Path) -> None:
    """Ensure a SQLite file (and therefore its -wal/-shm siblings) is owner-only."""
    if not path.exists():
        fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    for suffix in ("-wal", "-shm"):
        sibling = Path(str(path) + suffix)
        try:
            os.chmod(sibling, 0o600)
        except FileNotFoundError:
            # WAL/SHM files may not exist yet or may disappear between
            # WAL checkpoints; treat as normal rather than a generic OSError.
            pass
        except OSError:
            pass


class AuditStore:
    def __init__(self, config_dir: Path):
        self.path = Path(config_dir) / "loopback.db"
        self._lock = threading.RLock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        _create_private_file(self.path)
        with self._connect() as db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    tool TEXT NOT NULL,
                    status TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    target TEXT,
                    detail TEXT
                )
                """
            )
            db.execute("CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts DESC)")
            cols = {row[1] for row in db.execute("PRAGMA table_info(audit_events)").fetchall()}
            if "principal" not in cols:
                db.execute("ALTER TABLE audit_events ADD COLUMN principal TEXT")
            if "principal_kind" not in cols:
                db.execute("ALTER TABLE audit_events ADD COLUMN principal_kind TEXT")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA busy_timeout=10000")
        except sqlite3.DatabaseError:
            pass
        return db

    def record(
        self,
        tool: str,
        status: str,
        *,
        duration_ms: int = 0,
        target: str | None = None,
        detail: dict[str, Any] | None = None,
        principal: str | None = None,
        principal_kind: str | None = None,
    ) -> None:
        # Ignore non-dict detail values silently.
        if not isinstance(detail, dict):
            detail = {}
        else:
            detail = dict(detail)

        principal = principal or detail.pop("principal", None)
        principal_kind = principal_kind or detail.pop("principal_kind", None)

        # Sanitize structured fields: redact first, then validate name shape.
        tool = _safe_name(redact(tool))
        status = _safe_name(redact(status))
        if principal_kind is not None:
            principal_kind = _safe_name(redact(str(principal_kind)))

        payload = json.dumps(redact_obj(detail), separators=(",", ":"), ensure_ascii=False)
        if len(payload.encode("utf-8")) > 4000:
            payload = '{"truncated":true}'

        # Cap target *after* redaction so the stored value is both clean and bounded.
        if target is not None:
            target = redact(target)[:_MAX_TARGET_CHARS]

        if principal is not None:
            principal = redact(principal)

        with self._lock, self._connect() as db:
            db.execute(
                "INSERT INTO audit_events(ts,tool,status,duration_ms,target,detail,principal,principal_kind) VALUES(?,?,?,?,?,?,?,?)",
                (time.time(), tool, status, int(duration_ms), target, payload, principal, principal_kind),
            )

    def recent(self, limit: int = 100) -> list[dict[str, Any]]:
        n = max(1, min(int(limit), 1000))
        with self._connect() as db:
            rows = db.execute(
                "SELECT id,ts,tool,status,duration_ms,target,detail,principal,principal_kind FROM audit_events ORDER BY id DESC LIMIT ?",
                (n,),
            ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            # Bound and parse legacy detail; ignore non-dict payloads.
            raw = item.get("detail") or "{}"
            if not isinstance(raw, str) or len(raw.encode("utf-8")) > _MAX_LEGACY_DETAIL_BYTES:
                item["detail"] = {"truncated": True}
            else:
                try:
                    parsed = json.loads(raw)
                    item["detail"] = parsed if isinstance(parsed, dict) else {}
                except (ValueError, RecursionError):
                    item["detail"] = {}
            for key in ("tool", "status", "principal_kind"):
                if item.get(key) is not None:
                    item[key] = _safe_name(redact(item[key]))
            if item.get("target") is not None:
                item["target"] = redact(item["target"])[:_MAX_TARGET_CHARS]
            # Keep existing principal association in the detail envelope.
            if item.get("principal"):
                item["detail"]["principal"] = item["principal"]
                item["detail"]["principal_kind"] = item.get("principal_kind")
            out.append(redact_obj(item))
        return out

    def security_windows(self, *, end_bucket: int, seconds: int = 900, count: int = 96) -> dict[int, tuple[int, int]]:
        """Bounded numeric audit aggregates only; no identifiers or request contents."""
        if type(end_bucket) is not int or seconds != 900 or not 1 <= count <= 96:
            raise ValueError("invalid security window range")
        with self._connect() as db:
            rows = db.execute(
                "SELECT CAST(ts / ? AS INTEGER) AS bucket, COUNT(*) AS total,"
                " SUM(CASE WHEN status NOT IN ('ok','received','policy_allowed','ssh_dispatch_attempted','completed')"
                " OR tool LIKE 'security_control.%' OR tool LIKE 'security_learning.%' THEN 1 ELSE 0 END) AS incidents"
                " FROM audit_events WHERE ts>=? AND ts<? GROUP BY bucket",
                (seconds, (end_bucket-count)*seconds, (end_bucket+1)*seconds),
            ).fetchall()
        return {row["bucket"]: (row["total"], row["incidents"]) for row in rows}

    def stats(self, since_seconds: int = 86400) -> dict[str, Any]:
        cutoff = time.time() - max(60, int(since_seconds))
        with self._connect() as db:
            total = db.execute("SELECT COUNT(*) c FROM audit_events WHERE ts>=?", (cutoff,)).fetchone()["c"]
            failures = db.execute("SELECT COUNT(*) c FROM audit_events WHERE ts>=? "
                                  "AND status NOT IN ('ok','received','policy_allowed','ssh_dispatch_attempted','completed')",
                                  (cutoff,)).fetchone()["c"]
            top = db.execute(
                "SELECT tool,COUNT(*) c FROM audit_events WHERE ts>=? GROUP BY tool ORDER BY c DESC LIMIT 10", (cutoff,)
            ).fetchall()
            principals = db.execute(
                "SELECT principal, principal_kind, MAX(ts) last_seen, COUNT(*) calls FROM audit_events"
                " WHERE ts>=? AND principal IS NOT NULL GROUP BY principal, principal_kind ORDER BY last_seen DESC LIMIT 20",
                (cutoff,),
            ).fetchall()
        return {
            "window_seconds": int(since_seconds),
            "total": total,
            "failures": failures,
            "top_tools": [{"tool": _safe_name(redact(r["tool"])), "count": r["c"]} for r in top],
            "principals": [redact_obj(dict(r)) for r in principals],
        }

    def prune(self, retention_days: int = 90, max_rows: int = 200_000) -> int:
        if int(max_rows) < 1 or int(retention_days) < 1:
            raise ValueError("audit retention and row limit must be positive")
        cutoff = time.time() - int(retention_days) * 86400
        with self._lock, self._connect() as db:
            removed = db.execute("DELETE FROM audit_events WHERE ts<?", (cutoff,)).rowcount
            removed += db.execute(
                "DELETE FROM audit_events WHERE id <= (SELECT id FROM audit_events ORDER BY id DESC LIMIT 1 OFFSET ?)",
                (int(max_rows),)
            ).rowcount
        return removed

    def integrity(self) -> str:
        with self._connect() as db:
            return str(db.execute("PRAGMA integrity_check").fetchone()[0])

    def size_bytes(self) -> int:
        total = 0
        try:
            total += self.path.stat().st_size
        except OSError:
            return 0
        for suffix in ("-wal", "-shm"):
            try:
                total += Path(str(self.path) + suffix).stat().st_size
            except FileNotFoundError:
                # WAL/SHM files may disappear between WAL checkpoints; not an error.
                pass
            except OSError:
                pass
        return total

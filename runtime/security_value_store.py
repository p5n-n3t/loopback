"""Durable bounded private usage ledger store.

Persists price snapshots, attempts, jobs and corrections in a local
owner-only SQLite database.  Records are imported in atomic validated
batches and loaded into an in-memory UsageValueLedger for arithmetic.

Design constraints (SECURITY-AND-VALUE.md §7):
  · No provider calls, no network, no fabricated billing.
  · Numeric records only — identifiers stay on ledger records.
  · Bounded rows per table and configurable retention.
  · Atomic batch import, idempotent on exact duplicate; conflicting
    duplicate (same id, different content) rejects the whole batch.
  · Attempt/job compatibility enforced at import (task_type and scope
    fields must match, mirroring UsageValueLedger._check_record_compatibility).
  · summary() tracks load errors; partial data is surfaced as explicit
    gaps and comparison is suppressed rather than silently dropped.
  · summary() output is compatible with GET /api/admin/security/value.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from security_value import (
    Attempt,
    Correction,
    Job,
    LedgerError,
    PriceSnapshot,
    TokenUse,
    UsageValueLedger,
)

DB_FILENAME = "security_value_ledger.db"
SCHEMA_VERSION = 1

MAX_PRICES = 500
MAX_ATTEMPTS = 10_000
MAX_JOBS = 5_000
MAX_CORRECTIONS = 2_000
MAX_IMPORT_BATCHES = 2_000
MAX_BATCH_SIZE = 500
MAX_RETENTION_DAYS = 180

_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS price_snapshots (
    snapshot_id              TEXT PRIMARY KEY,
    currency                 TEXT NOT NULL,
    retrieved_at             TEXT NOT NULL,
    input_per_million        TEXT NOT NULL,
    cached_input_per_million TEXT NOT NULL,
    output_per_million       TEXT NOT NULL,
    fresh_until              TEXT,
    ingested_at              REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS attempts (
    attempt_id        TEXT PRIMARY KEY,
    receipt_id        TEXT NOT NULL,
    task_id           TEXT NOT NULL,
    arm               TEXT NOT NULL,
    task_type         TEXT NOT NULL,
    billing           TEXT NOT NULL,
    charge            TEXT,
    currency          TEXT NOT NULL,
    provenance        TEXT NOT NULL,
    is_retry          INTEGER NOT NULL DEFAULT 0,
    tokens_json       TEXT,
    price_snapshot_id TEXT,
    active_intervals  TEXT NOT NULL DEFAULT '[]',
    elapsed_seconds   INTEGER,
    token_subject     TEXT,
    observed_at       TEXT NOT NULL DEFAULT '',
    account           TEXT NOT NULL DEFAULT '',
    grant_ref         TEXT NOT NULL DEFAULT '',
    provider          TEXT NOT NULL DEFAULT '',
    period            TEXT NOT NULL DEFAULT '',
    content_hash      TEXT NOT NULL DEFAULT '',
    ingested_at       REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_att_task     ON attempts(task_id, arm);
CREATE INDEX IF NOT EXISTS idx_att_ingested ON attempts(ingested_at);

CREATE TABLE IF NOT EXISTS jobs (
    task_id          TEXT NOT NULL,
    arm              TEXT NOT NULL,
    accepted         INTEGER NOT NULL,
    inclusion_reason TEXT NOT NULL,
    task_type        TEXT NOT NULL,
    pair_id          TEXT,
    account          TEXT NOT NULL DEFAULT '',
    grant_ref        TEXT NOT NULL DEFAULT '',
    provider         TEXT NOT NULL DEFAULT '',
    period           TEXT NOT NULL DEFAULT '',
    content_hash     TEXT NOT NULL DEFAULT '',
    ingested_at      REAL NOT NULL,
    PRIMARY KEY (task_id, arm)
);
CREATE INDEX IF NOT EXISTS idx_job_ingested ON jobs(ingested_at);

CREATE TABLE IF NOT EXISTS corrections (
    rowid_        INTEGER PRIMARY KEY AUTOINCREMENT,
    attempt_id    TEXT NOT NULL,
    charge        TEXT,
    billing       TEXT NOT NULL,
    reason        TEXT NOT NULL,
    approved      INTEGER NOT NULL,
    content_hash  TEXT NOT NULL,
    ingested_at   REAL NOT NULL,
    UNIQUE (content_hash)
);
CREATE INDEX IF NOT EXISTS idx_corr_attempt  ON corrections(attempt_id);
CREATE INDEX IF NOT EXISTS idx_corr_ingested ON corrections(ingested_at);

CREATE TABLE IF NOT EXISTS import_batches (
    batch_id     TEXT PRIMARY KEY,
    imported_at  REAL NOT NULL,
    record_count INTEGER NOT NULL,
    inserted     INTEGER NOT NULL,
    skipped      INTEGER NOT NULL,
    rejected     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_batch_imported ON import_batches(imported_at);
"""


class LedgerStoreError(ValueError):
    """Import rejected. Nothing was stored."""


@dataclass
class ImportResult:
    batch_id: str
    inserted: int
    skipped: int
    rejected: int
    errors: list[str]
    ok: bool

    def as_dict(self) -> dict:
        return {
            "batch_id": self.batch_id,
            "inserted": self.inserted,
            "skipped": self.skipped,
            "rejected": self.rejected,
            "errors": self.errors,
            "ok": self.ok,
        }


# ------------------------------------------------------------------ helpers


def _create_private_file(path: Path) -> None:
    if not path.exists():
        os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _tokens_to_json(t: TokenUse | None) -> str | None:
    if t is None:
        return None
    return json.dumps({
        "inclusive_input": t.inclusive_input,
        "cached_input": t.cached_input,
        "billable_output": t.billable_output,
        "reasoning_tokens": t.reasoning_tokens,
        "output_includes_reasoning": t.output_includes_reasoning,
        "cache_write_tokens": t.cache_write_tokens,
        "cache_write_included_in_input": t.cache_write_included_in_input,
        "separately_priced": str(t.separately_priced),
        "compatible": t.compatible,
    }, sort_keys=True)


def _tokens_from_json(s: str | None) -> TokenUse | None:
    if s is None:
        return None
    d = json.loads(s)
    sp = Decimal(str(d.get("separately_priced", 0)))
    return TokenUse(
        inclusive_input=d.get("inclusive_input"),
        cached_input=d.get("cached_input"),
        billable_output=d.get("billable_output"),
        reasoning_tokens=d.get("reasoning_tokens"),
        output_includes_reasoning=_parse_bool(d, "output_includes_reasoning"),
        cache_write_tokens=d.get("cache_write_tokens"),
        cache_write_included_in_input=_parse_bool(d, "cache_write_included_in_input"),
        separately_priced=sp,
        compatible=_parse_bool(d, "compatible", True),
    )


def _price_from_row(row: sqlite3.Row) -> PriceSnapshot:
    return PriceSnapshot(
        snapshot_id=row["snapshot_id"],
        currency=row["currency"],
        retrieved_at=row["retrieved_at"],
        input_per_million=Decimal(row["input_per_million"]),
        cached_input_per_million=Decimal(row["cached_input_per_million"]),
        output_per_million=Decimal(row["output_per_million"]),
        fresh_until=row["fresh_until"],
    )


def _attempt_from_row(row: sqlite3.Row) -> Attempt:
    intervals_raw = json.loads(row["active_intervals"] or "[]")
    intervals = tuple((s, e) for s, e in intervals_raw)
    if any(type(s) is not int or type(e) is not int for s, e in intervals):
        raise LedgerStoreError("invalid active_intervals")
    return Attempt(
        attempt_id=row["attempt_id"],
        receipt_id=row["receipt_id"],
        task_id=row["task_id"],
        arm=row["arm"],
        task_type=row["task_type"],
        billing=row["billing"],
        charge=Decimal(row["charge"]) if row["charge"] is not None else None,
        currency=row["currency"],
        provenance=row["provenance"],
        is_retry=bool(row["is_retry"]),
        tokens=_tokens_from_json(row["tokens_json"]),
        price_snapshot_id=row["price_snapshot_id"],
        active_intervals=intervals,
        elapsed_seconds=row["elapsed_seconds"],
        token_subject=row["token_subject"],
        observed_at=row["observed_at"] or "",
        account=row["account"] or "",
        grant_ref=row["grant_ref"] or "",
        provider=row["provider"] or "",
        period=row["period"] or "",
    )


def _job_from_row(row: sqlite3.Row) -> Job:
    return Job(
        task_id=row["task_id"],
        arm=row["arm"],
        accepted=bool(row["accepted"]),
        inclusion_reason=row["inclusion_reason"],
        task_type=row["task_type"],
        pair_id=row["pair_id"],
        account=row["account"] or "",
        grant_ref=row["grant_ref"] or "",
        provider=row["provider"] or "",
        period=row["period"] or "",
    )


def _correction_from_row(row: sqlite3.Row) -> Correction:
    return Correction(
        attempt_id=row["attempt_id"],
        charge=Decimal(row["charge"]) if row["charge"] is not None else None,
        billing=row["billing"],
        reason=row["reason"],
        approved=bool(row["approved"]),
    )


# ------------------------------------------------------------------ content hashes


def _attempt_hash(a: Attempt) -> str:
    data = {
        "receipt_id": a.receipt_id,
        "task_id": a.task_id,
        "arm": a.arm,
        "task_type": a.task_type,
        "billing": a.billing,
        "charge": str(a.charge) if a.charge is not None else None,
        "currency": a.currency,
        "provenance": a.provenance,
        "is_retry": a.is_retry,
        "tokens_json": _tokens_to_json(a.tokens),
        "price_snapshot_id": a.price_snapshot_id,
        "active_intervals": [[s, e] for s, e in a.active_intervals],
        "elapsed_seconds": a.elapsed_seconds,
        "token_subject": a.token_subject,
        "observed_at": a.observed_at,
        "account": a.account,
        "grant_ref": a.grant_ref,
        "provider": a.provider,
        "period": a.period,
    }
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def _job_hash(j: Job) -> str:
    data = {
        "task_id": j.task_id,
        "arm": j.arm,
        "accepted": j.accepted,
        "inclusion_reason": j.inclusion_reason,
        "task_type": j.task_type,
        "pair_id": j.pair_id,
        "account": j.account,
        "grant_ref": j.grant_ref,
        "provider": j.provider,
        "period": j.period,
    }
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def _correction_hash(c: Correction) -> str:
    parts = f"{c.attempt_id}\x00{c.billing}\x00{c.charge}\x00{c.reason}\x00{c.approved}"
    return hashlib.sha256(parts.encode()).hexdigest()


# ------------------------------------------------------------------ compatibility


def _check_scope_compat(
    task_type_a: str,
    account_a: str,
    grant_ref_a: str,
    provider_a: str,
    period_a: str,
    task_type_b: str,
    account_b: str,
    grant_ref_b: str,
    provider_b: str,
    period_b: str,
    context: str,
) -> None:
    """Mirror UsageValueLedger._check_record_compatibility."""
    if task_type_a != task_type_b:
        raise LedgerStoreError(f"{context}: task_type mismatch")
    for name, va, vb in (
        ("account", account_a, account_b),
        ("grant_ref", grant_ref_a, grant_ref_b),
        ("provider", provider_a, provider_b),
        ("period", period_a, period_b),
    ):
        if va and vb and va != vb:
            raise LedgerStoreError(f"{context}: {name} mismatch")


def _check_attempt_compat(db: sqlite3.Connection, a: Attempt) -> None:
    row = db.execute(
        "SELECT task_type, account, grant_ref, provider, period FROM jobs"
        " WHERE task_id = ? AND arm = ?",
        (a.task_id, a.arm),
    ).fetchone()
    if row is None:
        return
    _check_scope_compat(
        a.task_type, a.account, a.grant_ref, a.provider, a.period,
        row["task_type"], row["account"], row["grant_ref"], row["provider"], row["period"],
        "attempt/job",
    )


def _check_job_compat(db: sqlite3.Connection, j: Job) -> None:
    for row in db.execute(
        "SELECT task_type, account, grant_ref, provider, period FROM attempts"
        " WHERE task_id = ? AND arm = ?",
        (j.task_id, j.arm),
    ).fetchall():
        _check_scope_compat(
            j.task_type, j.account, j.grant_ref, j.provider, j.period,
            row["task_type"], row["account"], row["grant_ref"], row["provider"], row["period"],
            "job/attempt",
        )


# ------------------------------------------------------------------ parsing


def _require_str(d: dict, key: str, default: str = "") -> str:
    v = d.get(key, default)
    if v is None:
        return ""
    if not isinstance(v, str):
        raise LedgerStoreError(f"invalid {key}")
    return v


def _parse_decimal(d: dict, key: str) -> Decimal:
    v = d.get(key)
    if v is None:
        raise LedgerStoreError(f"missing {key}")
    try:
        return Decimal(str(v))
    except InvalidOperation as exc:
        raise LedgerStoreError(f"invalid {key}") from exc


def _parse_opt_decimal(d: dict, key: str) -> Decimal | None:
    v = d.get(key)
    if v is None:
        return None
    try:
        return Decimal(str(v))
    except InvalidOperation as exc:
        raise LedgerStoreError(f"invalid {key}") from exc


def _parse_bool(d: dict, key: str, default: bool = False) -> bool:
    value = d.get(key, default)
    if type(value) is not bool:
        raise LedgerStoreError(f"invalid {key}")
    return value


def _parse_tokens_dict(d: dict | None) -> TokenUse | None:
    if d is None:
        return None
    if not isinstance(d, dict):
        raise LedgerStoreError("tokens must be a dict or null")
    sp_raw = d.get("separately_priced", 0)
    try:
        sp = Decimal(str(sp_raw))
    except InvalidOperation as exc:
        raise LedgerStoreError("invalid separately_priced") from exc
    return TokenUse(
        inclusive_input=d.get("inclusive_input"),
        cached_input=d.get("cached_input"),
        billable_output=d.get("billable_output"),
        reasoning_tokens=d.get("reasoning_tokens"),
        output_includes_reasoning=_parse_bool(d, "output_includes_reasoning"),
        cache_write_tokens=d.get("cache_write_tokens"),
        cache_write_included_in_input=_parse_bool(d, "cache_write_included_in_input"),
        separately_priced=sp,
        compatible=_parse_bool(d, "compatible", True),
    )


def _parse_price(rec: dict) -> PriceSnapshot:
    return PriceSnapshot(
        snapshot_id=_require_str(rec, "snapshot_id"),
        currency=_require_str(rec, "currency"),
        retrieved_at=_require_str(rec, "retrieved_at"),
        input_per_million=_parse_decimal(rec, "input_per_million"),
        cached_input_per_million=_parse_decimal(rec, "cached_input_per_million"),
        output_per_million=_parse_decimal(rec, "output_per_million"),
        fresh_until=rec.get("fresh_until"),
    )


def _parse_attempt(rec: dict) -> Attempt:
    intervals_raw = rec.get("active_intervals", [])
    if not isinstance(intervals_raw, (list, tuple)):
        raise LedgerStoreError("active_intervals must be a list")
    try:
        intervals = tuple((s, e) for s, e in intervals_raw)
        if any(type(s) is not int or type(e) is not int for s, e in intervals):
            raise LedgerStoreError("invalid active_intervals")
    except (TypeError, ValueError) as exc:
        raise LedgerStoreError("invalid active_intervals") from exc
    tokens_raw = rec.get("tokens")
    tokens = _parse_tokens_dict(tokens_raw)
    return Attempt(
        attempt_id=_require_str(rec, "attempt_id"),
        receipt_id=_require_str(rec, "receipt_id"),
        task_id=_require_str(rec, "task_id"),
        arm=_require_str(rec, "arm"),
        task_type=_require_str(rec, "task_type"),
        billing=_require_str(rec, "billing"),
        charge=_parse_opt_decimal(rec, "charge"),
        currency=_require_str(rec, "currency"),
        provenance=_require_str(rec, "provenance"),
        is_retry=_parse_bool(rec, "is_retry"),
        tokens=tokens,
        price_snapshot_id=rec.get("price_snapshot_id"),
        active_intervals=intervals,
        elapsed_seconds=rec.get("elapsed_seconds"),
        token_subject=rec.get("token_subject"),
        observed_at=_require_str(rec, "observed_at"),
        account=_require_str(rec, "account"),
        grant_ref=_require_str(rec, "grant_ref"),
        provider=_require_str(rec, "provider"),
        period=_require_str(rec, "period"),
    )


def _parse_job(rec: dict) -> Job:
    return Job(
        task_id=_require_str(rec, "task_id"),
        arm=_require_str(rec, "arm"),
        accepted=_parse_bool(rec, "accepted"),
        inclusion_reason=_require_str(rec, "inclusion_reason"),
        task_type=_require_str(rec, "task_type"),
        pair_id=rec.get("pair_id"),
        account=_require_str(rec, "account"),
        grant_ref=_require_str(rec, "grant_ref"),
        provider=_require_str(rec, "provider"),
        period=_require_str(rec, "period"),
    )


def _parse_correction(rec: dict) -> Correction:
    return Correction(
        attempt_id=_require_str(rec, "attempt_id"),
        charge=_parse_opt_decimal(rec, "charge"),
        billing=_require_str(rec, "billing"),
        reason=_require_str(rec, "reason"),
        approved=_parse_bool(rec, "approved"),
    )


def _parse_record(rec: dict) -> PriceSnapshot | Attempt | Job | Correction:
    if not isinstance(rec, dict):
        raise LedgerStoreError("record must be a dict")
    rtype = rec.get("type")
    if rtype not in ("price", "attempt", "job", "correction"):
        # Do not echo user-supplied rtype value.
        raise LedgerStoreError("unknown record type")
    try:
        if rtype == "price":
            return _parse_price(rec)
        if rtype == "attempt":
            return _parse_attempt(rec)
        if rtype == "job":
            return _parse_job(rec)
        return _parse_correction(rec)
    except LedgerError as exc:
        raise LedgerStoreError(str(exc)) from exc


# ------------------------------------------------------------------ DB writes


def _insert_one(db: sqlite3.Connection, obj: Any, now: float) -> int:
    """Insert obj atomically.  Returns 1 if inserted, 0 if idempotent duplicate.

    Raises LedgerStoreError on:
    - conflicting duplicate (same key, different content)
    - attempt/job compatibility violation (task_type or scope mismatch)
    """
    if isinstance(obj, PriceSnapshot):
        db.execute(
            "INSERT OR IGNORE INTO price_snapshots"
            " (snapshot_id, currency, retrieved_at, input_per_million,"
            "  cached_input_per_million, output_per_million, fresh_until, ingested_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                obj.snapshot_id, obj.currency, obj.retrieved_at,
                str(obj.input_per_million), str(obj.cached_input_per_million),
                str(obj.output_per_million), obj.fresh_until, now,
            ),
        )
        if db.execute("SELECT changes()").fetchone()[0] == 0:
            existing = db.execute(
                "SELECT currency, input_per_million, cached_input_per_million,"
                " output_per_million FROM price_snapshots WHERE snapshot_id = ?",
                (obj.snapshot_id,),
            ).fetchone()
            if existing and (
                existing["currency"] != obj.currency
                or existing["input_per_million"] != str(obj.input_per_million)
                or existing["cached_input_per_million"] != str(obj.cached_input_per_million)
                or existing["output_per_million"] != str(obj.output_per_million)
            ):
                raise LedgerStoreError("conflicting duplicate price snapshot")
            return 0
        return 1

    if isinstance(obj, Attempt):
        ahash = _attempt_hash(obj)
        intervals = json.dumps([[s, e] for s, e in obj.active_intervals])
        _check_attempt_compat(db, obj)
        db.execute(
            "INSERT OR IGNORE INTO attempts"
            " (attempt_id, receipt_id, task_id, arm, task_type, billing, charge, currency,"
            "  provenance, is_retry, tokens_json, price_snapshot_id, active_intervals,"
            "  elapsed_seconds, token_subject, observed_at, account, grant_ref, provider,"
            "  period, content_hash, ingested_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                obj.attempt_id, obj.receipt_id, obj.task_id, obj.arm, obj.task_type,
                obj.billing,
                str(obj.charge) if obj.charge is not None else None,
                obj.currency, obj.provenance, int(obj.is_retry),
                _tokens_to_json(obj.tokens), obj.price_snapshot_id, intervals,
                obj.elapsed_seconds, obj.token_subject, obj.observed_at,
                obj.account, obj.grant_ref, obj.provider, obj.period, ahash, now,
            ),
        )
        if db.execute("SELECT changes()").fetchone()[0] == 0:
            existing_hash = db.execute(
                "SELECT content_hash FROM attempts WHERE attempt_id = ?",
                (obj.attempt_id,),
            ).fetchone()
            if existing_hash and existing_hash["content_hash"] != ahash:
                raise LedgerStoreError("conflicting duplicate attempt")
            return 0
        return 1

    if isinstance(obj, Job):
        jhash = _job_hash(obj)
        _check_job_compat(db, obj)
        db.execute(
            "INSERT OR IGNORE INTO jobs"
            " (task_id, arm, accepted, inclusion_reason, task_type, pair_id,"
            "  account, grant_ref, provider, period, content_hash, ingested_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                obj.task_id, obj.arm, int(obj.accepted), obj.inclusion_reason,
                obj.task_type, obj.pair_id, obj.account, obj.grant_ref,
                obj.provider, obj.period, jhash, now,
            ),
        )
        if db.execute("SELECT changes()").fetchone()[0] == 0:
            existing_hash = db.execute(
                "SELECT content_hash FROM jobs WHERE task_id = ? AND arm = ?",
                (obj.task_id, obj.arm),
            ).fetchone()
            if existing_hash and existing_hash["content_hash"] != jhash:
                raise LedgerStoreError("conflicting duplicate job")
            return 0
        return 1

    if isinstance(obj, Correction):
        chash = _correction_hash(obj)
        db.execute(
            "INSERT OR IGNORE INTO corrections"
            " (attempt_id, charge, billing, reason, approved, content_hash, ingested_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                obj.attempt_id,
                str(obj.charge) if obj.charge is not None else None,
                obj.billing, obj.reason, int(obj.approved), chash, now,
            ),
        )
        return db.execute("SELECT changes()").fetchone()[0]

    raise LedgerStoreError("unknown object type")


# ------------------------------------------------------------------ partial-data nulling


_SPEND_FIELDS = (
    "billing",
    "incremental_spend",
    "known_subtotal",
    "direct_cost_per_success",
    "unit_rate_reason",
    "active_minutes",
    "active_minutes_per_success",
    "elapsed_seconds",
    "api_equivalent",
    "api_equivalent_turns",
    "price_stale",
    "allocated_fee_per_success",
)


def _null_spending(result: dict) -> None:
    """Null out all computed spending and time aggregates when partial_data=True.

    Counts (accepted_jobs, recorded_jobs, attempts, retries,
    included_allowance_attempts) are preserved; they describe what loaded.
    Comparison difference and label are suppressed.  claim_gate details are
    left intact for transparency.
    """
    for arm_data in result.get("arms", {}).values():
        for field in _SPEND_FIELDS:
            if field in arm_data:
                arm_data[field] = None
        arm_data["billing"] = "unknown"
        arm_data["unit_rate_reason"] = "partial_data"
        arm_data["api_equivalent_turns"] = 0

    cmp = result.get("comparison")
    if isinstance(cmp, dict):
        cmp["direct_difference_per_success"] = None
        cmp["difference_label"] = "unknown"
        cmp["labor_scenario_per_success"] = None


# ------------------------------------------------------------------ store


class SecurityValueStore:
    """Durable owner-private SQLite store for usage ledger records.

    Public API::

        store = SecurityValueStore(config_dir)

        # Import records (atomic, idempotent, conflict-safe).
        result = store.import_batch([
            {"type": "price", "snapshot_id": "p1", "currency": "USD",
             "retrieved_at": "2026-12-22", "input_per_million": "2",
             "cached_input_per_million": "0.5", "output_per_million": "8"},
            {"type": "attempt", "attempt_id": "a1", "receipt_id": "r1",
             "task_id": "t1", "arm": "cli", "task_type": "reconcile",
             "billing": "known_incremental", "charge": "0.50",
             "currency": "USD", "provenance": "receipt"},
            {"type": "job", "task_id": "t1", "arm": "cli", "accepted": True,
             "inclusion_reason": "matched", "task_type": "reconcile"},
        ])

        # Read summary (compatible with GET /api/admin/security/value).
        summary = store.summary()
    """

    def __init__(
        self,
        config_dir: Path | str,
        *,
        max_retention_days: int = MAX_RETENTION_DAYS,
    ) -> None:
        self._dir = Path(config_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._db_path = self._dir / DB_FILENAME
        self._lock = threading.RLock()
        self._max_retention_days = int(max_retention_days)
        _create_private_file(self._db_path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self._db_path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def _init_db(self) -> None:
        with self._lock:
            with self._connect() as db:
                db.executescript(_SCHEMA)
                db.execute(
                    "INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('version', ?)",
                    (str(SCHEMA_VERSION),),
                )

    def _prune(self, db: sqlite3.Connection) -> None:
        cutoff = time.time() - self._max_retention_days * 86400
        db.execute("DELETE FROM attempts WHERE ingested_at < ?", (cutoff,))
        db.execute("DELETE FROM jobs WHERE ingested_at < ?", (cutoff,))
        db.execute("DELETE FROM corrections WHERE ingested_at < ?", (cutoff,))
        db.execute(
            "DELETE FROM price_snapshots WHERE ingested_at < ? AND NOT EXISTS"
            " (SELECT 1 FROM attempts WHERE attempts.price_snapshot_id=price_snapshots.snapshot_id)",
            (cutoff,),
        )

    def import_batch(self, records: list[dict]) -> ImportResult:
        """Validate and persist a batch of ledger records atomically.

        Every record must have a ``"type"`` field: ``"price"``, ``"attempt"``,
        ``"job"`` or ``"correction"``.

        Exact duplicates (same id, same content) are silently skipped.
        Conflicting duplicates (same id, different content) reject the whole
        batch and nothing is stored.  Attempt/job compatibility (task_type and
        scope fields) is enforced across batches; a mismatch rejects the batch.

        Error strings contain only field names and position indices — no
        user-supplied values are echoed.
        """
        if not isinstance(records, list):
            raise LedgerStoreError("records must be a list")
        if len(records) > MAX_BATCH_SIZE:
            raise LedgerStoreError(f"batch exceeds {MAX_BATCH_SIZE} records")

        # Phase 1 — validate schema of all records; collect errors.
        parsed: list[tuple[int, Any]] = []
        errors: list[str] = []
        for idx, rec in enumerate(records):
            try:
                obj = _parse_record(rec)
                parsed.append((idx, obj))
            except (LedgerStoreError, LedgerError, Exception) as exc:
                errors.append(f"record[{idx}]: {exc}")

        if errors:
            return ImportResult(
                batch_id="rejected",
                inserted=0,
                skipped=0,
                rejected=len(errors),
                errors=errors,
                ok=False,
            )

        batch_id = "bv_" + secrets.token_urlsafe(12)
        inserted = skipped = 0
        now = time.time()

        with self._lock:
            with self._connect() as db:
                self._prune(db)

                # Check limits against actual inserted rows, so exact replay at capacity works.
                for _, obj in parsed:
                    n = _insert_one(db, obj, now)
                    inserted += n
                    skipped += 1 - n
                for table, cap, label in (
                    ("price_snapshots", MAX_PRICES, "price snapshot"),
                    ("attempts", MAX_ATTEMPTS, "attempt"),
                    ("jobs", MAX_JOBS, "job"),
                    ("corrections", MAX_CORRECTIONS, "correction"),
                ):
                    count = db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                    if count > cap:
                        raise LedgerStoreError(f"import would exceed {label} limit ({cap})")

                db.execute(
                    "INSERT INTO import_batches"
                    " (batch_id, imported_at, record_count, inserted, skipped, rejected)"
                    " VALUES (?, ?, ?, ?, ?, 0)",
                    (batch_id, now, len(records), inserted, skipped),
                )
                # Prune oldest batches after insertion so the cap is exact.
                db.execute(
                    "DELETE FROM import_batches WHERE batch_id NOT IN"
                    " (SELECT batch_id FROM import_batches"
                    "  ORDER BY imported_at DESC LIMIT ?)",
                    (MAX_IMPORT_BATCHES,),
                )

        return ImportResult(
            batch_id=batch_id,
            inserted=inserted,
            skipped=skipped,
            rejected=0,
            errors=[],
            ok=True,
        )

    def summary(self, **kwargs: Any) -> dict:
        """Load all records into an in-memory ledger and return summary().

        Load errors (e.g. corrections referencing pruned attempts) are tracked
        and surfaced as explicit gap messages.  Comparison is suppressed and
        billing is not reported as known if any attempt or job records were
        skipped — the caller must never see partial spend presented as complete.

        The result is compatible with GET /api/admin/security/value.
        """
        ledger = UsageValueLedger()
        load_errors_price = 0
        load_errors_att = 0
        load_errors_job = 0
        load_errors_corr = 0

        with self._lock:
            with self._connect() as db:
                for row in db.execute("SELECT * FROM price_snapshots"):
                    try:
                        ledger.add_price(_price_from_row(row))
                    except LedgerError:
                        load_errors_price += 1

                for row in db.execute("SELECT * FROM attempts ORDER BY ingested_at"):
                    try:
                        ledger.record_attempt(_attempt_from_row(row))
                    except LedgerError:
                        load_errors_att += 1

                for row in db.execute("SELECT * FROM jobs ORDER BY ingested_at"):
                    try:
                        ledger.record_job(_job_from_row(row))
                    except LedgerError:
                        load_errors_job += 1

                for row in db.execute("SELECT * FROM corrections ORDER BY rowid_"):
                    try:
                        ledger.correct(_correction_from_row(row))
                    except LedgerError:
                        load_errors_corr += 1

                batch_count = db.execute(
                    "SELECT COUNT(*) FROM import_batches"
                ).fetchone()[0]

        result = ledger.summary(**kwargs)
        result["import_batches"] = batch_count
        result["store_version"] = SCHEMA_VERSION

        gaps: list[str] = []
        has_data = bool(ledger.attempts or ledger.jobs)
        partial_data = (
            load_errors_price > 0
            or load_errors_att > 0
            or load_errors_job > 0
            or load_errors_corr > 0
        )

        if not has_data:
            gaps.append("No measured billing or benchmark records imported.")
        if load_errors_price > 0:
            gaps.append(
                f"{load_errors_price} price snapshot record(s) could not be loaded;"
                " API equivalent projection suppressed."
            )
        if load_errors_att > 0:
            gaps.append(
                f"{load_errors_att} attempt record(s) could not be loaded;"
                " spend totals suppressed."
            )
        if load_errors_job > 0:
            gaps.append(
                f"{load_errors_job} job record(s) could not be loaded;"
                " spend totals suppressed."
            )
        if load_errors_corr > 0:
            gaps.append(
                f"{load_errors_corr} correction record(s) could not be applied;"
                " effective charges may differ from stored originals."
            )

        result["gaps"] = gaps
        result["partial_data"] = partial_data

        # Null out all computed spending aggregates when any records failed to
        # load; counts (accepted_jobs, attempts, retries) are kept since they
        # reflect what was loaded.  The caller must never see a partial spend
        # total presented as complete.
        if partial_data:
            _null_spending(result)

        gate_status = (
            result.get("comparison", {})
            .get("claim_gate", {})
            .get("status")
        )
        result["comparison_ready"] = (
            has_data
            and not partial_data
            and gate_status == "PASS"
        )
        return result

    def stats(self) -> dict:
        """Row counts and configuration limits."""
        with self._lock:
            with self._connect() as db:
                return {
                    "price_snapshots": db.execute(
                        "SELECT COUNT(*) FROM price_snapshots"
                    ).fetchone()[0],
                    "attempts": db.execute(
                        "SELECT COUNT(*) FROM attempts"
                    ).fetchone()[0],
                    "jobs": db.execute(
                        "SELECT COUNT(*) FROM jobs"
                    ).fetchone()[0],
                    "corrections": db.execute(
                        "SELECT COUNT(*) FROM corrections"
                    ).fetchone()[0],
                    "import_batches": db.execute(
                        "SELECT COUNT(*) FROM import_batches"
                    ).fetchone()[0],
                    "max_retention_days": self._max_retention_days,
                    "limits": {
                        "max_prices": MAX_PRICES,
                        "max_attempts": MAX_ATTEMPTS,
                        "max_jobs": MAX_JOBS,
                        "max_corrections": MAX_CORRECTIONS,
                        "max_batch_size": MAX_BATCH_SIZE,
                        "max_import_batches": MAX_IMPORT_BATCHES,
                    },
                }

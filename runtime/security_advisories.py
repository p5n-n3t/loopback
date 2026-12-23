"""Offline security advisory ingestion and version/staleness/rollback guard.

Design rules (consistent with the product's existing security patterns):

* No network calls, ever.  Advisory data is embedded here or loaded from a
  local file path the caller supplies; retrieval from remote sources is the
  caller's responsibility and must happen outside this module.
* No code execution from feed data.  Advisories are plain structured records;
  the ingest path only deserialises JSON and validates a SHA-256 digest.
* Explicit provenance.  Every ingested bundle records its ``source_label``,
  its ``issued_at`` timestamp, and a SHA-256 digest of its canonical JSON
  serialisation so tampering or truncation is detectable.
* Advisory only.  This module never denies, blocks, or terminates anything.
  It returns structured findings for the operator to act on.
* Private file.  The SQLite store is created mode 0600, following the same
  ``_create_private_file`` helper used by ``audit.py`` and ``shield.py``.
* Standard library only.  No third-party dependencies.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from audit import _create_private_file
except ImportError:  # standalone / test use without the full runtime
    def _create_private_file(path: Path) -> None:  # type: ignore[misc]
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
            except (FileNotFoundError, OSError):
                pass


# ---------------------------------------------------------------------------
# Version helpers — standard-library implementation, no packaging dependency
# ---------------------------------------------------------------------------

_PRE_ORDER: dict[str, int] = {
    "dev": -4, "alpha": -3, "a": -3, "beta": -2, "b": -2, "rc": -1, "c": -1, "pre": -1,
}


def _parse_version(v: str) -> tuple[int, int, int, int, int]:
    """Parse a PEP-440-ish / semver version string to a stable 5-tuple.

    Returns ``(major, minor, patch, pre_kind, pre_num)`` where:

    * ``pre_kind = 0``  for a release (e.g. ``4.0.0``).
    * ``pre_kind < 0``  for a pre-release (dev=-4, alpha=-3, beta=-2, rc=-1).

    This fixed-width representation correctly orders pre-releases strictly
    before their corresponding release without relying on tuple-length tricks::

        4.0.0rc1  → (4, 0, 0, -1, 1) < (4, 0, 0, 0, 0) ← 4.0.0
        4.0.0a1   → (4, 0, 0, -3, 1) < (4, 0, 0, -2, 1) ← 4.0.0b1

    Handles an optional leading ``v``, dot/hyphen/plus separators, and
    concatenated forms such as ``4.0.0rc1`` or ``4.0.0-beta.2``.
    Unrecognised tokens are ignored; missing numeric components default to 0.
    """
    v = re.sub(r"\s+", "", v.lstrip("v"))
    segments = re.split(r"[.\-+]", v)

    numeric: list[int] = []
    pre_kind = 0
    pre_num = 0
    found_pre = False

    for seg in segments:
        seg_l = seg.lower()
        if re.fullmatch(r"\d+", seg_l) and not found_pre:
            numeric.append(int(seg_l))
            continue
        # Concatenated form: "0rc1", "0alpha2", "0beta1"
        m = re.match(r"^(\d+)([a-z]+)(\d*)$", seg_l)
        if m:
            n, tag, p = m.groups()
            numeric.append(int(n))
            pre_kind = _PRE_ORDER.get(tag, -5)
            pre_num = int(p) if p else 0
            found_pre = True
            break
        # Standalone pre-release label: "rc1", "alpha", "beta2"
        m2 = re.match(r"^([a-z]+)(\d*)$", seg_l)
        if m2:
            tag, p = m2.groups()
            pre_kind = _PRE_ORDER.get(tag, -5)
            pre_num = int(p) if p else 0
            found_pre = True
        break  # stop at any non-numeric / non-label token

    major = numeric[0] if len(numeric) >= 1 else 0
    minor = numeric[1] if len(numeric) >= 2 else 0
    patch = numeric[2] if len(numeric) >= 3 else 0
    return (major, minor, patch, pre_kind, pre_num)


def _version_satisfies(version: str, specifier: str) -> bool:
    """Test whether *version* satisfies a single ``<op> <ref>`` specifier.

    Supported operators: ``<``, ``<=``, ``>``, ``>=``, ``=``, ``==``, ``!=``.
    Returns ``False`` on parse failure (safe conservative default).
    """
    specifier = specifier.strip()
    m = re.match(r"^(<=?|>=?|={1,2}|!=)\s*(.+)$", specifier)
    if not m:
        return False
    op, ref = m.group(1), m.group(2).strip()
    try:
        v = _parse_version(version)
        r = _parse_version(ref)
    except Exception:
        return False
    if op in ("=", "=="):
        return v == r
    if op == "!=":
        return v != r
    if op == "<":
        return v < r
    if op == "<=":
        return v <= r
    if op == ">":
        return v > r
    if op == ">=":
        return v >= r
    return False


def _version_in_range(version: str, range_spec: str) -> bool:
    """Return True when *version* satisfies all comma-separated specifiers in *range_spec*."""
    for part in range_spec.split(","):
        part = part.strip()
        if part and not _version_satisfies(version, part):
            return False
    return True


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Advisory:
    """An immutable advisory record."""

    id: str
    """Stable identifier, e.g. ``LB-2024-001``."""

    severity: str
    """One of: ``critical``, ``high``, ``medium``, ``low``, ``informational``."""

    affected: str
    """Comma-separated version specifiers, e.g. ``>= 3.0.0, < 3.8.0``."""

    summary: str
    """Single-sentence description — no credentials, tokens, or exploit details."""

    fixed_in: str | None = None
    """First version that resolves the advisory, or ``None`` if unresolved."""

    cve: str | None = None
    """CVE identifier if assigned."""

    references: tuple[str, ...] = field(default_factory=tuple)
    """Descriptive references (prose pointers to docs / changelog sections)."""

    def matches(self, version: str) -> bool:
        """Return True if *version* falls inside this advisory's affected range."""
        return _version_in_range(version, self.affected)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "severity": self.severity,
            "affected": self.affected,
            "summary": self.summary,
            "fixed_in": self.fixed_in,
            "cve": self.cve,
            "references": list(self.references),
        }


@dataclass(frozen=True)
class AdvisoryBundle:
    """A provenance-tagged, digest-verified collection of advisories."""

    schema_version: int
    """Bundle schema version for future migration."""

    issued_at: str
    """ISO 8601 UTC timestamp when this bundle was authored."""

    source_label: str
    """Human-readable provenance tag: ``"embedded"``, ``"file:/path/to/file"``."""

    advisories: tuple[Advisory, ...]
    """The advisory records in this bundle."""

    sha256: str
    """Hex-encoded SHA-256 of ``canonical_json(...)`` for this bundle."""

    @staticmethod
    def canonical_json(
        schema_version: int,
        issued_at: str,
        source_label: str,
        advisories: list[dict[str, Any]],
    ) -> str:
        """Deterministic JSON serialisation used for digest computation.

        Sorted keys, no extra whitespace, ASCII-safe — so the digest is
        reproducible across platforms and Python versions.
        """
        return json.dumps(
            {
                "schema_version": schema_version,
                "issued_at": issued_at,
                "source_label": source_label,
                "advisories": advisories,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )

    def verify(self) -> bool:
        """Return True when the stored SHA-256 matches the bundle's contents."""
        raw = self.canonical_json(
            self.schema_version,
            self.issued_at,
            self.source_label,
            [a.as_dict() for a in self.advisories],
        )
        return hashlib.sha256(raw.encode("ascii")).hexdigest() == self.sha256


@dataclass(frozen=True)
class IngestResult:
    """Outcome of a single :meth:`AdvisoryStore.ingest` call."""

    ok: bool
    inserted: int
    skipped: int
    source_label: str
    issued_at: str
    sha256: str
    error: str | None = None


@dataclass(frozen=True)
class VersionGuard:
    """Advisory verdict from :meth:`AdvisoryStore.check_version`."""

    installed: str
    """The version currently installed."""

    candidate: str
    """The version being evaluated (may equal *installed*)."""

    is_rollback: bool
    """True when *candidate* is older than the peak version ever recorded."""

    advisories_for_candidate: tuple[Advisory, ...]
    """Advisories whose affected range includes *candidate*."""

    advisories_for_installed: tuple[Advisory, ...]
    """Advisories whose affected range includes the current *installed* version."""

    verdict: str
    """One of: ``ok``, ``rollback``, ``vulnerable``, ``rollback_and_vulnerable``."""

    def as_dict(self) -> dict[str, Any]:
        return {
            "installed": self.installed,
            "candidate": self.candidate,
            "is_rollback": self.is_rollback,
            "verdict": self.verdict,
            "advisories_for_candidate": [a.as_dict() for a in self.advisories_for_candidate],
            "advisories_for_installed": [a.as_dict() for a in self.advisories_for_installed],
        }


@dataclass(frozen=True)
class StalenessInfo:
    """Age and provenance of the advisory data currently in the store."""

    issued_at: str | None
    """ISO 8601 UTC of the most recently ingested bundle, or ``None``."""

    source_label: str | None
    """Source label of the most recently ingested bundle, or ``None``."""

    age_seconds: float | None
    """Seconds since ``issued_at``, or ``None`` when no bundle is loaded."""

    is_stale: bool
    """True when ``age_seconds`` exceeds ``max_age_days * 86400``, or no data."""

    max_age_days: int
    """The configured staleness threshold in days."""


# ---------------------------------------------------------------------------
# Embedded offline advisory bundle
# ---------------------------------------------------------------------------

def _build_embedded_bundle() -> AdvisoryBundle:
    """Return the compiled-in advisory bundle — intentionally empty.

    The embedded bundle carries no advisory entries.  Real advisories must be
    imported manually via :func:`load_bundle_from_file` from a file whose
    provenance the operator has independently verified.

    Important trust boundaries:
    * SHA-256 digest integrity proves a bundle was not accidentally corrupted
      or truncated after the operator obtained it.  It does NOT authenticate
      the source or certify that the advisory claims are accurate.
    * Coverage is unknown.  An empty store does not mean there are no
      vulnerabilities — it means no advisories have been ingested yet.
    * Automatic enforcement is never applied; all results are advisory only.

    Pure computation — no I/O, no network.
    """
    adv_data: list[dict[str, Any]] = []
    issued_at = "2026-01-15T00:00:00Z"
    source_label = "embedded"
    schema_version = 1
    canonical = AdvisoryBundle.canonical_json(schema_version, issued_at, source_label, adv_data)
    sha256 = hashlib.sha256(canonical.encode("ascii")).hexdigest()
    return AdvisoryBundle(
        schema_version=schema_version,
        issued_at=issued_at,
        source_label=source_label,
        advisories=(),
        sha256=sha256,
    )


EMBEDDED_BUNDLE: AdvisoryBundle = _build_embedded_bundle()
"""Compiled-in bundle with zero advisories.

Ingest it to establish the store's schema and staleness baseline.  Real
advisory data requires a separately obtained, operator-verified bundle file
loaded via :func:`load_bundle_from_file`.  Digest integrity alone is not
content authenticity.
"""


# ---------------------------------------------------------------------------
# Bundle loader — optional local-file path
# ---------------------------------------------------------------------------

def load_bundle_from_file(path: Path | str) -> AdvisoryBundle:
    """Load and validate an advisory bundle from a local JSON file.

    The file must contain the same keys produced by
    :meth:`AdvisoryBundle.canonical_json`.  The ``sha256`` field in the file is
    re-verified against the contents before the bundle is returned.

    Raises :class:`ValueError` on schema violations or digest mismatch.
    Raises :class:`OSError` / :class:`json.JSONDecodeError` on I/O or parse failure.
    No network access is performed.
    """
    path = Path(path)
    with path.open("rb") as handle:
        raw = handle.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("advisory bundle exceeds 1 MiB")
    data = json.loads(raw.decode("utf-8"))

    if not isinstance(data, dict):
        raise ValueError("bundle file must be a JSON object")
    missing = {"schema_version", "issued_at", "source_label", "advisories", "sha256"} - data.keys()
    if missing:
        raise ValueError(f"bundle missing required keys: {missing}")

    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ValueError("unsupported advisory bundle schema")
    adv_dicts: list[dict[str, Any]] = data["advisories"]
    if not isinstance(adv_dicts, list):
        raise ValueError("'advisories' must be a JSON array")

    if len(adv_dicts) > 1000:
        raise ValueError("too many advisories in bundle")
    advisories: list[Advisory] = []
    for i, d in enumerate(adv_dicts):
        if not isinstance(d, dict):
            raise ValueError(f"advisory[{i}] is not an object")
        for key in ("id", "severity", "affected", "summary"):
            if not isinstance(d.get(key), str):
                raise ValueError(f"advisory[{i}] missing required string field '{key}'")
        advisories.append(Advisory(
            id=d["id"],
            severity=d["severity"],
            affected=d["affected"],
            summary=d["summary"],
            fixed_in=d.get("fixed_in"),
            cve=d.get("cve"),
            references=tuple(d.get("references") or []),
        ))

    source_label = str(data.get("source_label") or f"file:{path}")
    bundle = AdvisoryBundle(
        schema_version=int(data["schema_version"]),
        issued_at=str(data["issued_at"]),
        source_label=source_label,
        advisories=tuple(advisories),
        sha256=str(data["sha256"]),
    )
    if not bundle.verify():
        raise ValueError(
            f"sha256 mismatch loading {path}: stored digest does not match bundle contents"
        )
    return bundle


# ---------------------------------------------------------------------------
# Advisory store
# ---------------------------------------------------------------------------

class AdvisoryStore:
    """Offline advisory store backed by a private SQLite file (mode 0600).

    Thread-safe.  No network calls.  Advisory only — never denies access.

    Typical usage::

        store = AdvisoryStore(config_dir)
        store.ingest(EMBEDDED_BUNDLE)        # idempotent
        store.record_version("4.1.0")        # call once at startup
        guard = store.check_version("4.1.0", "4.0.0")  # check a candidate
        print(guard.verdict)                 # e.g. "vulnerable"
    """

    DB_FILENAME = "security_advisories.db"
    SCHEMA_VERSION = 1

    def __init__(self, config_dir: Path | str, max_age_days: int = 90) -> None:
        self.config_dir = Path(config_dir)
        self.max_age_days = int(max_age_days)
        self._lock = threading.RLock()
        self.path = self.config_dir / self.DB_FILENAME
        self.config_dir.mkdir(parents=True, exist_ok=True)
        _create_private_file(self.path)
        self._init_db()

    # ------------------------------------------------------------------ internal

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA busy_timeout=10000")
        except sqlite3.DatabaseError:
            pass
        return db

    def _init_db(self) -> None:
        with self._lock, self._connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS bundles (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    ingested_at     REAL    NOT NULL,
                    issued_at       TEXT    NOT NULL,
                    source_label    TEXT    NOT NULL,
                    schema_version  INTEGER NOT NULL,
                    sha256          TEXT    NOT NULL UNIQUE,
                    advisory_count  INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS advisories (
                    id              TEXT PRIMARY KEY,
                    bundle_sha256   TEXT NOT NULL,
                    severity        TEXT NOT NULL,
                    affected        TEXT NOT NULL,
                    summary         TEXT NOT NULL,
                    fixed_in        TEXT,
                    cve             TEXT,
                    references_json TEXT NOT NULL DEFAULT '[]'
                );
                CREATE INDEX IF NOT EXISTS idx_adv_bundle ON advisories(bundle_sha256);
                CREATE TABLE IF NOT EXISTS version_log (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    recorded_at REAL    NOT NULL,
                    version     TEXT    NOT NULL,
                    source      TEXT    NOT NULL
                );
                """
            )

    @staticmethod
    def _load_advisory(row: sqlite3.Row) -> Advisory:
        try:
            refs: tuple[str, ...] = tuple(json.loads(row["references_json"] or "[]"))
        except (ValueError, TypeError):
            refs = ()
        return Advisory(
            id=row["id"],
            severity=row["severity"],
            affected=row["affected"],
            summary=row["summary"],
            fixed_in=row["fixed_in"],
            cve=row["cve"],
            references=refs,
        )

    # ------------------------------------------------------------------ ingest

    def ingest(self, bundle: AdvisoryBundle) -> IngestResult:
        """Ingest an advisory bundle after verifying its provenance digest.

        Verification failure returns an :class:`IngestResult` with ``ok=False``
        and an ``error`` description — no exception is raised so callers can
        surface the finding rather than crash.

        Already-known advisory IDs are skipped (``OR IGNORE``), so re-ingesting
        the same bundle is safe and idempotent.
        """
        if not bundle.verify():
            return IngestResult(
                ok=False, inserted=0, skipped=0,
                source_label=bundle.source_label,
                issued_at=bundle.issued_at,
                sha256=bundle.sha256,
                error="sha256 mismatch: bundle digest does not match contents",
            )

        inserted = skipped = 0
        now = time.time()
        with self._lock, self._connect() as db:
            db.execute(
                "INSERT OR IGNORE INTO bundles"
                " (ingested_at, issued_at, source_label, schema_version, sha256, advisory_count)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (now, bundle.issued_at, bundle.source_label,
                 bundle.schema_version, bundle.sha256, len(bundle.advisories)),
            )
            for adv in bundle.advisories:
                db.execute(
                    "INSERT OR IGNORE INTO advisories"
                    " (id, bundle_sha256, severity, affected, summary, fixed_in, cve, references_json)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        adv.id, bundle.sha256, adv.severity, adv.affected,
                        adv.summary, adv.fixed_in, adv.cve,
                        json.dumps(list(adv.references), ensure_ascii=False),
                    ),
                )
                if db.execute("SELECT changes()").fetchone()[0]:
                    inserted += 1
                else:
                    skipped += 1

        return IngestResult(
            ok=True, inserted=inserted, skipped=skipped,
            source_label=bundle.source_label,
            issued_at=bundle.issued_at,
            sha256=bundle.sha256,
        )

    # ------------------------------------------------------------------ query

    def advisories_for(self, version: str) -> list[Advisory]:
        """Return all stored advisories whose affected range includes *version*."""
        with self._lock, self._connect() as db:
            rows = db.execute("SELECT * FROM advisories ORDER BY id").fetchall()
        return [self._load_advisory(r) for r in rows if _version_in_range(version, r["affected"])]

    def all_advisories(self) -> list[Advisory]:
        """Return every stored advisory, ordered by id."""
        with self._lock, self._connect() as db:
            rows = db.execute("SELECT * FROM advisories ORDER BY id").fetchall()
        return [self._load_advisory(r) for r in rows]

    # ------------------------------------------------------------------ version log / rollback guard

    def record_version(self, version: str, source: str = "runtime") -> None:
        """Record that *version* was observed running.

        Call once at startup.  Stored in the private version_log table and used
        by :meth:`peak_version` to detect rollbacks.
        """
        with self._lock, self._connect() as db:
            db.execute(
                "INSERT INTO version_log (recorded_at, version, source) VALUES (?, ?, ?)",
                (time.time(), version.strip(), source[:64]),
            )

    def peak_version(self) -> str | None:
        """Return the highest version ever recorded in the version log, or ``None``."""
        with self._lock, self._connect() as db:
            rows = db.execute("SELECT DISTINCT version FROM version_log").fetchall()
        if not rows:
            return None
        return max((r["version"] for r in rows), key=_parse_version)

    def check_version(self, installed: str, candidate: str) -> VersionGuard:
        """Advisory-only version guard — never raises, never blocks.

        Returns a :class:`VersionGuard` whose ``verdict`` is one of:

        ``ok``
            No known advisories affect *candidate* and it is not a rollback.
        ``rollback``
            *candidate* is older than the peak version ever recorded; no
            known advisories affect it.
        ``vulnerable``
            Known advisories affect *candidate*; not a rollback.
        ``rollback_and_vulnerable``
            Both conditions apply.

        The rollback comparison is against the peak version ever seen in the
        version_log, not just the current *installed* argument, so even a
        single previous high-water mark persists across restarts.
        """
        peak = self.peak_version()
        is_rollback = False
        if peak is not None:
            try:
                is_rollback = _parse_version(candidate) < _parse_version(peak)
            except Exception:
                pass

        adv_candidate = tuple(self.advisories_for(candidate))
        adv_installed = tuple(self.advisories_for(installed))
        vulnerable = bool(adv_candidate)

        if is_rollback and vulnerable:
            verdict = "rollback_and_vulnerable"
        elif is_rollback:
            verdict = "rollback"
        elif vulnerable:
            verdict = "vulnerable"
        else:
            verdict = "ok"

        return VersionGuard(
            installed=installed,
            candidate=candidate,
            is_rollback=is_rollback,
            advisories_for_candidate=adv_candidate,
            advisories_for_installed=adv_installed,
            verdict=verdict,
        )

    # ------------------------------------------------------------------ staleness

    def staleness(self) -> StalenessInfo:
        """Return staleness metadata for the most recently ingested bundle."""
        with self._lock, self._connect() as db:
            row = db.execute(
                "SELECT issued_at, source_label FROM bundles ORDER BY ingested_at DESC LIMIT 1"
            ).fetchone()

        if row is None:
            return StalenessInfo(
                issued_at=None, source_label=None,
                age_seconds=None, is_stale=True,
                max_age_days=self.max_age_days,
            )

        issued_at: str = row["issued_at"]
        source_label: str = row["source_label"]
        age: float | None = None
        try:
            dt = datetime.fromisoformat(issued_at.replace("Z", "+00:00"))
            age = time.time() - dt.timestamp()
        except (ValueError, AttributeError):
            pass

        is_stale = age is None or age < 0 or age > self.max_age_days * 86400
        return StalenessInfo(
            issued_at=issued_at,
            source_label=source_label,
            age_seconds=age,
            is_stale=is_stale,
            max_age_days=self.max_age_days,
        )

    # ------------------------------------------------------------------ summary

    def summary(self) -> dict[str, Any]:
        """Compact status dict suitable for health/topology endpoints."""
        with self._lock, self._connect() as db:
            adv_count: int = db.execute("SELECT COUNT(*) FROM advisories").fetchone()[0]
            bundle_count: int = db.execute("SELECT COUNT(*) FROM bundles").fetchone()[0]
            last_row = db.execute(
                "SELECT issued_at, source_label, sha256 FROM bundles ORDER BY ingested_at DESC LIMIT 1"
            ).fetchone()

        s = self.staleness()
        return {
            "advisory_count": adv_count,
            "bundle_count": bundle_count,
            "last_bundle": dict(last_row) if last_row else None,
            "staleness": {
                "issued_at": s.issued_at,
                "age_seconds": round(s.age_seconds, 1) if s.age_seconds is not None else None,
                "is_stale": s.is_stale,
                "max_age_days": s.max_age_days,
            },
            "note": "advisory only — no enforcement; operator review required",
        }


# ---------------------------------------------------------------------------
# Convenience helper
# ---------------------------------------------------------------------------

def advisory_check(config_dir: Path | str, version: str) -> dict[str, Any]:
    """One-call advisory check suitable for startup diagnostics.

    Creates (or reopens) the :class:`AdvisoryStore` at *config_dir*,
    auto-ingests :data:`EMBEDDED_BUNDLE` when no bundles are present,
    records *version* in the version log, and returns a dict with:

    ``advisories``
        List of advisory dicts affecting *version*.
    ``guard``
        :class:`VersionGuard` verdict dict (installed == candidate == *version*).
    ``staleness``
        Staleness info dict.
    ``note``
        Reminder that this is advisory only.
    """
    store = AdvisoryStore(config_dir)
    s = store.staleness()
    if s.issued_at is None:
        store.ingest(EMBEDDED_BUNDLE)
    store.record_version(version)
    guard = store.check_version(version, version)
    return {
        "advisories": [a.as_dict() for a in guard.advisories_for_installed],
        "guard": guard.as_dict(),
        "staleness": store.staleness().__dict__,
        "note": "advisory only — no enforcement; operator review required",
    }


def main() -> int:
    """Explicit local import only; the operator supplies a separately verified digest."""
    import argparse
    import hmac

    parser = argparse.ArgumentParser(description="Import an operator-verified offline advisory bundle")
    parser.add_argument("--config-dir", required=True, type=Path)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--expected-sha256", required=True,
                        help="Canonical bundle digest verified independently by the operator")
    args = parser.parse_args()
    try:
        bundle = load_bundle_from_file(args.bundle)
        if not hmac.compare_digest(bundle.sha256, args.expected_sha256.lower()):
            raise ValueError("bundle digest differs from operator-provided digest")
        result = AdvisoryStore(args.config_dir).ingest(bundle)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Import rejected: {error}\n")
    print(json.dumps({"ok": result.ok, "inserted": result.inserted, "skipped": result.skipped,
                      "coverage": "unknown", "automatic_enforcement": False}))
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

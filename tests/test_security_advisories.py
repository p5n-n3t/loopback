"""Tests for runtime/security_advisories.py.

Covers: version parsing, specifier matching, embedded bundle integrity,
private-file creation, ingest (success / idempotent / corrupt digest),
advisory querying, rollback guard, staleness, summary, and the convenience
helper.  All tests are offline and deterministic — no network, no live
processes, no paid calls.

Advisory data used in query/guard tests is explicitly synthetic; it is not
claimed to reflect actual vulnerabilities.  The embedded bundle is
intentionally empty — advisory data requires separate operator-verified import.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import helpers  # noqa: F401  (puts runtime/ on sys.path)

import security_advisories as sa
from security_advisories import (
    Advisory,
    AdvisoryBundle,
    AdvisoryStore,
    EMBEDDED_BUNDLE,
    IngestResult,
    StalenessInfo,
    VersionGuard,
    _parse_version,
    _version_in_range,
    _version_satisfies,
    advisory_check,
    load_bundle_from_file,
)


# ---------------------------------------------------------------------------
# Shared synthetic test bundle — not production advisory data
# ---------------------------------------------------------------------------

def _make_test_bundle() -> AdvisoryBundle:
    """Build a minimal synthetic bundle for use in tests only.

    Advisory IDs, ranges and summaries are invented for coverage purposes and
    do not represent real vulnerability records.
    """
    adv_dicts: list[dict] = [
        {
            "id": "TEST-001",
            "severity": "high",
            "affected": "< 3.5.0",
            "summary": "synthetic: affects versions before 3.5.0",
            "fixed_in": "3.5.0",
            "cve": None,
            "references": [],
        },
        {
            "id": "TEST-002",
            "severity": "medium",
            "affected": ">= 3.0.0, < 4.0.0",
            "summary": "synthetic: affects 3.x range",
            "fixed_in": "4.0.0",
            "cve": None,
            "references": [],
        },
        {
            "id": "TEST-003",
            "severity": "low",
            "affected": ">= 3.0.0, < 3.7.0",
            "summary": "synthetic: affects 3.0–3.6",
            "fixed_in": "3.7.0",
            "cve": None,
            "references": [],
        },
    ]
    issued_at = "2026-06-01T00:00:00Z"
    source_label = "test-synthetic"
    schema_version = 1
    canonical = AdvisoryBundle.canonical_json(schema_version, issued_at, source_label, adv_dicts)
    sha256 = hashlib.sha256(canonical.encode("ascii")).hexdigest()
    advisories = tuple(
        Advisory(
            id=d["id"],
            severity=d["severity"],
            affected=d["affected"],
            summary=d["summary"],
            fixed_in=d.get("fixed_in"),
            cve=d.get("cve"),
            references=tuple(d.get("references") or []),
        )
        for d in adv_dicts
    )
    return AdvisoryBundle(
        schema_version=schema_version,
        issued_at=issued_at,
        source_label=source_label,
        advisories=advisories,
        sha256=sha256,
    )


TEST_BUNDLE = _make_test_bundle()


# ---------------------------------------------------------------------------
# Version helpers
# ---------------------------------------------------------------------------

class TestParseVersion(unittest.TestCase):
    def test_simple_semver(self):
        # Returns (major, minor, patch, pre_kind=0, pre_num=0) for releases
        self.assertEqual(_parse_version("1.2.3"), (1, 2, 3, 0, 0))
        self.assertEqual(_parse_version("4.1.0"), (4, 1, 0, 0, 0))
        self.assertEqual(_parse_version("0.0.1"), (0, 0, 1, 0, 0))

    def test_leading_v(self):
        self.assertEqual(_parse_version("v3.9.0"), _parse_version("3.9.0"))

    def test_pre_release_sorts_before_release(self):
        # Every pre-release form must be strictly less than its release
        self.assertLess(_parse_version("4.0.0rc1"),   _parse_version("4.0.0"))
        self.assertLess(_parse_version("4.0.0beta2"),  _parse_version("4.0.0"))
        self.assertLess(_parse_version("4.0.0alpha1"), _parse_version("4.0.0"))
        self.assertLess(_parse_version("4.0.0dev0"),   _parse_version("4.0.0"))

    def test_pre_release_relative_order(self):
        # Concatenated form: dev < alpha < beta < rc < release
        self.assertLess(_parse_version("4.0.0dev0"),   _parse_version("4.0.0alpha1"))
        self.assertLess(_parse_version("4.0.0alpha1"), _parse_version("4.0.0beta1"))
        self.assertLess(_parse_version("4.0.0beta1"),  _parse_version("4.0.0rc1"))
        # Hyphen-separated form
        self.assertLess(_parse_version("4.0.0-alpha1"), _parse_version("4.0.0-beta1"))
        self.assertLess(_parse_version("4.0.0-beta1"),  _parse_version("4.0.0-rc1"))

    def test_ordering(self):
        versions = ["3.9.0", "4.0.0", "3.5.0", "4.1.0", "3.0.0"]
        expected = ["3.0.0", "3.5.0", "3.9.0", "4.0.0", "4.1.0"]
        self.assertEqual(sorted(versions, key=_parse_version), expected)

    def test_whitespace_stripped(self):
        self.assertEqual(_parse_version("  3.9.0  "), _parse_version("3.9.0"))


class TestVersionSatisfies(unittest.TestCase):
    def test_less_than(self):
        self.assertTrue(_version_satisfies("3.4.9", "< 3.5.0"))
        self.assertFalse(_version_satisfies("3.5.0", "< 3.5.0"))
        self.assertFalse(_version_satisfies("4.0.0", "< 3.5.0"))

    def test_less_than_or_equal(self):
        self.assertTrue(_version_satisfies("3.5.0", "<= 3.5.0"))
        self.assertTrue(_version_satisfies("3.4.9", "<= 3.5.0"))
        self.assertFalse(_version_satisfies("3.5.1", "<= 3.5.0"))

    def test_greater_than(self):
        self.assertTrue(_version_satisfies("4.0.0", "> 3.9.0"))
        self.assertFalse(_version_satisfies("3.9.0", "> 3.9.0"))

    def test_greater_than_or_equal(self):
        self.assertTrue(_version_satisfies("3.9.0", ">= 3.9.0"))
        self.assertFalse(_version_satisfies("3.8.9", ">= 3.9.0"))

    def test_equal(self):
        self.assertTrue(_version_satisfies("4.1.0", "= 4.1.0"))
        self.assertTrue(_version_satisfies("4.1.0", "== 4.1.0"))
        self.assertFalse(_version_satisfies("4.1.1", "= 4.1.0"))

    def test_not_equal(self):
        self.assertTrue(_version_satisfies("4.0.0", "!= 4.1.0"))
        self.assertFalse(_version_satisfies("4.1.0", "!= 4.1.0"))

    def test_bad_specifier_returns_false(self):
        self.assertFalse(_version_satisfies("4.1.0", ""))
        self.assertFalse(_version_satisfies("4.1.0", "~= 4.0"))
        self.assertFalse(_version_satisfies("4.1.0", "banana"))

    def test_pre_release_satisfies_range(self):
        # 4.0.0rc1 is older than 4.0.0, so "< 4.0.0" should match it
        self.assertTrue(_version_satisfies("4.0.0rc1", "< 4.0.0"))


class TestVersionInRange(unittest.TestCase):
    def test_range(self):
        self.assertTrue(_version_in_range("3.5.0", ">= 3.0.0, < 3.8.0"))
        self.assertFalse(_version_in_range("3.8.0", ">= 3.0.0, < 3.8.0"))
        self.assertFalse(_version_in_range("2.9.9", ">= 3.0.0, < 3.8.0"))

    def test_single_specifier(self):
        self.assertTrue(_version_in_range("3.4.9", "< 3.5.0"))
        self.assertFalse(_version_in_range("3.5.0", "< 3.5.0"))

    def test_empty_spec_matches_all(self):
        self.assertTrue(_version_in_range("99.0.0", ""))


# ---------------------------------------------------------------------------
# AdvisoryBundle provenance / digest
# ---------------------------------------------------------------------------

class TestAdvisoryBundle(unittest.TestCase):
    def test_embedded_bundle_verifies(self):
        self.assertTrue(EMBEDDED_BUNDLE.verify())

    def test_embedded_bundle_is_empty(self):
        # Embedded bundle carries no advisory entries by design.
        # Real advisories require separately imported, operator-verified bundles.
        self.assertEqual(len(EMBEDDED_BUNDLE.advisories), 0)
        self.assertEqual(EMBEDDED_BUNDLE.source_label, "embedded")

    def test_test_bundle_verifies(self):
        self.assertTrue(TEST_BUNDLE.verify())

    def test_mutated_bundle_fails_verify(self):
        # Tamper with the first advisory's summary and re-wrap without updating digest
        a0 = TEST_BUNDLE.advisories[0]
        tampered = Advisory(
            id=a0.id, severity=a0.severity, affected=a0.affected,
            summary="tampered summary", fixed_in=a0.fixed_in,
            cve=a0.cve, references=a0.references,
        )
        rest = TEST_BUNDLE.advisories[1:]
        bad = AdvisoryBundle(
            schema_version=TEST_BUNDLE.schema_version,
            issued_at=TEST_BUNDLE.issued_at,
            source_label=TEST_BUNDLE.source_label,
            advisories=(tampered, *rest),
            sha256=TEST_BUNDLE.sha256,  # stale digest
        )
        self.assertFalse(bad.verify())

    def test_canonical_json_is_deterministic(self):
        c1 = AdvisoryBundle.canonical_json(1, "2026-01-01T00:00:00Z", "test", [])
        c2 = AdvisoryBundle.canonical_json(1, "2026-01-01T00:00:00Z", "test", [])
        self.assertEqual(c1, c2)

    def test_advisory_matches(self):
        adv = Advisory(id="X", severity="high", affected=">= 3.0.0, < 4.0.0", summary="s")
        self.assertTrue(adv.matches("3.5.0"))
        self.assertFalse(adv.matches("4.0.0"))
        self.assertFalse(adv.matches("2.9.9"))

    def test_advisory_as_dict_roundtrip(self):
        adv = TEST_BUNDLE.advisories[0]
        d = adv.as_dict()
        self.assertEqual(d["id"], adv.id)
        self.assertEqual(d["severity"], adv.severity)
        self.assertIsInstance(d["references"], list)


# ---------------------------------------------------------------------------
# load_bundle_from_file
# ---------------------------------------------------------------------------

class TestLoadBundleFromFile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="loopback-adv-file-")

    def _write(self, data: dict) -> Path:
        p = Path(self.tmp) / "bundle.json"
        p.write_text(json.dumps(data, ensure_ascii=True), encoding="utf-8")
        return p

    def _valid_data(self) -> dict:
        adv_dicts = [a.as_dict() for a in TEST_BUNDLE.advisories]
        canonical = AdvisoryBundle.canonical_json(
            TEST_BUNDLE.schema_version, TEST_BUNDLE.issued_at,
            TEST_BUNDLE.source_label, adv_dicts,
        )
        return {
            "schema_version": TEST_BUNDLE.schema_version,
            "issued_at": TEST_BUNDLE.issued_at,
            "source_label": TEST_BUNDLE.source_label,
            "advisories": adv_dicts,
            "sha256": hashlib.sha256(canonical.encode("ascii")).hexdigest(),
        }

    def test_valid_file_loads(self):
        p = self._write(self._valid_data())
        bundle = load_bundle_from_file(p)
        self.assertTrue(bundle.verify())
        self.assertEqual(len(bundle.advisories), len(TEST_BUNDLE.advisories))

    def test_oversize_and_unsupported_schema(self):
        p = Path(self.tmp) / "oversize.json"
        p.write_bytes(b" " * (1024 * 1024 + 1))
        with self.assertRaisesRegex(ValueError, "exceeds"):
            load_bundle_from_file(p)
        data = self._valid_data()
        data["schema_version"] = 2
        with self.assertRaisesRegex(ValueError, "schema"):
            load_bundle_from_file(self._write(data))

    def test_missing_key_raises(self):
        data = self._valid_data()
        del data["sha256"]
        with self.assertRaises(ValueError):
            load_bundle_from_file(self._write(data))

    def test_bad_digest_raises(self):
        data = self._valid_data()
        data["sha256"] = "deadbeef" * 8
        with self.assertRaises(ValueError):
            load_bundle_from_file(self._write(data))

    def test_nonexistent_file_raises(self):
        with self.assertRaises(OSError):
            load_bundle_from_file(Path(self.tmp) / "nonexistent.json")


# ---------------------------------------------------------------------------
# AdvisoryStore — initialisation and private file
# ---------------------------------------------------------------------------

class TestAdvisoryStoreInit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="loopback-adv-store-")

    def test_db_created_with_private_permissions(self):
        store = AdvisoryStore(self.tmp)
        db_path = Path(self.tmp) / AdvisoryStore.DB_FILENAME
        self.assertTrue(db_path.exists())
        mode = stat.S_IMODE(os.stat(db_path).st_mode)
        self.assertEqual(mode, 0o600, f"expected 0600, got {oct(mode)}")

    def test_reinitialise_is_safe(self):
        AdvisoryStore(self.tmp)
        AdvisoryStore(self.tmp)  # second open must not crash


# ---------------------------------------------------------------------------
# AdvisoryStore — ingest
# ---------------------------------------------------------------------------

class TestAdvisoryStoreIngest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="loopback-adv-ingest-")
        self.store = AdvisoryStore(self.tmp)

    def test_ingest_embedded_bundle(self):
        # Embedded bundle has zero advisories; ingest must still succeed
        result = self.store.ingest(EMBEDDED_BUNDLE)
        self.assertIsInstance(result, IngestResult)
        self.assertTrue(result.ok)
        self.assertEqual(result.inserted, 0)
        self.assertEqual(result.skipped, 0)
        self.assertIsNone(result.error)

    def test_ingest_test_bundle(self):
        result = self.store.ingest(TEST_BUNDLE)
        self.assertTrue(result.ok)
        self.assertEqual(result.inserted, len(TEST_BUNDLE.advisories))
        self.assertEqual(result.skipped, 0)

    def test_ingest_idempotent(self):
        self.store.ingest(TEST_BUNDLE)
        result2 = self.store.ingest(TEST_BUNDLE)
        self.assertTrue(result2.ok)
        self.assertEqual(result2.inserted, 0)
        self.assertEqual(result2.skipped, len(TEST_BUNDLE.advisories))

    def test_ingest_corrupt_digest_rejected(self):
        bad = AdvisoryBundle(
            schema_version=TEST_BUNDLE.schema_version,
            issued_at=TEST_BUNDLE.issued_at,
            source_label="tampered",
            advisories=TEST_BUNDLE.advisories,
            sha256="0" * 64,
        )
        result = self.store.ingest(bad)
        self.assertFalse(result.ok)
        self.assertIsNotNone(result.error)
        self.assertIn("sha256 mismatch", result.error)
        self.assertEqual(len(self.store.all_advisories()), 0)


# ---------------------------------------------------------------------------
# AdvisoryStore — querying (uses synthetic TEST_BUNDLE only)
# ---------------------------------------------------------------------------

class TestAdvisoryStoreQuery(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="loopback-adv-query-")
        self.store = AdvisoryStore(self.tmp)
        self.store.ingest(TEST_BUNDLE)

    def test_advisories_for_old_version(self):
        # 3.4.0 < 3.5.0 (TEST-001) and in [3.0, 4.0) (TEST-002) and in [3.0, 3.7) (TEST-003)
        advs = self.store.advisories_for("3.4.0")
        ids = {a.id for a in advs}
        self.assertIn("TEST-001", ids)
        self.assertIn("TEST-002", ids)
        self.assertIn("TEST-003", ids)

    def test_advisories_for_current_version(self):
        # 4.1.0 is not in any synthetic range
        self.assertEqual(self.store.advisories_for("4.1.0"), [])

    def test_advisories_for_intermediate_version(self):
        # 3.9.0: in [3.0, 4.0) → TEST-002 only (TEST-001 fixed at 3.5, TEST-003 fixed at 3.7)
        advs = self.store.advisories_for("3.9.0")
        ids = {a.id for a in advs}
        self.assertIn("TEST-002", ids)
        self.assertNotIn("TEST-001", ids)
        self.assertNotIn("TEST-003", ids)

    def test_all_advisories_returns_all(self):
        self.assertEqual(len(self.store.all_advisories()), len(TEST_BUNDLE.advisories))

    def test_advisories_ordered_by_id(self):
        ids = [a.id for a in self.store.all_advisories()]
        self.assertEqual(ids, sorted(ids))


# ---------------------------------------------------------------------------
# AdvisoryStore — version log and rollback guard
# ---------------------------------------------------------------------------

class TestVersionGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="loopback-adv-guard-")
        self.store = AdvisoryStore(self.tmp)
        self.store.ingest(TEST_BUNDLE)

    def test_no_version_log_no_rollback(self):
        # No version log → peak is None → candidate not flagged as rollback
        guard = self.store.check_version("4.1.0", "4.0.0")
        self.assertFalse(guard.is_rollback)
        # 4.0.0 is not in any synthetic range → ok
        self.assertEqual(guard.verdict, "ok")

    def test_rollback_detected_after_recording(self):
        self.store.record_version("4.1.0")
        guard = self.store.check_version("4.1.0", "4.0.0")
        self.assertTrue(guard.is_rollback)
        self.assertEqual(guard.verdict, "rollback")

    def test_rollback_and_vulnerable(self):
        self.store.record_version("4.1.0")
        # 3.4.0 is older than 4.1.0 and covered by TEST-001/002/003
        guard = self.store.check_version("4.1.0", "3.4.0")
        self.assertTrue(guard.is_rollback)
        self.assertGreater(len(guard.advisories_for_candidate), 0)
        self.assertEqual(guard.verdict, "rollback_and_vulnerable")

    def test_vulnerable_without_rollback(self):
        self.store.record_version("3.4.0")
        guard = self.store.check_version("3.4.0", "3.4.0")
        self.assertFalse(guard.is_rollback)
        self.assertGreater(len(guard.advisories_for_candidate), 0)
        self.assertEqual(guard.verdict, "vulnerable")

    def test_ok_verdict_for_unaffected_version(self):
        self.store.record_version("4.1.0")
        guard = self.store.check_version("4.1.0", "4.1.0")
        self.assertFalse(guard.is_rollback)
        self.assertEqual(guard.advisories_for_candidate, ())
        self.assertEqual(guard.verdict, "ok")

    def test_peak_version_tracks_maximum(self):
        self.store.record_version("3.0.0")
        self.store.record_version("4.1.0")
        self.store.record_version("3.5.0")
        self.assertEqual(self.store.peak_version(), "4.1.0")

    def test_no_version_log_peak_is_none(self):
        fresh = AdvisoryStore(tempfile.mkdtemp(prefix="loopback-adv-fresh-"))
        self.assertIsNone(fresh.peak_version())

    def test_guard_as_dict_has_expected_keys(self):
        guard = self.store.check_version("4.1.0", "4.1.0")
        d = guard.as_dict()
        for key in ("installed", "candidate", "is_rollback", "verdict",
                    "advisories_for_candidate", "advisories_for_installed"):
            self.assertIn(key, d)


# ---------------------------------------------------------------------------
# AdvisoryStore — staleness
# ---------------------------------------------------------------------------

class TestStaleness(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="loopback-adv-stale-")

    def test_no_bundle_is_stale(self):
        store = AdvisoryStore(self.tmp)
        s = store.staleness()
        self.assertIsInstance(s, StalenessInfo)
        self.assertIsNone(s.issued_at)
        self.assertIsNone(s.age_seconds)
        self.assertTrue(s.is_stale)

    def test_embedded_bundle_is_stale_after_long_time(self):
        # Embedded bundle issued 2026-01-15; today is 2026-12-23 — over 90 days
        store = AdvisoryStore(self.tmp)
        store.ingest(EMBEDDED_BUNDLE)
        s = store.staleness()
        self.assertIsNotNone(s.issued_at)
        self.assertIsNotNone(s.age_seconds)
        self.assertTrue(s.is_stale)

    def test_fresh_bundle_not_stale_with_large_threshold(self):
        store = AdvisoryStore(self.tmp, max_age_days=3650)
        store.ingest(EMBEDDED_BUNDLE)
        s = store.staleness()
        self.assertFalse(s.is_stale)

    def test_max_age_days_respected(self):
        store = AdvisoryStore(self.tmp, max_age_days=1)
        store.ingest(EMBEDDED_BUNDLE)
        s = store.staleness()
        self.assertTrue(s.is_stale)
        self.assertEqual(s.max_age_days, 1)


# ---------------------------------------------------------------------------
# AdvisoryStore — summary
# ---------------------------------------------------------------------------

class TestSummary(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="loopback-adv-summary-")
        self.store = AdvisoryStore(self.tmp)

    def test_empty_summary(self):
        s = self.store.summary()
        self.assertEqual(s["advisory_count"], 0)
        self.assertEqual(s["bundle_count"], 0)
        self.assertIsNone(s["last_bundle"])
        self.assertIn("note", s)

    def test_summary_after_ingest(self):
        self.store.ingest(TEST_BUNDLE)
        s = self.store.summary()
        self.assertEqual(s["advisory_count"], len(TEST_BUNDLE.advisories))
        self.assertEqual(s["bundle_count"], 1)
        self.assertIsNotNone(s["last_bundle"])
        self.assertIn("staleness", s)
        self.assertIn("is_stale", s["staleness"])

    def test_note_is_advisory_only(self):
        s = self.store.summary()
        self.assertIn("advisory only", s["note"].lower())


# ---------------------------------------------------------------------------
# advisory_check convenience helper
# ---------------------------------------------------------------------------

class TestAdvisoryCheck(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="loopback-adv-check-")

    def test_returns_expected_keys(self):
        result = advisory_check(self.tmp, "4.1.0")
        for key in ("advisories", "guard", "staleness", "note"):
            self.assertIn(key, result)

    def test_no_advisories_from_empty_embedded_bundle(self):
        # Embedded bundle is empty; no advisories expected for any version
        result = advisory_check(self.tmp, "3.4.0")
        self.assertEqual(result["advisories"], [])
        self.assertEqual(result["guard"]["verdict"], "ok")

    def test_advisory_check_ok_for_current_version(self):
        result = advisory_check(self.tmp, "4.1.0")
        self.assertEqual(result["advisories"], [])
        self.assertEqual(result["guard"]["verdict"], "ok")

    def test_records_version_in_log(self):
        advisory_check(self.tmp, "4.1.0")
        store = AdvisoryStore(self.tmp)
        self.assertEqual(store.peak_version(), "4.1.0")

    def test_note_advisory_only(self):
        result = advisory_check(self.tmp, "4.1.0")
        self.assertIn("advisory only", result["note"].lower())

    def test_advisories_found_after_manual_ingest(self):
        # Simulate the operator manually importing a bundle, then checking
        store = AdvisoryStore(self.tmp)
        store.ingest(TEST_BUNDLE)
        store.record_version("3.4.0")
        guard = store.check_version("3.4.0", "3.4.0")
        self.assertEqual(guard.verdict, "vulnerable")
        self.assertGreater(len(guard.advisories_for_candidate), 0)


# ---------------------------------------------------------------------------
# Thread safety smoke tests
# ---------------------------------------------------------------------------

class TestThreadSafety(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="loopback-adv-threads-")
        self.store = AdvisoryStore(self.tmp)
        self.store.ingest(TEST_BUNDLE)

    def test_concurrent_reads_do_not_crash(self):
        errors: list[Exception] = []

        def worker():
            try:
                self.store.advisories_for("3.5.0")
                self.store.check_version("4.1.0", "3.5.0")
                self.store.staleness()
                self.store.summary()
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [], f"Thread errors: {errors}")

    def test_concurrent_record_version_do_not_crash(self):
        errors: list[Exception] = []

        def writer(v: str):
            try:
                self.store.record_version(v)
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=writer, args=(f"3.{i}.0",)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [], f"Thread errors: {errors}")


if __name__ == "__main__":
    unittest.main()

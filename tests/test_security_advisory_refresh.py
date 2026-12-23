"""Tests for the opt-in OsvRefresher in runtime/security_advisories.py.

All tests are offline and deterministic — no real network calls are made.
The HTTP layer is replaced by synthetic fixtures that return pre-canned OSV
API response payloads.  Advisory IDs, ranges, and summaries in fixtures are
invented for coverage purposes and do not represent real vulnerability records.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import helpers  # noqa: F401  (puts runtime/ on sys.path)

from security_advisories import (
    Advisory,
    AdvisoryBundle,
    AdvisoryStore,
    OsvPackageAdvisory,
    OsvPackageSpec,
    OsvRefreshConfig,
    OsvRefreshResult,
    OsvRefresher,
)


# ---------------------------------------------------------------------------
# Synthetic OSV API response fixtures
# ---------------------------------------------------------------------------

def _osv_response(vulns: list[dict]) -> bytes:
    """Serialise a list of OSV vuln dicts into a fake API response payload."""
    return json.dumps({"vulns": vulns}, ensure_ascii=True).encode("utf-8")


def _make_vuln(
    *,
    vid: str = "PYSEC-TEST-001",
    summary: str = "synthetic: test advisory",
    severity_score: float | None = 7.5,
    ecosystem: str = "PyPI",
    pkg_name: str = "testpkg",
    introduced: str = "1.0.0",
    fixed: str = "2.0.0",
    aliases: list[str] | None = None,
) -> dict:
    """Build a minimal synthetic OSV vuln record."""
    severity = []
    if severity_score is not None:
        severity = [{"type": "CVSS_V3", "score": str(severity_score)}]
    return {
        "id": vid,
        "summary": summary,
        "severity": severity,
        "aliases": aliases or [],
        "affected": [
            {
                "package": {"name": pkg_name, "ecosystem": ecosystem},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": introduced},
                            {"fixed": fixed},
                        ],
                    }
                ],
            }
        ],
    }


def _make_vuln_multi_range(
    *,
    vid: str = "PYSEC-MULTI-001",
    ecosystem: str = "PyPI",
    pkg_name: str = "testpkg",
    ranges: list[tuple[str, str]] | None = None,
) -> dict:
    """Build a vuln with multiple discontiguous ranges."""
    if ranges is None:
        ranges = [("1.0.0", "1.5.0"), ("2.0.0", "2.3.0")]
    events = []
    for intro, fixed in ranges:
        events.append({"introduced": intro})
        events.append({"fixed": fixed})
    return {
        "id": vid,
        "summary": "synthetic: multi-range advisory",
        "severity": [{"type": "CVSS_V3", "score": "5.0"}],
        "aliases": [],
        "affected": [
            {
                "package": {"name": pkg_name, "ecosystem": ecosystem},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
        ],
    }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_http_ok(response_bytes: bytes) -> "Callable":
    """Return an _http_post function that always succeeds with *response_bytes*."""
    def _post(url: str, payload: bytes, timeout: float) -> bytes:
        return response_bytes
    return _post


def _make_http_fail(exc: Exception) -> "Callable":
    """Return an _http_post function that always raises *exc*."""
    def _post(url: str, payload: bytes, timeout: float) -> bytes:
        raise exc
    return _post


def _make_http_fail_then_succeed(fail_times: int, response_bytes: bytes) -> "Callable":
    """Fail *fail_times* then return *response_bytes* on the next call."""
    state = {"calls": 0}

    def _post(url: str, payload: bytes, timeout: float) -> bytes:
        state["calls"] += 1
        if state["calls"] <= fail_times:
            raise OSError(f"synthetic network failure #{state['calls']}")
        return response_bytes
    return _post


# ---------------------------------------------------------------------------
# OsvPackageSpec
# ---------------------------------------------------------------------------

class TestOsvPackageSpec(unittest.TestCase):
    def test_fields(self):
        spec = OsvPackageSpec(name="requests", ecosystem="PyPI")
        self.assertEqual(spec.name, "requests")
        self.assertEqual(spec.ecosystem, "PyPI")

    def test_immutable(self):
        spec = OsvPackageSpec("x", "PyPI")
        with self.assertRaises((AttributeError, TypeError)):
            spec.name = "y"  # type: ignore[misc]


# ---------------------------------------------------------------------------
# OsvRefreshConfig
# ---------------------------------------------------------------------------

class TestOsvRefreshConfig(unittest.TestCase):
    def test_defaults_are_fully_disabled(self):
        cfg = OsvRefreshConfig()
        self.assertFalse(cfg.enabled)
        self.assertFalse(cfg.privacy_consent)
        self.assertEqual(cfg.packages, ())

    def test_timeout_and_retry_defaults(self):
        cfg = OsvRefreshConfig()
        self.assertGreater(cfg.timeout_seconds, 0)
        self.assertGreater(cfg.max_retries, 0)
        self.assertGreater(cfg.backoff_base, 1.0)
        self.assertGreater(cfg.max_response_bytes, 0)
        self.assertGreater(cfg.max_advisories_per_package, 0)

    def test_invalid_max_retries_raises(self):
        with self.assertRaises(ValueError):
            OsvRefreshConfig(max_retries=0)

    def test_invalid_backoff_base_raises(self):
        with self.assertRaises(ValueError):
            OsvRefreshConfig(backoff_base=1.0)

    def test_invalid_timeout_raises(self):
        with self.assertRaises(ValueError):
            OsvRefreshConfig(timeout_seconds=0)

    def test_invalid_max_response_bytes_raises(self):
        with self.assertRaises(ValueError):
            OsvRefreshConfig(max_response_bytes=0)

    def test_invalid_max_advisories_raises(self):
        with self.assertRaises(ValueError):
            OsvRefreshConfig(max_advisories_per_package=0)


# ---------------------------------------------------------------------------
# OsvRefresher.is_enabled
# ---------------------------------------------------------------------------

class TestOsvRefresherIsEnabled(unittest.TestCase):
    def test_both_false(self):
        r = OsvRefresher(OsvRefreshConfig(enabled=False, privacy_consent=False))
        self.assertFalse(r.is_enabled())

    def test_enabled_only(self):
        r = OsvRefresher(OsvRefreshConfig(enabled=True, privacy_consent=False))
        self.assertFalse(r.is_enabled())

    def test_consent_only(self):
        r = OsvRefresher(OsvRefreshConfig(enabled=False, privacy_consent=True))
        self.assertFalse(r.is_enabled())

    def test_both_true(self):
        r = OsvRefresher(OsvRefreshConfig(enabled=True, privacy_consent=True))
        self.assertTrue(r.is_enabled())


# ---------------------------------------------------------------------------
# OsvRefresher.refresh — disabled path (no network)
# ---------------------------------------------------------------------------

class TestOsvRefresherDisabled(unittest.TestCase):
    def test_disabled_returns_no_package_advisories(self):
        r = OsvRefresher(OsvRefreshConfig())
        result = r.refresh()
        self.assertIsInstance(result, OsvRefreshResult)
        self.assertFalse(result.ok)
        self.assertEqual(result.package_advisories, ())
        self.assertEqual(result.packages_queried, 0)
        self.assertEqual(result.advisories_found, 0)

    def test_disabled_has_error_message(self):
        result = OsvRefresher(OsvRefreshConfig()).refresh()
        self.assertTrue(len(result.errors) > 0)
        self.assertIn("disabled", result.errors[0].lower())

    def test_disabled_no_http_called(self):
        called = []

        def _post(url: str, payload: bytes, timeout: float) -> bytes:
            called.append(True)
            return b"{}"

        OsvRefresher(OsvRefreshConfig(), _http_post=_post).refresh()
        self.assertEqual(called, [], "HTTP must not be called when disabled")

    def test_enabled_no_consent_still_disabled(self):
        r = OsvRefresher(OsvRefreshConfig(enabled=True, privacy_consent=False))
        result = r.refresh()
        self.assertFalse(result.ok)
        self.assertEqual(result.package_advisories, ())


# ---------------------------------------------------------------------------
# OsvRefresher.refresh — successful network path
# ---------------------------------------------------------------------------

class TestOsvRefresherSuccess(unittest.TestCase):
    def _config(self, pkgs: list | None = None) -> OsvRefreshConfig:
        if pkgs is None:
            pkgs = [OsvPackageSpec("testpkg", "PyPI")]
        return OsvRefreshConfig(
            enabled=True,
            privacy_consent=True,
            packages=tuple(pkgs),
            max_retries=1,
        )

    def test_no_packages_returns_empty_advisories(self):
        r = OsvRefresher(
            OsvRefreshConfig(enabled=True, privacy_consent=True, packages=()),
            _http_post=_make_http_ok(b'{"vulns": []}'),
        )
        result = r.refresh()
        # Empty package selection is not a successful refresh
        self.assertFalse(result.ok)
        self.assertEqual(result.package_advisories, ())
        self.assertEqual(result.advisories_found, 0)
        self.assertEqual(result.packages_queried, 0)
        self.assertEqual(result.coverage, "unknown")

    def test_single_advisory_returned(self):
        payload = _osv_response([_make_vuln()])
        r = OsvRefresher(self._config(), _http_post=_make_http_ok(payload), _sleep=lambda _: None)
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(len(result.package_advisories), 1)
        self.assertEqual(result.advisories_found, 1)
        self.assertEqual(result.packages_queried, 1)
        self.assertEqual(len(result.errors), 0)

    def test_source_label_contains_ecosystem_and_name(self):
        payload = _osv_response([_make_vuln()])
        r = OsvRefresher(self._config(), _http_post=_make_http_ok(payload), _sleep=lambda _: None)
        result = r.refresh()
        self.assertIn("PyPI", result.source_label)
        self.assertIn("testpkg", result.source_label)

    def test_empty_vulns_list(self):
        r = OsvRefresher(
            self._config(),
            _http_post=_make_http_ok(_osv_response([])),
            _sleep=lambda _: None,
        )
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(result.advisories_found, 0)
        self.assertEqual(result.packages_queried, 1)

    def test_vulns_missing_key_in_response(self):
        # API returns object without 'vulns' key
        r = OsvRefresher(
            self._config(),
            _http_post=_make_http_ok(b"{}"),
            _sleep=lambda _: None,
        )
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(result.advisories_found, 0)

    def test_multiple_packages_queried(self):
        cfg = self._config([
            OsvPackageSpec("pkg-a", "PyPI"),
            OsvPackageSpec("pkg-b", "PyPI"),
        ])
        requests_seen: list[bytes] = []

        def _post(url: str, payload: bytes, timeout: float) -> bytes:
            requests_seen.append(payload)
            name = "pkg-a" if len(requests_seen) == 1 else "pkg-b"
            return _osv_response([_make_vuln(pkg_name=name)])

        r = OsvRefresher(cfg, _http_post=_post, _sleep=lambda _: None)
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(result.packages_queried, 2)
        self.assertEqual(len(requests_seen), 2)
        # Each request body must only contain the package name (no extra data)
        body0 = json.loads(requests_seen[0])
        self.assertIn("package", body0)
        self.assertNotIn("version", body0)

    def test_advisory_max_cap_respected(self):
        # Build more vulns than the cap
        cap = 3
        vulns = [
            _make_vuln(vid=f"PYSEC-{i:03d}", introduced=f"{i}.0.0", fixed=f"{i}.1.0")
            for i in range(1, 10)
        ]
        cfg = OsvRefreshConfig(
            enabled=True,
            privacy_consent=True,
            packages=(OsvPackageSpec("testpkg", "PyPI"),),
            max_retries=1,
            max_advisories_per_package=cap,
        )
        r = OsvRefresher(cfg, _http_post=_make_http_ok(_osv_response(vulns)), _sleep=lambda _: None)
        result = r.refresh()
        self.assertLessEqual(result.advisories_found, cap)


# ---------------------------------------------------------------------------
# OsvRefresher.refresh — error handling and backoff
# ---------------------------------------------------------------------------

class TestOsvRefresherErrors(unittest.TestCase):
    def _enabled_config(self) -> OsvRefreshConfig:
        return OsvRefreshConfig(
            enabled=True,
            privacy_consent=True,
            packages=(OsvPackageSpec("testpkg", "PyPI"),),
            max_retries=3,
        )

    def test_network_failure_records_error(self):
        r = OsvRefresher(
            self._enabled_config(),
            _http_post=_make_http_fail(OSError("connection refused")),
            _sleep=lambda _: None,
        )
        result = r.refresh()
        # ok=False because ALL packages failed
        self.assertFalse(result.ok)
        self.assertEqual(result.packages_queried, 0)
        self.assertEqual(len(result.errors), 1)
        self.assertIn("testpkg", result.errors[0])

    def test_all_packages_fail_ok_is_false(self):
        r = OsvRefresher(
            self._enabled_config(),
            _http_post=_make_http_fail(OSError("connection refused")),
            _sleep=lambda _: None,
        )
        result = r.refresh()
        self.assertFalse(result.ok)
        self.assertEqual(result.packages_queried, 0)

    def test_backoff_retries_on_transient_failure(self):
        sleep_calls: list[float] = []
        payload = _osv_response([_make_vuln()])

        r = OsvRefresher(
            self._enabled_config(),
            _http_post=_make_http_fail_then_succeed(fail_times=2, response_bytes=payload),
            _sleep=lambda s: sleep_calls.append(s),
        )
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(result.packages_queried, 1)
        # Two failures → two sleeps
        self.assertEqual(len(sleep_calls), 2)

    def test_backoff_sleep_is_exponential(self):
        sleep_calls: list[float] = []
        base = 2.0
        # max_retries capped at 3; use fail_times=2 so attempt 2 succeeds
        cfg = OsvRefreshConfig(
            enabled=True,
            privacy_consent=True,
            packages=(OsvPackageSpec("testpkg", "PyPI"),),
            max_retries=3,
            backoff_base=base,
        )
        payload = _osv_response([_make_vuln()])

        r = OsvRefresher(
            cfg,
            _http_post=_make_http_fail_then_succeed(fail_times=2, response_bytes=payload),
            _sleep=lambda s: sleep_calls.append(s),
        )
        r.refresh()
        # Attempts 0,1 fail → sleeps base^0, base^1
        self.assertEqual(len(sleep_calls), 2)
        self.assertAlmostEqual(sleep_calls[0], base ** 0)
        self.assertAlmostEqual(sleep_calls[1], base ** 1)

    def test_oversized_response_records_error(self):
        big = b"x" * (10 * 1024 + 1)
        cfg = OsvRefreshConfig(
            enabled=True,
            privacy_consent=True,
            packages=(OsvPackageSpec("testpkg", "PyPI"),),
            max_retries=1,
            max_response_bytes=10 * 1024,
        )
        r = OsvRefresher(cfg, _http_post=_make_http_ok(big), _sleep=lambda _: None)
        result = r.refresh()
        self.assertEqual(result.packages_queried, 0)
        self.assertEqual(len(result.errors), 1)
        self.assertIn("exceeds", result.errors[0])

    def test_partial_failure_does_not_drop_other_packages(self):
        cfg = OsvRefreshConfig(
            enabled=True,
            privacy_consent=True,
            packages=(
                OsvPackageSpec("good-pkg", "PyPI"),
                OsvPackageSpec("bad-pkg", "PyPI"),
            ),
            max_retries=1,
        )
        good_payload = _osv_response([_make_vuln(pkg_name="good-pkg")])

        def _post(url: str, payload: bytes, timeout: float) -> bytes:
            body = json.loads(payload)
            if body["package"]["name"] == "bad-pkg":
                raise OSError("simulated failure")
            return good_payload

        r = OsvRefresher(cfg, _http_post=_post, _sleep=lambda _: None)
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(result.packages_queried, 1)
        self.assertEqual(len(result.errors), 1)
        self.assertGreater(result.advisories_found, 0)


# ---------------------------------------------------------------------------
# OsvRefresher — OSV data conversion helpers
# ---------------------------------------------------------------------------

class TestOsvSeverityMapping(unittest.TestCase):
    def test_critical(self):
        v = {"severity": [{"type": "CVSS_V3", "score": "9.8"}]}
        self.assertEqual(OsvRefresher._severity_from_osv(v), "critical")

    def test_high(self):
        v = {"severity": [{"type": "CVSS_V3", "score": "7.5"}]}
        self.assertEqual(OsvRefresher._severity_from_osv(v), "high")

    def test_medium(self):
        v = {"severity": [{"type": "CVSS_V3", "score": "5.3"}]}
        self.assertEqual(OsvRefresher._severity_from_osv(v), "medium")

    def test_low(self):
        v = {"severity": [{"type": "CVSS_V3", "score": "2.0"}]}
        self.assertEqual(OsvRefresher._severity_from_osv(v), "low")

    def test_no_severity_returns_none(self):
        self.assertIsNone(OsvRefresher._severity_from_osv({}))

    def test_non_cvss_v3_type_returns_none(self):
        v = {"severity": [{"type": "CVSS_V2", "score": "9.0"}]}
        self.assertIsNone(OsvRefresher._severity_from_osv(v))

    def test_unparsable_cvss_v3_score_returns_none(self):
        v = {"severity": [{"type": "CVSS_V3", "score": "not-a-number"}]}
        self.assertIsNone(OsvRefresher._severity_from_osv(v))

    def test_boundary_9_is_critical(self):
        v = {"severity": [{"type": "CVSS_V3", "score": "9.0"}]}
        self.assertEqual(OsvRefresher._severity_from_osv(v), "critical")

    def test_boundary_7_is_high(self):
        v = {"severity": [{"type": "CVSS_V3", "score": "7.0"}]}
        self.assertEqual(OsvRefresher._severity_from_osv(v), "high")

    def test_boundary_4_is_medium(self):
        v = {"severity": [{"type": "CVSS_V3", "score": "4.0"}]}
        self.assertEqual(OsvRefresher._severity_from_osv(v), "medium")


class TestOsvExtractRanges(unittest.TestCase):
    def test_introduced_and_fixed(self):
        events = [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]
        specs = OsvRefresher._extract_ranges(events)
        self.assertEqual(specs, [">= 1.0.0, < 2.0.0"])

    def test_introduced_zero_means_from_start(self):
        events = [{"introduced": "0"}, {"fixed": "1.5.0"}]
        specs = OsvRefresher._extract_ranges(events)
        self.assertEqual(specs, ["< 1.5.0"])

    def test_last_affected(self):
        events = [{"introduced": "1.0.0"}, {"last_affected": "1.9.9"}]
        specs = OsvRefresher._extract_ranges(events)
        self.assertEqual(specs, [">= 1.0.0, <= 1.9.9"])

    def test_open_ended_introduced(self):
        events = [{"introduced": "3.0.0"}]
        specs = OsvRefresher._extract_ranges(events)
        self.assertEqual(specs, [">= 3.0.0"])

    def test_multiple_ranges(self):
        events = [
            {"introduced": "1.0.0"}, {"fixed": "1.5.0"},
            {"introduced": "2.0.0"}, {"fixed": "2.3.0"},
        ]
        specs = OsvRefresher._extract_ranges(events)
        self.assertEqual(specs, [">= 1.0.0, < 1.5.0", ">= 2.0.0, < 2.3.0"])

    def test_empty_events_returns_empty(self):
        specs = OsvRefresher._extract_ranges([])
        self.assertEqual(specs, [])

    def test_non_list_events_returns_empty(self):
        specs = OsvRefresher._extract_ranges(None)  # type: ignore[arg-type]
        self.assertEqual(specs, [])


class TestOsvCveExtraction(unittest.TestCase):
    def test_cve_found(self):
        self.assertEqual(
            OsvRefresher._cve_from_aliases(["GHSA-1234", "CVE-2023-12345"]),
            "CVE-2023-12345",
        )

    def test_no_cve(self):
        self.assertIsNone(OsvRefresher._cve_from_aliases(["GHSA-1234"]))

    def test_empty_list(self):
        self.assertIsNone(OsvRefresher._cve_from_aliases([]))

    def test_none_input(self):
        self.assertIsNone(OsvRefresher._cve_from_aliases(None))

    def test_first_cve_returned(self):
        self.assertEqual(
            OsvRefresher._cve_from_aliases(["CVE-2023-00001", "CVE-2023-00002"]),
            "CVE-2023-00001",
        )


class TestOsvVulnsToAdvisories(unittest.TestCase):
    def _r(self) -> OsvRefresher:
        cfg = OsvRefreshConfig(max_advisories_per_package=100)
        return OsvRefresher(cfg)

    def _spec(self) -> OsvPackageSpec:
        return OsvPackageSpec("testpkg", "PyPI")

    def test_basic_conversion(self):
        vulns = [_make_vuln(vid="PYSEC-TEST-001", introduced="1.0.0", fixed="2.0.0")]
        advs = self._r()._vulns_to_advisories(vulns, self._spec())
        self.assertEqual(len(advs), 1)
        a = advs[0]
        self.assertEqual(a.osv_id, "PYSEC-TEST-001")
        self.assertEqual(a.package_name, "testpkg")
        self.assertEqual(a.ecosystem, "PyPI")
        self.assertTrue(any("1.0.0" in r for r in a.version_ranges))
        self.assertTrue(any("2.0.0" in r for r in a.version_ranges))

    def test_severity_mapped(self):
        vulns = [_make_vuln(severity_score=9.9)]
        advs = self._r()._vulns_to_advisories(vulns, self._spec())
        self.assertEqual(advs[0].severity, "critical")

    def test_cve_propagated(self):
        v = _make_vuln(aliases=["CVE-2024-99999"])
        advs = self._r()._vulns_to_advisories([v], self._spec())
        self.assertEqual(advs[0].cve, "CVE-2024-99999")

    def test_summary_truncated_to_200_chars(self):
        long_summary = "X" * 300
        v = _make_vuln(summary=long_summary)
        advs = self._r()._vulns_to_advisories([v], self._spec())
        self.assertLessEqual(len(advs[0].summary), 200)

    def test_ecosystem_mismatch_skipped(self):
        # vuln is for 'npm' ecosystem, spec asks for 'PyPI'
        v = _make_vuln(ecosystem="npm")
        advs = self._r()._vulns_to_advisories([v], OsvPackageSpec("testpkg", "PyPI"))
        self.assertEqual(len(advs), 0)

    def test_package_name_mismatch_skipped(self):
        # ecosystem matches but name does not
        v = _make_vuln(ecosystem="PyPI", pkg_name="other-pkg")
        advs = self._r()._vulns_to_advisories([v], OsvPackageSpec("testpkg", "PyPI"))
        self.assertEqual(len(advs), 0)

    def test_git_range_type_gives_unknown_coverage(self):
        v = {
            "id": "PYSEC-GIT-001",
            "summary": "git range advisory",
            "severity": [],
            "aliases": [],
            "affected": [{
                "package": {"name": "testpkg", "ecosystem": "PyPI"},
                "ranges": [{"type": "GIT", "events": [{"introduced": "abc123"}]}],
            }],
        }
        advs = self._r()._vulns_to_advisories([v], self._spec())
        self.assertEqual(len(advs), 1)
        self.assertEqual(advs[0].coverage, "unknown")
        self.assertEqual(advs[0].version_ranges, ())

    def test_semver_range_type_gives_unknown_coverage(self):
        v = {
            "id": "PYSEC-SEMVER-001",
            "summary": "semver range advisory",
            "severity": [],
            "aliases": [],
            "affected": [{
                "package": {"name": "testpkg", "ecosystem": "PyPI"},
                "ranges": [{"type": "SEMVER", "events": [
                    {"introduced": "1.0.0"}, {"fixed": "2.0.0"},
                ]}],
            }],
        }
        advs = self._r()._vulns_to_advisories([v], self._spec())
        self.assertEqual(len(advs), 1)
        self.assertEqual(advs[0].coverage, "unknown")

    def test_multi_range_one_advisory_multiple_version_ranges(self):
        v = _make_vuln_multi_range(ranges=[("1.0.0", "1.5.0"), ("2.0.0", "2.3.0")])
        advs = self._r()._vulns_to_advisories([v], self._spec())
        # One advisory per OSV ID (not per range)
        self.assertEqual(len(advs), 1)
        self.assertEqual(advs[0].osv_id, "PYSEC-MULTI-001")
        self.assertEqual(len(advs[0].version_ranges), 2)

    def test_pagination_gives_unknown_coverage(self):
        v = _make_vuln()
        advs = self._r()._vulns_to_advisories([v], self._spec(), truncated=True)
        self.assertEqual(len(advs), 1)
        self.assertEqual(advs[0].coverage, "unknown")

    def test_missing_id_skipped(self):
        v = dict(_make_vuln())
        del v["id"]
        advs = self._r()._vulns_to_advisories([v], self._spec())
        self.assertEqual(len(advs), 0)

    def test_advisory_is_instance(self):
        vulns = [_make_vuln()]
        advs = self._r()._vulns_to_advisories(vulns, self._spec())
        self.assertIsInstance(advs[0], OsvPackageAdvisory)

    def test_unparsable_cvss_severity_is_none(self):
        v = dict(_make_vuln())
        v["severity"] = [{"type": "CVSS_V3", "score": "not-a-number"}]
        advs = self._r()._vulns_to_advisories([v], self._spec())
        self.assertEqual(len(advs), 1)
        self.assertIsNone(advs[0].severity)

    def test_full_coverage_for_ecosystem_range(self):
        vulns = [_make_vuln()]
        advs = self._r()._vulns_to_advisories(vulns, self._spec())
        self.assertEqual(advs[0].coverage, "full")

    def test_dedup_same_id_only_one_advisory(self):
        # Two vulns with the same ID → only one advisory
        v1 = _make_vuln(vid="PYSEC-DUP-001", introduced="1.0.0", fixed="1.5.0")
        v2 = _make_vuln(vid="PYSEC-DUP-001", introduced="2.0.0", fixed="2.5.0")
        advs = self._r()._vulns_to_advisories([v1, v2], self._spec())
        self.assertEqual(len(advs), 1)
        self.assertEqual(advs[0].osv_id, "PYSEC-DUP-001")


# ---------------------------------------------------------------------------
# Request payload inspection — no hostnames or extras sent
# ---------------------------------------------------------------------------

class TestOsvRequestPayload(unittest.TestCase):
    """Verify that only package name + ecosystem are sent to the API."""

    def test_request_payload_bounded(self):
        payloads: list[dict] = []

        def _post(url: str, payload: bytes, timeout: float) -> bytes:
            payloads.append(json.loads(payload))
            return _osv_response([])

        cfg = OsvRefreshConfig(
            enabled=True,
            privacy_consent=True,
            packages=(OsvPackageSpec("requests", "PyPI"),),
            max_retries=1,
        )
        OsvRefresher(cfg, _http_post=_post, _sleep=lambda _: None).refresh()

        self.assertEqual(len(payloads), 1)
        body = payloads[0]
        self.assertSetEqual(set(body.keys()), {"package"})
        self.assertSetEqual(set(body["package"].keys()), {"name", "ecosystem"})
        self.assertEqual(body["package"]["name"], "requests")
        self.assertEqual(body["package"]["ecosystem"], "PyPI")

    def test_correct_url_used(self):
        urls: list[str] = []

        def _post(url: str, payload: bytes, timeout: float) -> bytes:
            urls.append(url)
            return _osv_response([])

        cfg = OsvRefreshConfig(
            enabled=True,
            privacy_consent=True,
            packages=(OsvPackageSpec("flask", "PyPI"),),
            max_retries=1,
        )
        OsvRefresher(cfg, _http_post=_post, _sleep=lambda _: None).refresh()
        self.assertEqual(len(urls), 1)
        self.assertIn("osv.dev", urls[0])


# ---------------------------------------------------------------------------
# Pagination detection
# ---------------------------------------------------------------------------

class TestFetchPackagePagination(unittest.TestCase):
    def test_next_page_token_causes_unknown_coverage(self):
        paginated_response = json.dumps({
            "vulns": [_make_vuln()],
            "next_page_token": "abc123token",
        }).encode("utf-8")
        cfg = OsvRefreshConfig(
            enabled=True,
            privacy_consent=True,
            packages=(OsvPackageSpec("testpkg", "PyPI"),),
            max_retries=1,
        )
        r = OsvRefresher(cfg, _http_post=_make_http_ok(paginated_response), _sleep=lambda _: None)
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(len(result.package_advisories), 1)
        self.assertEqual(result.package_advisories[0].coverage, "unknown")

    def test_no_next_page_token_allows_full_coverage(self):
        normal_response = _osv_response([_make_vuln()])
        cfg = OsvRefreshConfig(
            enabled=True,
            privacy_consent=True,
            packages=(OsvPackageSpec("testpkg", "PyPI"),),
            max_retries=1,
        )
        r = OsvRefresher(cfg, _http_post=_make_http_ok(normal_response), _sleep=lambda _: None)
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(result.package_advisories[0].coverage, "full")


# ---------------------------------------------------------------------------
# Integration: refresh → package_advisories (no AdvisoryStore involvement)
# ---------------------------------------------------------------------------

class TestOsvRefresherIntegration(unittest.TestCase):
    def _refresh(self, vulns: list[dict], pkgs: list | None = None) -> OsvRefreshResult:
        if pkgs is None:
            pkgs = [OsvPackageSpec("testpkg", "PyPI")]
        cfg = OsvRefreshConfig(
            enabled=True, privacy_consent=True,
            packages=tuple(pkgs), max_retries=1,
        )
        return OsvRefresher(
            cfg,
            _http_post=_make_http_ok(_osv_response(vulns)),
            _sleep=lambda _: None,
        ).refresh()

    def test_package_advisories_preserve_identity(self):
        result = self._refresh([_make_vuln(pkg_name="testpkg", ecosystem="PyPI")])
        self.assertEqual(len(result.package_advisories), 1)
        a = result.package_advisories[0]
        self.assertEqual(a.package_name, "testpkg")
        self.assertEqual(a.ecosystem, "PyPI")

    def test_full_pipeline_vulnerable_range(self):
        vulns = [_make_vuln(introduced="1.0.0", fixed="2.0.0")]
        result = self._refresh(vulns)
        self.assertTrue(result.ok)
        self.assertEqual(len(result.package_advisories), 1)
        a = result.package_advisories[0]
        self.assertEqual(a.coverage, "full")
        self.assertIn(">= 1.0.0", a.version_ranges[0])

    def test_osv_advisories_not_in_advisory_store(self):
        """OSV data must never be fed into AdvisoryStore."""
        tmp = tempfile.mkdtemp(prefix="loopback-osv-sep-")
        store = AdvisoryStore(tmp)
        result = self._refresh([_make_vuln()])
        self.assertFalse(hasattr(result, "bundle"))
        # Store is untouched — zero advisories
        self.assertEqual(len(store.all_advisories()), 0)

    def test_disabled_refresh_no_package_advisories(self):
        r = OsvRefresher(OsvRefreshConfig())
        result = r.refresh()
        self.assertIsNone(getattr(result, "bundle", None))
        self.assertEqual(result.package_advisories, ())

    def test_staleness_uses_loopback_store_not_osv(self):
        """Staleness in AdvisoryStore is unaffected by OSV refresh."""
        tmp = tempfile.mkdtemp(prefix="loopback-stale-")
        store = AdvisoryStore(tmp)
        s_before = store.staleness()
        self._refresh([_make_vuln()])
        s_after = store.staleness()
        # Store was never touched by OSV refresh
        self.assertEqual(s_before.issued_at, s_after.issued_at)

    def test_idempotent_refresh_does_not_accumulate(self):
        """Two refreshes return independent results; no shared state."""
        vulns = [_make_vuln()]
        result1 = self._refresh(vulns)
        result2 = self._refresh(vulns)
        self.assertEqual(result1.advisories_found, result2.advisories_found)
        self.assertEqual(len(result1.package_advisories), len(result2.package_advisories))


# ---------------------------------------------------------------------------
# Thread safety smoke test for OsvRefresher
# ---------------------------------------------------------------------------

class TestOsvRefresherThreadSafety(unittest.TestCase):
    def test_concurrent_refresh_calls_do_not_crash(self):
        cfg = OsvRefreshConfig(
            enabled=True,
            privacy_consent=True,
            packages=(OsvPackageSpec("testpkg", "PyPI"),),
            max_retries=1,
        )
        payload = _osv_response([_make_vuln()])
        r = OsvRefresher(cfg, _http_post=_make_http_ok(payload), _sleep=lambda _: None)

        errors: list[Exception] = []

        def worker():
            try:
                r.refresh()
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [], f"Thread errors: {errors}")


# ---------------------------------------------------------------------------
# OsvPackageSpec — string validation
# ---------------------------------------------------------------------------

class TestOsvPackageSpecValidation(unittest.TestCase):
    def test_valid_spec_accepted(self):
        spec = OsvPackageSpec("requests", "PyPI")
        self.assertEqual(spec.name, "requests")

    def test_scoped_npm_name_accepted(self):
        OsvPackageSpec("@babel/core", "npm")

    def test_maven_coordinate_accepted(self):
        OsvPackageSpec("org.springframework:spring-core", "Maven")

    def test_ecosystem_with_space_accepted(self):
        OsvPackageSpec("actions/checkout", "GitHub Actions")

    def test_empty_name_raises(self):
        with self.assertRaises(ValueError):
            OsvPackageSpec("", "PyPI")

    def test_whitespace_only_name_raises(self):
        with self.assertRaises(ValueError):
            OsvPackageSpec("   ", "PyPI")

    def test_name_too_long_raises(self):
        with self.assertRaises(ValueError):
            OsvPackageSpec("x" * 201, "PyPI")

    def test_name_with_null_byte_raises(self):
        with self.assertRaises(ValueError):
            OsvPackageSpec("pkg\x00name", "PyPI")

    def test_name_with_newline_raises(self):
        with self.assertRaises(ValueError):
            OsvPackageSpec("pkg\nname", "PyPI")

    def test_empty_ecosystem_raises(self):
        with self.assertRaises(ValueError):
            OsvPackageSpec("requests", "")

    def test_ecosystem_too_long_raises(self):
        with self.assertRaises(ValueError):
            OsvPackageSpec("requests", "E" * 101)

    def test_ecosystem_with_control_char_raises(self):
        with self.assertRaises(ValueError):
            OsvPackageSpec("requests", "PyPI\x1b")

    def test_name_exactly_200_accepted(self):
        OsvPackageSpec("a" * 200, "PyPI")

    def test_ecosystem_exactly_100_accepted(self):
        OsvPackageSpec("pkg", "E" * 100)


# ---------------------------------------------------------------------------
# OsvRefreshConfig — upper bounds and type validation
# ---------------------------------------------------------------------------

class TestOsvRefreshConfigBounds(unittest.TestCase):
    def test_bool_required_for_enabled(self):
        with self.assertRaises(ValueError):
            OsvRefreshConfig(enabled=1)  # type: ignore[arg-type]

    def test_bool_required_for_privacy_consent(self):
        with self.assertRaises(ValueError):
            OsvRefreshConfig(privacy_consent=1)  # type: ignore[arg-type]

    def test_timeout_inf_raises(self):
        with self.assertRaises(ValueError):
            OsvRefreshConfig(timeout_seconds=float("inf"))

    def test_timeout_nan_raises(self):
        with self.assertRaises(ValueError):
            OsvRefreshConfig(timeout_seconds=float("nan"))

    def test_timeout_above_max_raises(self):
        with self.assertRaises(ValueError):
            OsvRefreshConfig(timeout_seconds=31.0)

    def test_timeout_at_max_accepted(self):
        OsvRefreshConfig(timeout_seconds=30.0)

    def test_max_retries_above_cap_raises(self):
        with self.assertRaises(ValueError):
            OsvRefreshConfig(max_retries=4)

    def test_max_retries_at_cap_accepted(self):
        OsvRefreshConfig(max_retries=3)

    def test_backoff_base_inf_raises(self):
        with self.assertRaises(ValueError):
            OsvRefreshConfig(backoff_base=float("inf"))

    def test_backoff_base_above_max_raises(self):
        with self.assertRaises(ValueError):
            OsvRefreshConfig(backoff_base=4.1)

    def test_backoff_base_at_max_accepted(self):
        OsvRefreshConfig(backoff_base=4.0)

    def test_max_response_bytes_above_cap_raises(self):
        with self.assertRaises(ValueError):
            OsvRefreshConfig(max_response_bytes=512 * 1024 + 1)

    def test_max_response_bytes_at_cap_accepted(self):
        OsvRefreshConfig(max_response_bytes=512 * 1024)

    def test_max_advisories_above_cap_raises(self):
        with self.assertRaises(ValueError):
            OsvRefreshConfig(max_advisories_per_package=101)

    def test_max_advisories_at_cap_accepted(self):
        OsvRefreshConfig(max_advisories_per_package=100)

    def test_packages_above_50_raises(self):
        pkgs = tuple(OsvPackageSpec(f"pkg{i}", "PyPI") for i in range(51))
        with self.assertRaises(ValueError):
            OsvRefreshConfig(packages=pkgs)

    def test_packages_at_50_accepted(self):
        pkgs = tuple(OsvPackageSpec(f"pkg{i}", "PyPI") for i in range(50))
        OsvRefreshConfig(packages=pkgs)


# ---------------------------------------------------------------------------
# OsvRefreshResult.coverage field
# ---------------------------------------------------------------------------

class TestOsvRefreshResultCoverage(unittest.TestCase):
    def _enabled(self, pkgs=None) -> OsvRefreshConfig:
        if pkgs is None:
            pkgs = (OsvPackageSpec("testpkg", "PyPI"),)
        return OsvRefreshConfig(
            enabled=True, privacy_consent=True,
            packages=pkgs, max_retries=1,
        )

    def test_disabled_coverage_is_unknown(self):
        result = OsvRefresher(OsvRefreshConfig()).refresh()
        self.assertEqual(result.coverage, "unknown")

    def test_empty_packages_coverage_is_unknown(self):
        cfg = OsvRefreshConfig(enabled=True, privacy_consent=True, packages=())
        result = OsvRefresher(cfg).refresh()
        self.assertEqual(result.coverage, "unknown")
        self.assertFalse(result.ok)

    def test_all_failed_coverage_is_unknown(self):
        r = OsvRefresher(
            self._enabled(),
            _http_post=_make_http_fail(OSError("fail")),
            _sleep=lambda _: None,
        )
        result = r.refresh()
        self.assertEqual(result.coverage, "unknown")
        self.assertFalse(result.ok)

    def test_full_coverage_ecosystem_range(self):
        payload = _osv_response([_make_vuln()])
        r = OsvRefresher(self._enabled(), _http_post=_make_http_ok(payload), _sleep=lambda _: None)
        result = r.refresh()
        self.assertEqual(result.coverage, "full")
        self.assertTrue(result.ok)

    def test_paginated_response_coverage_is_unknown(self):
        paginated = json.dumps({
            "vulns": [_make_vuln()],
            "next_page_token": "token",
        }).encode()
        r = OsvRefresher(self._enabled(), _http_post=_make_http_ok(paginated), _sleep=lambda _: None)
        result = r.refresh()
        self.assertEqual(result.coverage, "unknown")

    def test_advisory_cap_hit_coverage_is_unknown(self):
        # 5 vulns but cap=3 → cap is not exceeded (5>3 triggers unknown)
        cap = 3
        vulns = [_make_vuln(vid=f"PYSEC-{i:03d}", introduced=f"{i}.0.0", fixed=f"{i}.1.0")
                 for i in range(1, 6)]  # 5 > 3
        cfg = OsvRefreshConfig(
            enabled=True, privacy_consent=True,
            packages=(OsvPackageSpec("testpkg", "PyPI"),),
            max_retries=1, max_advisories_per_package=cap,
        )
        r = OsvRefresher(cfg, _http_post=_make_http_ok(_osv_response(vulns)), _sleep=lambda _: None)
        result = r.refresh()
        self.assertEqual(result.coverage, "unknown")

    def test_advisory_cap_not_hit_coverage_full(self):
        # Exactly cap advisories — not exceeded, so coverage remains full
        cap = 3
        vulns = [_make_vuln(vid=f"PYSEC-{i:03d}", introduced=f"{i}.0.0", fixed=f"{i}.1.0")
                 for i in range(1, 4)]  # exactly 3 == cap
        cfg = OsvRefreshConfig(
            enabled=True, privacy_consent=True,
            packages=(OsvPackageSpec("testpkg", "PyPI"),),
            max_retries=1, max_advisories_per_package=cap,
        )
        r = OsvRefresher(cfg, _http_post=_make_http_ok(_osv_response(vulns)), _sleep=lambda _: None)
        result = r.refresh()
        self.assertEqual(result.coverage, "full")

    def test_partial_failure_coverage_is_unknown(self):
        cfg = OsvRefreshConfig(
            enabled=True, privacy_consent=True,
            packages=(OsvPackageSpec("good", "PyPI"), OsvPackageSpec("bad", "PyPI")),
            max_retries=1,
        )

        def _post(url: str, payload: bytes, timeout: float) -> bytes:
            body = json.loads(payload)
            if body["package"]["name"] == "bad":
                raise OSError("simulated")
            return _osv_response([_make_vuln(pkg_name="good")])

        r = OsvRefresher(cfg, _http_post=_post, _sleep=lambda _: None)
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(result.coverage, "unknown")

    def test_non_ecosystem_range_coverage_is_unknown(self):
        vuln_git = {
            "id": "PYSEC-GIT-002",
            "summary": "git only advisory",
            "severity": [],
            "aliases": [],
            "affected": [{
                "package": {"name": "testpkg", "ecosystem": "PyPI"},
                "ranges": [{"type": "GIT", "events": [{"introduced": "abc"}]}],
            }],
        }
        r = OsvRefresher(
            self._enabled(),
            _http_post=_make_http_ok(_osv_response([vuln_git])),
            _sleep=lambda _: None,
        )
        result = r.refresh()
        self.assertEqual(result.coverage, "unknown")

    def test_empty_vulns_response_coverage_full(self):
        # Package queried successfully, zero advisories → still full coverage
        r = OsvRefresher(
            self._enabled(),
            _http_post=_make_http_ok(_osv_response([])),
            _sleep=lambda _: None,
        )
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(result.coverage, "full")

    def test_coverage_field_present_on_all_results(self):
        for cfg, http in [
            (OsvRefreshConfig(), None),
            (OsvRefreshConfig(enabled=True, privacy_consent=True, packages=()), None),
            (self._enabled(), _make_http_ok(_osv_response([]))),
            (self._enabled(), _make_http_fail(OSError("x"))),
        ]:
            kwargs = {"_sleep": lambda _: None}
            if http:
                kwargs["_http_post"] = http
            result = OsvRefresher(cfg, **kwargs).refresh()
            self.assertIn(result.coverage, ("full", "unknown"),
                          f"coverage must be full or unknown, got {result.coverage!r}")


# ---------------------------------------------------------------------------
# _fetch_package — malformed / non-object / non-array response handling
# ---------------------------------------------------------------------------

class TestFetchPackageMalformedResponse(unittest.TestCase):
    """Unit tests for _fetch_package's new strict response validation."""

    def _refresher_for(self, response_bytes: bytes) -> OsvRefresher:
        cfg = OsvRefreshConfig(max_advisories_per_package=100)
        return OsvRefresher(cfg, _http_post=lambda url, payload, timeout: response_bytes)

    def _spec(self) -> OsvPackageSpec:
        return OsvPackageSpec("testpkg", "PyPI")

    # --- non-dict top-level types ---

    def test_json_array_response_raises_value_error(self):
        r = self._refresher_for(b'[{"id": "X"}]')
        with self.assertRaises(ValueError):
            r._fetch_package(self._spec())

    def test_json_string_response_raises_value_error(self):
        r = self._refresher_for(b'"just a string"')
        with self.assertRaises(ValueError):
            r._fetch_package(self._spec())

    def test_json_number_response_raises_value_error(self):
        r = self._refresher_for(b'42')
        with self.assertRaises(ValueError):
            r._fetch_package(self._spec())

    def test_json_null_response_raises_value_error(self):
        r = self._refresher_for(b'null')
        with self.assertRaises(ValueError):
            r._fetch_package(self._spec())

    def test_json_bool_response_raises_value_error(self):
        r = self._refresher_for(b'true')
        with self.assertRaises(ValueError):
            r._fetch_package(self._spec())

    # --- malformed 'vulns' field ---

    def test_vulns_as_string_raises_value_error(self):
        r = self._refresher_for(b'{"vulns": "oops"}')
        with self.assertRaises(ValueError):
            r._fetch_package(self._spec())

    def test_vulns_as_dict_raises_value_error(self):
        r = self._refresher_for(b'{"vulns": {}}')
        with self.assertRaises(ValueError):
            r._fetch_package(self._spec())

    def test_vulns_as_number_raises_value_error(self):
        r = self._refresher_for(b'{"vulns": 1}')
        with self.assertRaises(ValueError):
            r._fetch_package(self._spec())

    def test_vulns_as_bool_raises_value_error(self):
        r = self._refresher_for(b'{"vulns": true}')
        with self.assertRaises(ValueError):
            r._fetch_package(self._spec())

    # --- valid cases must still work ---

    def test_absent_vulns_key_returns_empty_list(self):
        r = self._refresher_for(b'{}')
        vulns, truncated = r._fetch_package(self._spec())
        self.assertEqual(vulns, [])
        self.assertFalse(truncated)

    def test_vulns_null_treated_as_absent(self):
        # OSV may serialise an absent vulns as null
        r = self._refresher_for(b'{"vulns": null}')
        vulns, truncated = r._fetch_package(self._spec())
        self.assertEqual(vulns, [])
        self.assertFalse(truncated)

    def test_empty_vulns_array_returns_empty_list(self):
        r = self._refresher_for(b'{"vulns": []}')
        vulns, truncated = r._fetch_package(self._spec())
        self.assertEqual(vulns, [])
        self.assertFalse(truncated)

    def test_next_page_token_sets_truncated(self):
        r = self._refresher_for(b'{"vulns": [], "next_page_token": "tok"}')
        vulns, truncated = r._fetch_package(self._spec())
        self.assertTrue(truncated)


# ---------------------------------------------------------------------------
# End-to-end coverage: malformed items in the vulns list
# ---------------------------------------------------------------------------

class TestCoverageMalformedVulnItems(unittest.TestCase):
    """End-to-end tests ensuring malformed/skipped entries degrade coverage."""

    def _cfg(self) -> OsvRefreshConfig:
        return OsvRefreshConfig(
            enabled=True, privacy_consent=True,
            packages=(OsvPackageSpec("testpkg", "PyPI"),),
            max_retries=1,
        )

    # --- non-dict items in the vulns list ---

    def test_non_dict_items_coverage_unknown(self):
        response = json.dumps({"vulns": [42, "hello", None, True]}).encode()
        r = OsvRefresher(self._cfg(), _http_post=_make_http_ok(response), _sleep=lambda _: None)
        result = r.refresh()
        self.assertTrue(result.ok, "package was queried, HTTP succeeded")
        self.assertEqual(result.advisories_found, 0)
        self.assertEqual(result.coverage, "unknown")

    def test_mixed_dict_and_non_dict_items_coverage_unknown(self):
        # One valid advisory + one non-dict item → unknown
        response = json.dumps({"vulns": [_make_vuln(), 99]}).encode()
        r = OsvRefresher(self._cfg(), _http_post=_make_http_ok(response), _sleep=lambda _: None)
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(result.coverage, "unknown")

    def test_non_dict_array_as_item_coverage_unknown(self):
        # Nested array instead of dict
        response = json.dumps({"vulns": [["id", "foo"]]}).encode()
        r = OsvRefresher(self._cfg(), _http_post=_make_http_ok(response), _sleep=lambda _: None)
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(result.coverage, "unknown")

    # --- dict items with no id ---

    def test_missing_id_field_coverage_unknown(self):
        # vuln dict has no 'id' key at all
        vuln_no_id = {
            "summary": "advisory without id field",
            "affected": [{"package": {"name": "testpkg", "ecosystem": "PyPI"}}],
        }
        response = json.dumps({"vulns": [vuln_no_id]}).encode()
        r = OsvRefresher(self._cfg(), _http_post=_make_http_ok(response), _sleep=lambda _: None)
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(result.advisories_found, 0)
        self.assertEqual(result.coverage, "unknown")

    def test_empty_string_id_coverage_unknown(self):
        # 'id' present but empty string
        vuln_empty_id = dict(_make_vuln())
        vuln_empty_id["id"] = ""
        response = json.dumps({"vulns": [vuln_empty_id]}).encode()
        r = OsvRefresher(self._cfg(), _http_post=_make_http_ok(response), _sleep=lambda _: None)
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(result.advisories_found, 0)
        self.assertEqual(result.coverage, "unknown")

    def test_whitespace_only_id_coverage_unknown(self):
        vuln_ws_id = dict(_make_vuln())
        vuln_ws_id["id"] = "   "
        response = json.dumps({"vulns": [vuln_ws_id]}).encode()
        r = OsvRefresher(self._cfg(), _http_post=_make_http_ok(response), _sleep=lambda _: None)
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(result.advisories_found, 0)
        self.assertEqual(result.coverage, "unknown")

    def test_null_id_coverage_unknown(self):
        vuln_null_id = dict(_make_vuln())
        vuln_null_id["id"] = None
        response = json.dumps({"vulns": [vuln_null_id]}).encode()
        r = OsvRefresher(self._cfg(), _http_post=_make_http_ok(response), _sleep=lambda _: None)
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(result.advisories_found, 0)
        self.assertEqual(result.coverage, "unknown")

    # --- non-object top-level response propagates as error (not empty) ---

    def test_json_array_top_level_causes_error_not_empty_success(self):
        response = b'[{"id": "X"}]'
        r = OsvRefresher(self._cfg(), _http_post=_make_http_ok(response), _sleep=lambda _: None)
        result = r.refresh()
        self.assertFalse(result.ok)
        self.assertEqual(result.packages_queried, 0)
        self.assertEqual(result.coverage, "unknown")
        self.assertTrue(len(result.errors) > 0)

    def test_string_top_level_causes_error_not_empty_success(self):
        response = b'"unexpected"'
        r = OsvRefresher(self._cfg(), _http_post=_make_http_ok(response), _sleep=lambda _: None)
        result = r.refresh()
        self.assertFalse(result.ok)
        self.assertEqual(result.packages_queried, 0)
        self.assertEqual(result.coverage, "unknown")

    def test_vulns_as_string_causes_error_not_empty_success(self):
        response = b'{"vulns": "broken"}'
        r = OsvRefresher(self._cfg(), _http_post=_make_http_ok(response), _sleep=lambda _: None)
        result = r.refresh()
        self.assertFalse(result.ok)
        self.assertEqual(result.packages_queried, 0)
        self.assertEqual(result.coverage, "unknown")

    def test_vulns_as_dict_causes_error_not_empty_success(self):
        response = b'{"vulns": {"unexpected": "dict"}}'
        r = OsvRefresher(self._cfg(), _http_post=_make_http_ok(response), _sleep=lambda _: None)
        result = r.refresh()
        self.assertFalse(result.ok)
        self.assertEqual(result.packages_queried, 0)
        self.assertEqual(result.coverage, "unknown")

    # --- valid empty responses must remain full coverage ---

    def test_absent_vulns_key_still_full_coverage(self):
        # {} is a valid "no advisories" response
        r = OsvRefresher(self._cfg(), _http_post=_make_http_ok(b"{}"), _sleep=lambda _: None)
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(result.advisories_found, 0)
        self.assertEqual(result.coverage, "full")

    def test_empty_vulns_array_still_full_coverage(self):
        r = OsvRefresher(self._cfg(), _http_post=_make_http_ok(_osv_response([])), _sleep=lambda _: None)
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(result.advisories_found, 0)
        self.assertEqual(result.coverage, "full")

    # --- mismatched (not malformed) entries must NOT degrade coverage ---

    def test_package_mismatch_alone_does_not_degrade_coverage(self):
        # Advisory is for a different package entirely — legitimate skip
        response = _osv_response([_make_vuln(pkg_name="other-pkg")])
        r = OsvRefresher(self._cfg(), _http_post=_make_http_ok(response), _sleep=lambda _: None)
        result = r.refresh()
        self.assertTrue(result.ok)
        self.assertEqual(result.advisories_found, 0)
        self.assertEqual(result.coverage, "full",
                         "package mismatch is a legitimate skip, not a protocol violation")


if __name__ == "__main__":
    unittest.main()

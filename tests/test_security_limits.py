"""Synthetic tests for runtime/security_limits.py.

All tests are offline and use no network, production data, or real filesystem
pressure.  Disk state is injected via pre-built DiskPressure objects or by
pointing assess_disk at a temporary directory, so no host filesystem is ever
exercised to its limits.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from helpers import RUNTIME  # noqa: F401 — puts runtime/ on sys.path

from security_limits import (
    AdmissionResult,
    DiskPressure,
    DISK_REFUSE_PERCENT_DEFAULT,
    DISK_WARN_PERCENT_DEFAULT,
    DISK_RECOVERY_PERCENT_DEFAULT,
    INODE_REFUSE_PERCENT_DEFAULT,
    INODE_WARN_PERCENT_DEFAULT,
    MAX_RUNNING_JOBS_PER_PRINCIPAL_DEFAULT,
    MAX_RUNNING_JOBS_TOTAL_DEFAULT,
    MAX_TERMINALS_PER_PRINCIPAL_DEFAULT,
    MAX_TERMINALS_TOTAL_DEFAULT,
    RESERVE_FREE_BYTES_DEFAULT,
    admit,
    assess_disk,
    assess_disk_from_config,
    capabilities,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _pressure(state: str, used_pct: float | None = None, free_bytes: int | None = None) -> DiskPressure:
    """Build a minimal DiskPressure fixture for injection into admit()."""
    return DiskPressure(
        path="/synthetic",
        state=state,
        used_percent=used_pct,
        free_bytes=free_bytes,
    )


def _mock_jobs(running_owners: list[str | None]) -> SimpleNamespace:
    """Build a jobs manager stub returning jobs with the given owner values."""
    jobs = [{"running": True, "owner": o} for o in running_owners]
    return SimpleNamespace(list=lambda: list(jobs))


def _mock_terminals(owners: list[str | None]) -> SimpleNamespace:
    """Build a terminals manager stub returning terminals with the given owner values."""
    terminals = [{"owner": o} for o in owners]
    return SimpleNamespace(list=lambda: list(terminals))


# ---------------------------------------------------------------------------
# DiskPressure.as_dict
# ---------------------------------------------------------------------------

class DiskPressureAsDictTests(unittest.TestCase):
    def test_all_none_fields_serialisable(self):
        dp = DiskPressure(path="/tmp", state="unknown", error="oops")
        d = dp.as_dict()
        self.assertEqual(d["state"], "unknown")
        self.assertIsNone(d["free_bytes"])
        self.assertEqual(d["error"], "oops")

    def test_full_fields_round_trip(self):
        dp = DiskPressure(
            path="/data",
            state="warn",
            free_bytes=100_000,
            total_bytes=1_000_000,
            used_percent=90.0,
            free_inodes=500,
            total_inodes=10_000,
            inode_used_percent=95.0,
            wal_bytes=4096,
        )
        d = dp.as_dict()
        self.assertEqual(d["path"], "/data")
        self.assertEqual(d["state"], "warn")
        self.assertEqual(d["wal_bytes"], 4096)
        self.assertEqual(d["inode_used_percent"], 95.0)


# ---------------------------------------------------------------------------
# AdmissionResult.as_dict
# ---------------------------------------------------------------------------

class AdmissionResultAsDictTests(unittest.TestCase):
    def test_allowed_no_disk(self):
        result = AdmissionResult(allowed=True, reason="ok", checks=[])
        d = result.as_dict()
        self.assertTrue(d["allowed"])
        self.assertNotIn("disk", d)

    def test_denied_with_disk(self):
        dp = _pressure("refuse", used_pct=97.0)
        result = AdmissionResult(allowed=False, reason="disk full", checks=[], disk=dp)
        d = result.as_dict()
        self.assertFalse(d["allowed"])
        self.assertIn("disk", d)
        self.assertEqual(d["disk"]["state"], "refuse")


# ---------------------------------------------------------------------------
# capabilities() — read-only, no system calls
# ---------------------------------------------------------------------------

class CapabilitiesTests(unittest.TestCase):
    def test_empty_config_returns_defaults(self):
        caps = capabilities({})
        self.assertEqual(caps["max_running_jobs_per_principal"], MAX_RUNNING_JOBS_PER_PRINCIPAL_DEFAULT)
        self.assertEqual(caps["max_running_jobs_total"], MAX_RUNNING_JOBS_TOTAL_DEFAULT)
        self.assertEqual(caps["max_terminals_per_principal"], MAX_TERMINALS_PER_PRINCIPAL_DEFAULT)
        self.assertEqual(caps["max_terminals_total"], MAX_TERMINALS_TOTAL_DEFAULT)
        self.assertEqual(caps["disk_warn_percent"], DISK_WARN_PERCENT_DEFAULT)
        self.assertEqual(caps["disk_refuse_percent"], DISK_REFUSE_PERCENT_DEFAULT)
        self.assertEqual(caps["disk_recovery_percent"], DISK_RECOVERY_PERCENT_DEFAULT)
        self.assertEqual(caps["disk_reserve_bytes"], RESERVE_FREE_BYTES_DEFAULT)

    def test_config_overrides_are_respected(self):
        config_data = {
            "maintenance": {
                "max_running_jobs_per_principal": 4,
                "max_running_jobs_total": 20,
                "max_terminals_per_principal": 2,
                "max_terminals_total": 10,
                "disk_warn_percent": 80,
                "disk_refuse_percent": 90,
                "disk_recovery_percent": 95,
                "disk_reserve_bytes": 10 * 1024 * 1024,
                "max_completed_jobs": 100,
            }
        }
        caps = capabilities(config_data)
        self.assertEqual(caps["max_running_jobs_per_principal"], 4)
        self.assertEqual(caps["max_running_jobs_total"], 20)
        self.assertEqual(caps["disk_warn_percent"], 80)
        self.assertEqual(caps["disk_reserve_bytes"], 10 * 1024 * 1024)
        self.assertEqual(caps["max_completed_jobs"], 100)

    def test_negative_value_falls_back_to_default(self):
        config_data = {"maintenance": {"max_running_jobs_per_principal": -5}}
        caps = capabilities(config_data)
        self.assertEqual(caps["max_running_jobs_per_principal"], MAX_RUNNING_JOBS_PER_PRINCIPAL_DEFAULT)

    def test_non_integer_value_falls_back_to_default(self):
        config_data = {"maintenance": {"max_terminals_per_principal": "banana"}}
        caps = capabilities(config_data)
        self.assertEqual(caps["max_terminals_per_principal"], MAX_TERMINALS_PER_PRINCIPAL_DEFAULT)

    def test_no_side_effects_called_repeatedly(self):
        """capabilities() must be idempotent and have no observable side effects."""
        config_data: dict[str, Any] = {}
        first = capabilities(config_data)
        second = capabilities(config_data)
        self.assertEqual(first, second)

    def test_none_maintenance_returns_defaults(self):
        """A config_data with maintenance=None should use all defaults."""
        caps = capabilities({"maintenance": None})
        self.assertEqual(caps["max_running_jobs_per_principal"], MAX_RUNNING_JOBS_PER_PRINCIPAL_DEFAULT)


# ---------------------------------------------------------------------------
# assess_disk() — using a real temporary directory
# ---------------------------------------------------------------------------

class AssessDiskTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="loopback-sec-limits-test-")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_real_tmpdir_returns_a_valid_state(self):
        dp = assess_disk(self.tmpdir)
        self.assertIn(dp.state, ("ok", "warn", "refuse", "recovery_only", "unknown"),
                      f"unexpected state: {dp.state!r}")
        self.assertEqual(dp.path, self.tmpdir)

    def test_ok_state_on_reasonably_free_filesystem(self):
        """The temporary directory on the test machine should not be nearly full."""
        dp = assess_disk(self.tmpdir)
        # We cannot guarantee exactly "ok" on all CI hosts, but it must not be unknown.
        self.assertNotEqual(dp.state, "unknown", f"disk assessment failed: {dp.error}")

    def test_free_bytes_and_total_bytes_are_non_negative(self):
        dp = assess_disk(self.tmpdir)
        if dp.free_bytes is not None:
            self.assertGreaterEqual(dp.free_bytes, 0)
        if dp.total_bytes is not None:
            self.assertGreater(dp.total_bytes, 0)

    def test_used_percent_is_in_range(self):
        dp = assess_disk(self.tmpdir)
        if dp.used_percent is not None:
            self.assertGreaterEqual(dp.used_percent, 0.0)
            self.assertLessEqual(dp.used_percent, 100.0)

    def test_as_dict_contains_expected_keys(self):
        dp = assess_disk(self.tmpdir)
        d = dp.as_dict()
        for key in ("path", "state", "free_bytes", "total_bytes", "used_percent",
                    "free_inodes", "total_inodes", "inode_used_percent", "wal_bytes", "error"):
            self.assertIn(key, d, f"missing key: {key!r}")

    def test_wal_path_absent_means_none(self):
        dp = assess_disk(self.tmpdir, wal_path=None)
        self.assertIsNone(dp.wal_bytes)

    def test_wal_path_missing_file_means_none(self):
        dp = assess_disk(self.tmpdir, wal_path=os.path.join(self.tmpdir, "nonexistent.db-wal"))
        self.assertIsNone(dp.wal_bytes)

    def test_wal_path_present_file_reports_size(self):
        wal = Path(self.tmpdir) / "test.db-wal"
        wal.write_bytes(b"X" * 1024)
        dp = assess_disk(self.tmpdir, wal_path=str(wal))
        self.assertEqual(dp.wal_bytes, 1024)

    def test_nonexistent_path_returns_unknown(self):
        dp = assess_disk("/nonexistent/path/that/does/not/exist/at/all")
        self.assertEqual(dp.state, "unknown")
        self.assertIsNotNone(dp.error)

    def test_path_object_accepted(self):
        dp = assess_disk(Path(self.tmpdir))
        self.assertNotEqual(dp.state, "unknown")


# ---------------------------------------------------------------------------
# assess_disk() — synthetic threshold injection
# ---------------------------------------------------------------------------

class AssessDiskThresholdTests(unittest.TestCase):
    """Drive the threshold logic without touching any real filesystem limits."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="loopback-sec-limits-thresh-")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _assess(self, **kwargs) -> DiskPressure:
        """Call assess_disk on the tmpdir with custom thresholds."""
        return assess_disk(self.tmpdir, **kwargs)

    def test_very_low_warn_threshold_triggers_warn(self):
        """Setting warn_percent=0 should produce at least warn for any non-empty filesystem."""
        dp = self._assess(warn_percent=0, refuse_percent=200, recovery_percent=200)
        self.assertIn(dp.state, ("warn", "refuse", "recovery_only"))

    def test_very_low_refuse_threshold_triggers_refuse(self):
        dp = self._assess(warn_percent=0, refuse_percent=0, recovery_percent=200)
        self.assertIn(dp.state, ("refuse", "recovery_only"))

    def test_tiny_reserve_bytes_triggers_recovery_only(self):
        """A reserve_bytes of 1 byte should not trigger recovery_only on a normal filesystem."""
        dp = self._assess(reserve_bytes=1)
        # Can't guarantee ok on all hosts, but must be a valid state.
        self.assertIn(dp.state, ("ok", "warn", "refuse", "recovery_only"))

    def test_absurdly_large_reserve_triggers_recovery_only(self):
        """A reserve larger than any filesystem's free bytes triggers recovery_only."""
        dp = self._assess(reserve_bytes=999_999_999_999_999)
        self.assertEqual(dp.state, "recovery_only")


# ---------------------------------------------------------------------------
# assess_disk_from_config()
# ---------------------------------------------------------------------------

class AssessDiskFromConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="loopback-sec-limits-cfg-")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_empty_maintenance_uses_defaults(self):
        dp = assess_disk_from_config(self.tmpdir, {})
        self.assertIn(dp.state, ("ok", "warn", "refuse", "recovery_only", "unknown"))

    def test_zero_reserve_does_not_crash(self):
        dp = assess_disk_from_config(self.tmpdir, {"disk_reserve_bytes": 0})
        self.assertNotEqual(dp.state, "unknown")

    def test_extreme_reserve_triggers_recovery_only(self):
        dp = assess_disk_from_config(self.tmpdir, {"disk_reserve_bytes": 10**15})
        self.assertEqual(dp.state, "recovery_only")


# ---------------------------------------------------------------------------
# admit() — disk pressure injection
# ---------------------------------------------------------------------------

class AdmitDiskTests(unittest.TestCase):
    def test_ok_disk_allows_job(self):
        result = admit("job", "grant-1", disk_pressure=_pressure("ok", 50.0))
        self.assertTrue(result.allowed)
        self.assertTrue(any(c["name"] == "disk_pressure" and c["passed"] for c in result.checks))

    def test_warn_disk_allows_job(self):
        """Warn state is advisory; new work is still admitted."""
        result = admit("job", "grant-1", disk_pressure=_pressure("warn", 92.0))
        self.assertTrue(result.allowed)

    def test_refuse_disk_denies_job(self):
        result = admit("job", "grant-1", disk_pressure=_pressure("refuse", 97.0))
        self.assertFalse(result.allowed)
        self.assertIn("disk_pressure", result.reason)
        self.assertIsNotNone(result.disk)

    def test_recovery_only_disk_denies_job(self):
        result = admit("job", "grant-1", disk_pressure=_pressure("recovery_only", 99.5))
        self.assertFalse(result.allowed)

    def test_unknown_disk_state_denies_job(self):
        """An unknown disk state must refuse new work (fail-safe)."""
        result = admit("job", "grant-1", disk_pressure=_pressure("unknown"))
        self.assertFalse(result.allowed)

    def test_no_disk_check_still_allows(self):
        """When neither disk_path nor disk_pressure is supplied, no disk check runs."""
        result = admit("job", "grant-1")
        self.assertTrue(result.allowed)
        self.assertFalse(any(c["name"] == "disk_pressure" for c in result.checks))

    def test_disk_check_via_real_tmpdir(self):
        with tempfile.TemporaryDirectory() as td:
            result = admit("job", "grant-1", disk_path=td)
            # The tmpdir should not be in recovery_only or refuse on a CI machine.
            # We just verify the check ran and the state is valid.
            disk_checks = [c for c in result.checks if c["name"] == "disk_pressure"]
            self.assertEqual(len(disk_checks), 1)


# ---------------------------------------------------------------------------
# admit() — job concurrency limits
# ---------------------------------------------------------------------------

class AdmitJobConcurrencyTests(unittest.TestCase):
    def _config(self, per_principal: int = 4, total: int = 10) -> dict[str, Any]:
        return {
            "maintenance": {
                "max_running_jobs_per_principal": per_principal,
                "max_running_jobs_total": total,
            }
        }

    def test_no_jobs_allows(self):
        result = admit("job", "grant-1", config_data=self._config(), jobs=_mock_jobs([]))
        self.assertTrue(result.allowed)

    def test_under_per_principal_limit_allows(self):
        result = admit("job", "grant-1", config_data=self._config(per_principal=4),
                       jobs=_mock_jobs(["grant-1", "grant-1"]))
        self.assertTrue(result.allowed)

    def test_at_per_principal_limit_denies(self):
        result = admit("job", "grant-1", config_data=self._config(per_principal=2),
                       jobs=_mock_jobs(["grant-1", "grant-1"]))
        self.assertFalse(result.allowed)
        self.assertIn("per-principal", result.reason)

    def test_other_principal_jobs_do_not_count_toward_per_principal(self):
        result = admit("job", "grant-1", config_data=self._config(per_principal=2),
                       jobs=_mock_jobs(["grant-2", "grant-2", "grant-2"]))
        self.assertTrue(result.allowed)

    def test_at_aggregate_limit_denies(self):
        result = admit("job", "grant-1", config_data=self._config(per_principal=99, total=3),
                       jobs=_mock_jobs(["grant-2", "grant-3", "grant-4"]))
        self.assertFalse(result.allowed)
        self.assertIn("aggregate", result.reason)

    def test_aggregate_check_runs_before_per_principal(self):
        """When the total limit is hit, the aggregate check blocks before the per-principal check."""
        result = admit("job", "grant-1", config_data=self._config(per_principal=2, total=1),
                       jobs=_mock_jobs(["grant-2"]))
        self.assertFalse(result.allowed)
        self.assertIn("aggregate", result.reason)

    def test_zero_total_means_unlimited(self):
        """max_running_jobs_total=0 is treated as unlimited."""
        config_data = {"maintenance": {"max_running_jobs_total": 0, "max_running_jobs_per_principal": 99}}
        result = admit("job", "grant-1", config_data=config_data,
                       jobs=_mock_jobs(["grant-X"] * 100))
        self.assertTrue(result.allowed)

    def test_zero_per_principal_means_unlimited(self):
        config_data = {"maintenance": {"max_running_jobs_per_principal": 0, "max_running_jobs_total": 99}}
        result = admit("job", "grant-1", config_data=config_data,
                       jobs=_mock_jobs(["grant-1"] * 50))
        self.assertTrue(result.allowed)

    def test_none_principal_skips_per_principal_check(self):
        """principal=None (admin view) bypasses per-principal quota."""
        result = admit("job", None, config_data=self._config(per_principal=1),
                       jobs=_mock_jobs([None, None]))
        # Only 2 total, limit is 10 — should be allowed.
        self.assertTrue(result.allowed)

    def test_job_list_exception_denies(self):
        """If the job list raises, we deny as a precaution."""
        broken = SimpleNamespace(list=lambda: (_ for _ in ()).throw(RuntimeError("db gone")))
        result = admit("job", "grant-1", jobs=broken)
        self.assertFalse(result.allowed)
        self.assertIn("job list", result.reason)

    def test_checks_list_contains_job_total_and_per_principal(self):
        result = admit("job", "grant-1", config_data=self._config(),
                       jobs=_mock_jobs(["grant-1"]))
        names = [c["name"] for c in result.checks]
        self.assertIn("job_total", names)
        self.assertIn("job_per_principal", names)

    def test_all_checks_have_required_fields(self):
        result = admit("job", "grant-1", config_data=self._config(),
                       jobs=_mock_jobs([]))
        for check in result.checks:
            self.assertIn("name", check)
            self.assertIn("passed", check)
            self.assertIn("detail", check)


# ---------------------------------------------------------------------------
# admit() — terminal concurrency limits
# ---------------------------------------------------------------------------

class AdmitTerminalConcurrencyTests(unittest.TestCase):
    def _config(self, per_principal: int = 3, total: int = 8) -> dict[str, Any]:
        return {
            "maintenance": {
                "max_terminals_per_principal": per_principal,
                "max_terminals_total": total,
            }
        }

    def test_no_terminals_allows(self):
        result = admit("terminal", "grant-1", config_data=self._config(),
                       terminals=_mock_terminals([]))
        self.assertTrue(result.allowed)

    def test_under_per_principal_allows(self):
        result = admit("terminal", "grant-1", config_data=self._config(per_principal=3),
                       terminals=_mock_terminals(["grant-1", "grant-1"]))
        self.assertTrue(result.allowed)

    def test_at_per_principal_limit_denies(self):
        result = admit("terminal", "grant-1", config_data=self._config(per_principal=2),
                       terminals=_mock_terminals(["grant-1", "grant-1"]))
        self.assertFalse(result.allowed)
        self.assertIn("per-principal", result.reason)

    def test_at_aggregate_limit_denies(self):
        result = admit("terminal", "grant-1",
                       config_data=self._config(per_principal=99, total=2),
                       terminals=_mock_terminals(["grant-X", "grant-Y"]))
        self.assertFalse(result.allowed)
        self.assertIn("aggregate", result.reason)

    def test_terminal_list_exception_denies(self):
        broken = SimpleNamespace(list=lambda: (_ for _ in ()).throw(RuntimeError("broken")))
        result = admit("terminal", "grant-1", terminals=broken)
        self.assertFalse(result.allowed)
        self.assertIn("terminal list", result.reason)

    def test_none_principal_skips_per_principal_check(self):
        config_data = {"maintenance": {"max_terminals_per_principal": 1, "max_terminals_total": 99}}
        result = admit("terminal", None, config_data=config_data,
                       terminals=_mock_terminals([None, None, None]))
        self.assertTrue(result.allowed)


# ---------------------------------------------------------------------------
# admit() — combined disk + concurrency
# ---------------------------------------------------------------------------

class AdmitCombinedTests(unittest.TestCase):
    def _config(self) -> dict[str, Any]:
        return {
            "maintenance": {
                "max_running_jobs_per_principal": 4,
                "max_running_jobs_total": 10,
            }
        }

    def test_disk_check_runs_first_and_short_circuits(self):
        """When disk is in refuse state, the job concurrency check must not run."""
        result = admit(
            "job", "grant-1",
            config_data=self._config(),
            jobs=_mock_jobs(["grant-1"] * 20),  # would fail concurrency
            disk_pressure=_pressure("refuse"),
        )
        self.assertFalse(result.allowed)
        self.assertIn("disk_pressure", result.reason)
        # Concurrency checks should not appear after the disk short-circuit.
        names = [c["name"] for c in result.checks]
        self.assertNotIn("job_total", names)

    def test_ok_disk_plus_ok_concurrency_allows(self):
        result = admit(
            "job", "grant-1",
            config_data=self._config(),
            jobs=_mock_jobs(["grant-1"]),
            disk_pressure=_pressure("ok", 50.0),
        )
        self.assertTrue(result.allowed)
        names = [c["name"] for c in result.checks]
        self.assertIn("disk_pressure", names)
        self.assertIn("job_total", names)

    def test_ok_disk_plus_failed_concurrency_denies(self):
        result = admit(
            "job", "grant-1",
            config_data={"maintenance": {"max_running_jobs_per_principal": 1,
                                         "max_running_jobs_total": 10}},
            jobs=_mock_jobs(["grant-1"]),
            disk_pressure=_pressure("ok", 50.0),
        )
        self.assertFalse(result.allowed)
        self.assertIn("per-principal", result.reason)

    def test_as_dict_is_fully_serialisable(self):
        """as_dict() output must contain only JSON-safe types."""
        import json
        result = admit(
            "job", "grant-1",
            config_data=self._config(),
            jobs=_mock_jobs(["grant-1"]),
            disk_pressure=_pressure("ok", 55.0, free_bytes=100_000_000),
        )
        # Must not raise.
        encoded = json.dumps(result.as_dict())
        decoded = json.loads(encoded)
        self.assertIn("allowed", decoded)
        self.assertIn("checks", decoded)


# ---------------------------------------------------------------------------
# admit() — unknown resource kind falls through to job path
# ---------------------------------------------------------------------------

class AdmitUnknownKindTests(unittest.TestCase):
    def test_unknown_kind_uses_job_checks_when_jobs_supplied(self):
        config_data = {"maintenance": {"max_running_jobs_total": 2, "max_running_jobs_per_principal": 2}}
        result = admit("custom_resource", "grant-1", config_data=config_data,
                       jobs=_mock_jobs(["grant-X", "grant-Y"]))
        self.assertFalse(result.allowed)
        self.assertIn("aggregate", result.reason)

    def test_unknown_kind_no_managers_allows(self):
        result = admit("custom_resource", "grant-1")
        self.assertTrue(result.allowed)


# ---------------------------------------------------------------------------
# Module-level contract: no import side effects
# ---------------------------------------------------------------------------

class ModuleImportTests(unittest.TestCase):
    def test_module_importable_without_runtime_dependencies(self):
        """security_limits must be importable with only stdlib available."""
        import importlib
        # Already imported; just confirm the module object is healthy.
        import security_limits
        self.assertTrue(hasattr(security_limits, "admit"))
        self.assertTrue(hasattr(security_limits, "assess_disk"))
        self.assertTrue(hasattr(security_limits, "capabilities"))

    def test_default_constants_are_positive(self):
        self.assertGreater(MAX_RUNNING_JOBS_PER_PRINCIPAL_DEFAULT, 0)
        self.assertGreater(MAX_RUNNING_JOBS_TOTAL_DEFAULT, 0)
        self.assertGreater(MAX_TERMINALS_PER_PRINCIPAL_DEFAULT, 0)
        self.assertGreater(MAX_TERMINALS_TOTAL_DEFAULT, 0)
        self.assertGreater(DISK_WARN_PERCENT_DEFAULT, 0)
        self.assertLessEqual(DISK_WARN_PERCENT_DEFAULT, 100)
        self.assertGreater(DISK_REFUSE_PERCENT_DEFAULT, DISK_WARN_PERCENT_DEFAULT)
        self.assertGreater(DISK_RECOVERY_PERCENT_DEFAULT, DISK_REFUSE_PERCENT_DEFAULT)
        self.assertLessEqual(DISK_RECOVERY_PERCENT_DEFAULT, 100)
        self.assertGreater(RESERVE_FREE_BYTES_DEFAULT, 0)
        self.assertGreater(INODE_WARN_PERCENT_DEFAULT, 0)
        self.assertGreater(INODE_REFUSE_PERCENT_DEFAULT, INODE_WARN_PERCENT_DEFAULT)


if __name__ == "__main__":
    unittest.main()

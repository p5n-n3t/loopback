"""Tests for gateway startup timeout and post-upgrade checks."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from helpers import RUNTIME  # noqa: F401
import cli


class GatewayTimeoutTests(unittest.TestCase):
    """Test gateway timeout calculation and config reading."""

    def test_missing_config_defaults_to_180(self):
        """Missing config.json should default to 180."""
        with tempfile.TemporaryDirectory() as tmpdir:
            result = cli.gateway_timeout_for(Path(tmpdir))
            self.assertEqual(result, 180)

    def test_startup_timeout_120_yields_240(self):
        """Config with startup_timeout 120 yields 240."""
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Path(tmpdir)
            (cfg / "config.json").write_text(json.dumps({"startup_timeout": 120}))
            result = cli.gateway_timeout_for(cfg)
            self.assertEqual(result, 240)

    def test_invalid_config_defaults_safely(self):
        """Non-dict config defaults to 180."""
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Path(tmpdir)
            (cfg / "config.json").write_text(json.dumps("invalid"))
            result = cli.gateway_timeout_for(cfg)
            self.assertEqual(result, 180)

    def test_invalid_startup_timeout_type_defaults_safely(self):
        """Non-int startup_timeout defaults to 180."""
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Path(tmpdir)
            (cfg / "config.json").write_text(json.dumps({"startup_timeout": "120"}))
            result = cli.gateway_timeout_for(cfg)
            self.assertEqual(result, 180)


class PostUpgradeChecksTests(unittest.TestCase):
    """Test post_upgrade_checks function."""

    def test_wait_health_called_with_budget_and_port(self):
        """post_upgrade_checks invokes wait_health with configured budget and port."""
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Path(tmpdir)
            (cfg / "config.json").write_text(json.dumps({"startup_timeout": 120}))
            mock_report = mock.Mock()
            mock_report.step.side_effect = lambda name, ok, *args, **kwargs: bool(ok)
            with mock.patch("cli.read_port", return_value=9999):
                with mock.patch("cli.wait_health", return_value=None) as mwh:
                    with mock.patch("cli.http", return_value=(200, "", "")):
                        cli.post_upgrade_checks(cfg, "1.0.0", mock_report)
            mwh.assert_called_once_with(9999, 240)

    def test_explicit_timeout_is_respected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Path(tmpdir)
            (cfg / "config.json").write_text(json.dumps({"startup_timeout": 120}))
            report = mock.Mock()
            report.step.side_effect = lambda name, ok, *args, **kwargs: bool(ok)
            with mock.patch.object(cli, "read_port", return_value=7777), \
                    mock.patch.object(cli, "wait_health", return_value=None) as wait:
                cli.post_upgrade_checks(cfg, "1.0.0", report, timeout=40)
            wait.assert_called_once_with(7777, 40)

    def test_wait_health_returns_none_exits_immediately(self):
        """post_upgrade_checks exits when wait_health returns None."""
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Path(tmpdir)
            (cfg / "config.json").write_text(json.dumps({}))
            mock_report = mock.Mock(step=mock.Mock(return_value=False))
            with mock.patch("cli.read_port", return_value=7777):
                with mock.patch("cli.wait_health", return_value=None):
                    with mock.patch("cli.http", return_value=(200, "", "")):
                        result = cli.post_upgrade_checks(cfg, "1.0.0", mock_report)
            self.assertIn("gateway did not answer /healthz", result)


if __name__ == "__main__":
    unittest.main()

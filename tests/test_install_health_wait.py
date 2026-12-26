"""Tests for install health timeout and stage2 timeout handling."""
from __future__ import annotations

import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from helpers import RUNTIME  # noqa: F401
import cli
from bootstrap import build_context


class InstallHealthTimeoutTests(unittest.TestCase):
    """Test the minimum and configured gateway startup budgets."""

    def test_default_timeout_returns_minimum_180(self):
        """Default (None) timeout should return max(180, 15*2) = 180."""
        result = cli.gateway_startup_timeout(None)
        self.assertEqual(result, 180)

    def test_low_configured_timeout_returns_minimum_180(self):
        """Low configured timeout (5) should return max(180, 5*2) = 180."""
        result = cli.gateway_startup_timeout(5)
        self.assertEqual(result, 180)

    def test_high_configured_timeout_returns_calculated_value(self):
        """High configured timeout (100) should return 100*2 = 200."""
        result = cli.gateway_startup_timeout(100)
        self.assertEqual(result, 200)

    def test_zero_timeout_uses_minimum(self):
        self.assertEqual(cli.gateway_startup_timeout(0), 180)

    def test_boundary_timeout(self):
        """Timeout at boundary (91) should return 91*2 = 182 > 180."""
        result = cli.gateway_startup_timeout(91)
        self.assertEqual(result, 182)



class InstallStage2TimeoutTests(unittest.TestCase):
    def test_cold_start_budget_reaches_health_check(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {"LOOPBACK_CONFIG_DIR": tmp}):
            ctx = build_context(Path(tmp), start_managers=False)
            ctx.config.save({"port": 29206})
            args = cli.build_parser().parse_args(
                ["install", "--stage2", "--ingress", "local", "--yes"])
            with mock.patch.object(cli, "get_identity", return_value=ctx.identity), \
                    mock.patch.object(cli, "load_ctx", return_value=ctx), \
                    mock.patch.object(cli, "apply_ingress"), \
                    mock.patch.object(cli, "start_gateway"), \
                    mock.patch.object(cli, "wait_health", return_value={"version": "4.0.1"}) as wait, \
                    mock.patch.object(cli, "builtin_doctor", return_value=[]), \
                    mock.patch.object(cli, "verify_mcp", return_value={"ok": True}), \
                    mock.patch.object(cli, "ingress_readiness", return_value=({}, [])), \
                    mock.patch.object(cli, "http", side_effect=AssertionError("unexpected network")), \
                    mock.patch.object(cli, "print_recovery"), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.install_stage2(args), 0)
            wait.assert_called_once_with(ctx.config.port, 180)


if __name__ == "__main__":
    unittest.main()

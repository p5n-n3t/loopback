"""Local rollback transactions with no host process control or package downloads."""
from __future__ import annotations

import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from helpers import RUNTIME  # noqa: F401
import cli


class RuntimeRecoveryTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cfg = root / "cfg"
        self.cfg.mkdir()
        self.src = root / "src"
        self.src.mkdir()
        (self.src / "requirements.txt").write_text("fixture==1")
        self.env = self.enterContext(patch.dict(os.environ, {"LOOPBACK_CONFIG_DIR": str(self.cfg),
                                                             "LOOPBACK_BIN_DIR": str(root / "bin")}))
        self.report = cli.Report("install", quiet=True)
        self.py = cli.venv_python(self.cfg)
        self.py.parent.mkdir(parents=True)
        self.py.write_text("old Python")
        self.py.chmod(0o755)
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.enterContext(contextlib.redirect_stderr(io.StringIO()))
        self.service = Mock(unit_path=root / "unit", plist_path=root / "plist")
        self.service.status.return_value = {"active": False}
        self.enterContext(patch("cli.service_manager", return_value=self.service))

    def test_dependency_or_creation_failure_restores_executable_and_prior_environment(self):
        for mode in ("pip", "creation", "interrupted"):
            def fake_run(argv, **kwargs):
                if "venv" in argv:
                    self.py.parent.mkdir(parents=True, exist_ok=True)
                    self.py.write_text("new Python")
                    return subprocess.CompletedProcess(argv, int(mode == "creation"), "", "creation failed")
                if mode == "interrupted":
                    raise KeyboardInterrupt()
                return subprocess.CompletedProcess(argv, 1, "", "offline")

            with self.subTest(mode=mode), patch("cli.python_version_of", return_value=(3, 10)), patch("cli.run", fake_run):
                if mode == "interrupted":
                    with self.assertRaises(KeyboardInterrupt):
                        cli.create_or_update_venv(self.cfg, self.src, self.report, {})
                else:
                    self.assertIsNone(cli.create_or_update_venv(self.cfg, self.src, self.report, {}))
                self.assertEqual(self.py.read_text(), "old Python")
                self.assertTrue(os.access(self.py, os.X_OK))

    def test_matching_dependencies_are_checked_offline_and_never_reinstalled(self):
        with patch("cli.python_version_of", return_value=sys.version_info[:2]), \
                patch("cli.run", return_value=subprocess.CompletedProcess([], 0, "", "")) as command:
            self.assertEqual(cli.create_or_update_venv(self.cfg, self.src, self.report, {}), self.py)
        installs = [call.args[0] for call in command.call_args_list if "install" in call.args[0]]
        self.assertTrue(installs)
        self.assertTrue(all("--dry-run" in argv and "--no-index" in argv for argv in installs))
        self.assertEqual(self.py.read_text(), "old Python")

    def test_rollback_target_must_be_a_local_snapshot(self):
        backups = self.cfg / "backups"
        backups.mkdir()
        external = self.cfg / "outside"
        external.mkdir()
        (backups / "runtime-link").symlink_to(external, target_is_directory=True)
        for name in ("../outside", "runtime-link", str(external), "."):
            args = cli.build_parser().parse_args(["rollback", "--to", name, "--yes"])
            with self.subTest(name=name), patch("cli.make_backup") as make, patch("cli.restore_runtime_backup") as restore, \
                    patch("cli.start_any"), patch("cli.deps_available", return_value=False), \
                    patch("cli.wait_health", return_value=None), self.assertRaises(SystemExit):
                cli.cmd_rollback(args)
            make.assert_not_called()
            restore.assert_not_called()

    def test_rollback_rejects_live_gateway_with_wrong_version(self):
        backup = self.cfg / "backups/runtime-old"
        backup.mkdir(parents=True)
        (backup / "VERSION").write_text("1.0.0")
        (backup / "server.py").write_text("pass")
        args = cli.build_parser().parse_args(["rollback", "--yes"])
        with patch("cli.make_backup"), patch("cli.start_any"), patch("cli.deps_available", return_value=False), \
                patch("cli.wait_health", return_value={"version": "2.0.0"}):
            self.assertNotEqual(cli.cmd_rollback(args), 0)

    def test_backup_survives_swap_and_keeps_venv_mode(self):
        (self.cfg / "server.py").write_text("old service")
        (self.cfg / "VERSION").write_text("1.0.0")
        backup = cli.snapshot_runtime(self.cfg, self.service, "first")
        self.assertEqual((self.cfg / "server.py").read_text(), "old service")
        (self.cfg / "server.py").write_text("new service")
        (self.cfg / "VERSION").write_text("2.0.0")
        os.replace(self.cfg / "venv", backup / "venv")
        self.py.parent.mkdir(parents=True)
        self.py.write_text("new Python")
        cli.fix_permissions(self.cfg)
        cli.restore_runtime_backup(self.cfg, backup, self.service, self.report, restore_config=True)
        self.assertEqual((self.cfg / "server.py").read_text(), "old service")
        self.assertEqual(self.py.read_text(), "old Python")
        self.assertTrue(os.access(self.py, os.X_OK))
        self.assertEqual((backup / "server.py").read_text(), "old service")

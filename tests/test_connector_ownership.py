"""Independent connector ownership regressions, executed only with disposable processes."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from helpers import RUNTIME  # noqa: F401
from config import ConfigStore
from ingress import IngressError, IngressManager


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux process and systemd ownership")
class StaleIngressStateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

        self.home = self.root / "home"
        self.home.mkdir()
        self.cfg_dir = self.root / "cfg"
        self.cfg_dir.mkdir()

        env = patch.dict(
            os.environ,
            {
                "HOME": str(self.home),
                "XDG_CONFIG_HOME": str(self.home / ".config"),
            },
        )
        env.start()
        self.addCleanup(env.stop)

        ctx = SimpleNamespace(
            cfg_dir=self.cfg_dir,
            identity=SimpleNamespace(home=str(self.home)),
            config=SimpleNamespace(
                data={"ingress": {"cloudflare": {"enabled": False}}}
            ),
        )
        self.manager = IngressManager(ctx)

    @staticmethod
    def _stop_process(proc):
        if proc.poll() is not None:
            return
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

    def test_stale_pid_with_cloudflared_argument_is_not_trusted_or_killed(self):
        proc = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import time; time.sleep(60)",
                "cloudflared",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(self._stop_process, proc)
        self.assertIsNone(proc.poll())

        self.manager.pid_path.write_text(f"{proc.pid}\n")

        self.assertIsNone(self.manager.cloudflared_pid())

        with patch("ingress.os.kill") as kill, patch(
            "ingress._dedicated_connector", return_value=False
        ):
            result = self.manager.stop_cloudflare(timeout=0)

        self.assertEqual(result, {"ok": True, "stopped": False, "pid": None})
        kill.assert_not_called()
        self.assertFalse(self.manager.pid_path.exists())
        self.assertIsNone(proc.poll())

    def test_stopped_unit_blocks_detached_start_and_route_mutation(self):
        unit = self.home / ".config/systemd/user/loopback-tunnel.service"
        unit.parent.mkdir(parents=True)
        unit.write_text("[Service]\nExecStart=/usr/bin/cloudflared tunnel run\n")
        self.manager.ctx.config.data["ingress"]["cloudflare"]["enabled"] = True
        with patch("ingress.subprocess.Popen") as spawn, patch("ingress.os.kill") as kill:
            status = self.manager.start_cloudflare()
            self.assertFalse(status["ok"])
            self.assertEqual(status["supervisor"], "systemd-user")
            self.assertEqual(self.manager.cloudflare_status(check_health=False)["supervisor"], "systemd-user")
            self.assertFalse(self.manager.stop_cloudflare(preserve_external=True)["stopped"])
            with self.assertRaisesRegex(IngressError, "supervised"):
                self.manager.apply_cloudflare(False)
            with self.assertRaisesRegex(IngressError, "supervised"):
                self.manager.restart("cloudflare")
            spawn.assert_not_called()
            kill.assert_not_called()

    def test_reused_pid_cannot_authorize_signal_after_birth_change(self):
        with patch.object(self.manager, "cloudflared_pid", return_value=9876), \
             patch.object(self.manager, "_owned_cloudflared", return_value=False), \
             patch("ingress.os.kill") as kill:
            self.assertFalse(self.manager.stop_cloudflare(preserve_external=True)["stopped"])
            with self.assertRaises(IngressError):
                self.manager.stop_cloudflare()
            kill.assert_not_called()

    def test_retry_only_a_gateway_managed_process_and_throttle_failure(self):
        manager = self.manager
        token = self.root / "temporary-token"
        token.touch(mode=0o600)
        manager.ctx.config.data["ingress"]["cloudflare"].update(enabled=True, token_file=str(token))
        with patch("ingress.shutil.which", return_value="/usr/bin/cloudflared"), \
             patch("ingress.subprocess.Popen", side_effect=OSError("fixture failure")) as spawn, \
             patch.object(manager, "_matching_cloudflared_pid", return_value=None), \
             patch("ingress.time.monotonic", return_value=100) as clock:
            self.assertFalse(manager.ensure_started()["ok"])
            self.assertEqual(spawn.call_count, 1)
            manager.recover_cloudflare()
            self.assertEqual(spawn.call_count, 1)
            clock.return_value = 131
            manager.recover_cloudflare()
            self.assertEqual(spawn.call_count, 2)
            clock.return_value = 170
            manager.recover_cloudflare()
            self.assertEqual(spawn.call_count, 2)
            manager.stop_cloudflare()
            clock.return_value = 300
            manager.recover_cloudflare()
            self.assertEqual(spawn.call_count, 2)

    def test_no_adoption_after_matching_external_connector_disappears(self):
        m = self.manager
        m.ctx.config.data["ingress"]["cloudflare"].update(enabled=True)
        with patch.object(m, "_matching_cloudflared_pid", return_value=345678) as match, \
             patch("ingress.subprocess.Popen") as spawn:
            self.assertTrue(m.ensure_started()["ok"])
            match.return_value = None
            m.recover_cloudflare()
            spawn.assert_not_called()
            self.assertFalse(m.pid_path.exists())

    def test_failed_named_tunnel_restores_yaml_and_config(self):
        m = self.manager
        m.ctx.config = ConfigStore(SimpleNamespace(config_dir=str(self.cfg_dir)))
        m.ctx.refresh_auth_urls = Mock()
        old = m._cfg("cloudflare")
        tunnel = "abcddcba-0000-4000-8000-0123456789ab"
        (self.home / ".cloudflared").mkdir()
        (self.home / ".cloudflared" / f"{tunnel}.json").write_text("{}")
        with patch("ingress.shutil.which", return_value="/fixture/cloudflared"), \
             patch.object(m, "diagnostics", return_value=[]), \
             patch.object(m, "start_cloudflare", return_value={"ok": False, "error": "fixture down"}):
            for previous in (None, "# owned fixture\n"):
                if previous:
                    m.yml_path.write_text(previous)
                with self.assertRaisesRegex(IngressError, "fixture down"):
                    m.apply_cloudflare(True, "lab.example.com", tunnel_id=tunnel)
                self.assertEqual(m._cfg("cloudflare"), old)
                self.assertEqual(m.yml_path.read_text() if m.yml_path.exists() else None, previous)

    def test_an_old_success_line_cannot_validate_a_new_tunnel(self):
        m = self.manager
        m.log_path.write_text("Registered tunnel connection\n")
        m._log_start = m.log_path.stat().st_size
        self.assertFalse(m._log_has_connection())
        with m.log_path.open("a") as stream:
            stream.write("Registered tunnel connection\n")
        self.assertTrue(m._log_has_connection())

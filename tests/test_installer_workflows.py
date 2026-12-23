"""Installer discovery, credential preservation, and human-readable CLI contracts."""
from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from helpers import RUNTIME  # noqa: F401
import cli
from bootstrap import build_context
from install_discovery import inventory, verify_cloudflare_config


class InventoryTests(unittest.TestCase):
    def test_logged_out_tailscale_keeps_enrollment_state_on_nonzero_exit(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch("install_discovery.shutil.which", return_value="/bin/available"), \
                mock.patch("install_discovery.subprocess.run", return_value=subprocess.CompletedProcess(
                    [], 1, '{"BackendState":"NeedsLogin","AuthURL":"secret"}')):
            result = inventory(Path(tmp))
        self.assertEqual(result["tailscale"]["state"], "NeedsLogin")
        self.assertEqual(result["tailscale"]["routes"], "unavailable")
        self.assertNotIn("secret", json.dumps(result))

    def test_yaml_import_checks_dashboard_and_discovery_routes_without_logging_content(self):
        with tempfile.TemporaryDirectory() as home, mock.patch("install_discovery.find_cloudflared", return_value="/bin/cloudflared"):
            root = Path(home)
            path = root / ".cloudflared" / "config.yml"
            path.parent.mkdir()
            path.write_text("secret-test-value")
            with mock.patch("install_discovery.shutil.which", return_value=None):
                result = inventory(root)
            self.assertEqual(result["cloudflare_configs"], [str(path)])
            self.assertNotIn("secret-test-value", json.dumps(result))
            paths = []
            def command(argv, **kwargs):
                self.assertEqual(argv[:5], ["/bin/cloudflared", "tunnel", "--config", str(path), "ingress"])
                if argv[-1] == "validate":
                    return subprocess.CompletedProcess(argv, 0, "OK")
                paths.append(argv[-1])
                return subprocess.CompletedProcess(argv, 0, "Matched rule #0\n\tservice: http://127.0.0.1:2026\n")
            with mock.patch("install_discovery.subprocess.run", side_effect=command):
                verify_cloudflare_config(path, "node.example.com", 2026)
            for route in ("/admin", "/mcp", "/oauth/authorize", "/.well-known/oauth-protected-resource/mcp"):
                self.assertIn("https://node.example.com" + route, paths)
            with mock.patch("install_discovery.subprocess.run", return_value=subprocess.CompletedProcess(
                    [], 0, "service: http://127.0.0.1:9000\nsecret-test-value")):
                with self.assertRaisesRegex(ValueError, "/admin") as failure:
                    verify_cloudflare_config(path, "node.example.com", 2026)
                self.assertNotIn("secret-test-value", str(failure.exception))
            self.assertEqual(path.read_text(), "secret-test-value")

    def test_inventory_reads_aliases_without_connecting_or_copying_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            (home / '.ssh').mkdir()
            (home / '.ssh/config').write_text('Host ora1 ora3 *\n IdentityFile TOPSECRET\n ProxyCommand secret-value\n')
            def command(argv, **kwargs):
                self.assertEqual(argv[0], 'tailscale')
                self.assertIn('--json', argv)
                return subprocess.CompletedProcess(argv, 0, '{"BackendState":"Running"}' if argv[1] == 'status' else '{"Web":{"existing":{}}}', '')
            with mock.patch('install_discovery.shutil.which', return_value='/bin/available'), \
                    mock.patch('install_discovery.subprocess.run', side_effect=command) as run:
                result = inventory(home)
            self.assertEqual(run.call_count, 2)
            self.assertEqual(result['ssh_aliases'], ['ora1', 'ora3'])
            self.assertEqual(result['tailscale']['routes'], 'present')
            self.assertNotIn('secret', json.dumps(result).lower())

    def test_failed_probe_is_unknown_not_absence(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch('install_discovery.shutil.which', return_value='/bin/available'), \
                mock.patch('install_discovery.subprocess.run', side_effect=subprocess.TimeoutExpired('tailscale', 4)):
            result = inventory(Path(tmp))
        self.assertEqual(result['tailscale']['routes'], 'unavailable')


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        patch = mock.patch.dict(os.environ, {'LOOPBACK_CONFIG_DIR': str(self.root)})
        patch.start()
        self.addCleanup(patch.stop)
        self.ctx = build_context(start_managers=False)

    def test_no_service_install_and_later_stop_ignore_an_existing_unit(self):
        from service import ServiceManager

        unit = self.root / "existing.service"
        unit.write_text("[Service]\nType=simple\n")
        args = cli.build_parser().parse_args(["install", "--no-service"])
        with mock.patch.object(ServiceManager, "detect", return_value="systemd-user"), \
                mock.patch.object(ServiceManager, "unit_path", new_callable=mock.PropertyMock, return_value=unit), \
                mock.patch.object(ServiceManager, "_start_pidfile", return_value={"ok": True}) as start, \
                mock.patch.object(ServiceManager, "_stop_pidfile") as stop, \
                mock.patch("service._run") as control:
            cli.start_gateway(self.root, self.ctx.identity, 29206, args, cli.Report("test", None))
            subsequent = ServiceManager(self.ctx.identity, self.root, 29206)
            self.assertEqual(subsequent.effective_manager(), "none")
            subsequent.stop()
            subsequent.uninstall_unit()
        start.assert_called_once()
        self.assertEqual(stop.call_count, 3)
        control.assert_not_called()
        self.assertTrue(unit.exists())

    def install(self, extra=()):
        args = cli.build_parser().parse_args(['install', '--stage2', '--ingress', 'local', '--yes', *extra])
        out = io.StringIO()
        with mock.patch.object(cli, 'get_identity', return_value=self.ctx.identity), \
                mock.patch.object(cli, 'load_ctx', return_value=self.ctx), \
                mock.patch.object(cli, 'start_gateway'), mock.patch.object(cli, 'wait_health', return_value={'version': '4.0.0'}), \
                mock.patch.object(cli, 'builtin_doctor', return_value=[]), mock.patch.object(cli, 'verify_mcp', return_value={'ok': True}), \
                mock.patch.object(cli, 'print_recovery'), contextlib.redirect_stdout(out):
            rc = cli.install_stage2(args)
        return rc, out.getvalue()

    def test_first_install_discloses_credentials_once_without_report_secrets(self):
        rc, output = self.install()
        self.assertEqual(rc, 0, output)
        self.assertIn('Generated dashboard account', output)
        self.assertIn('Generated connector setup key', output)
        secret = next(line.strip() for line in output.splitlines() if line.strip().startswith('lbs_'))
        self.assertNotIn(secret, (self.root / 'install-report.json').read_text())
        username = self.ctx.auth.dashboard_username()
        rc, again = self.install()
        self.assertEqual(rc, 0, again)
        self.assertNotIn('Generated dashboard account', again)
        self.assertNotIn('Generated connector setup key', again)
        self.assertEqual(self.ctx.auth.dashboard_username(), username)

    def test_existing_password_is_preserved(self):
        self.ctx.auth.set_password('existing-test-password')
        rc, output = self.install()
        self.assertEqual(rc, 0, output)
        self.assertNotIn('Generated dashboard account', output)
        self.assertEqual(self.ctx.auth.verify_admin_credential('existing-test-password'), 'password')

    def test_interactive_both_imports_yaml_and_requires_separate_consent(self):
        args = cli.build_parser().parse_args(["install"])
        found = {"cloudflare_configs": ["/tmp/fixture.yaml"], "tailscale": {"state": "NeedsLogin"}}
        answers = ["4", "2", "demo.example.org", "1", "", "2", "n", "y", "y", "y", "y", "n"]
        with mock.patch.object(cli.sys.stdin, "isatty", return_value=True), \
                mock.patch("builtins.input", side_effect=answers) as question, \
                mock.patch("optional_tools.find_browser", return_value=None), \
                mock.patch("optional_tools.browser_platform", return_value="linux-arm64-gnu"), \
                mock.patch.object(cli.sys, "platform", "linux"), mock.patch("cli.shutil.which", return_value="/bin/fake"), \
                mock.patch.dict(os.environ, {"LOOPBACK_INSTALL_YES": "0"}), contextlib.redirect_stdout(io.StringIO()):
            cli.ask_install_questions(args, found)
        self.assertEqual(args.cloudflare_config, "/tmp/fixture.yaml")
        self.assertEqual(args.tailscale_mode, "serve")
        self.assertTrue(args.tailscale_login and args.tailscale_sudo and args.enable_linger)
        self.assertTrue(args.install_agent_browser)
        self.assertFalse(args.install_browser_engine)
        self.assertEqual(question.call_count, len(answers))

    def test_deferred_tunnel_never_advertises_an_unconfigured_host(self):
        with mock.patch.object(cli, "http", side_effect=AssertionError("should not probe")):
            rc, text = self.install(["--ingress", "cloudflare", "--host", "deferred.example.org"])
        self.assertEqual(rc, 0)
        self.assertNotIn("https://deferred.example.org/mcp", text)
        self.assertNotIn("deferred.example.org", self.ctx.config.public_authorities())
        readiness = json.loads((self.root / "install-report.json").read_text())["readiness"]
        self.assertEqual(readiness, {"local": "PASS", "ingress_and_discovery": {"cloudflare": "UNKNOWN"},
                                     "client_authorization": "UNKNOWN"})

    def test_linger_requires_explicit_consent_and_verification(self):
        from service import ServiceManager
        svc = ServiceManager(self.ctx.identity, self.root, 2026)
        with mock.patch.object(svc, "linger_status", side_effect=["disabled", "disabled", "enabled"]), \
                mock.patch("service.shutil.which", return_value="/bin/sudo"), \
                mock.patch("service.subprocess.run") as command, mock.patch.object(cli.sys.stdin, "isatty", return_value=True):
            self.assertEqual(svc.enable_linger(), "disabled")
            self.assertEqual(svc.enable_linger(), "enabled")
            command.assert_called_once_with(["sudo", "loginctl", "enable-linger", svc.username], timeout=120, check=False)
        svc.install_unit = mock.Mock(return_value={"ok": True, "manager": "systemd-user", "linger": "disabled"})
        args = cli.build_parser().parse_args(["install", "--yes"])
        report = cli.Report("install", quiet=True)
        with mock.patch.object(svc, "enable_linger") as elevate, mock.patch.object(svc, "detect", return_value="systemd-user"), \
                mock.patch("cli.service_manager", return_value=svc):
            cli.start_gateway(self.root, self.ctx.identity, 2026, args, report)
            elevate.assert_not_called()
        self.assertIsNone(report.data["steps"][-1]["ok"])

    def test_settings_file_validated_and_saved(self):
        settings = self.root / 'settings.json'
        settings.write_text('{"display_name":"Test machine","discovery":{"excluded_targets":["ora2","ora4"]}}')
        rc, output = self.install(['--settings-file', str(settings)])
        self.assertEqual(rc, 0, output)
        self.assertEqual(self.ctx.config.data['display_name'], 'Test machine')
        self.assertEqual(self.ctx.config.data['discovery']['excluded_targets'], ['ora2', 'ora4'])
        settings.write_text('{"sandbox":{"backend":"none"}}')
        self.assertEqual(self.install(['--settings-file', str(settings)])[0], 1)

    def test_mesh_is_a_separate_opt_in_private_connectivity_choice(self):
        settings = self.root / 'mesh-settings.json'
        settings.write_text('{"mesh_setup":{"organization":"example-team","token_ref":"env:MESH_TOKEN"}}')
        rc, output = self.install(['--settings-file', str(settings), '--private-connectivity', 'mesh'])
        self.assertEqual(rc, 0, output)
        mesh_cfg = self.ctx.config.data['mesh_setup']
        self.assertTrue(mesh_cfg['enabled'])
        self.assertEqual(mesh_cfg['organization'], 'example-team')
        self.assertNotIn('token_ref', mesh_cfg, 'the token reference stays in the owner settings file')
        self.assertEqual(self.ctx.config.data['ingress']['cloudflare'].get('enabled', False), False, 'Mesh never enables Tunnel ingress')
        report = (self.root / 'install-report.json').read_text()
        self.assertIn('Nothing was installed or enrolled', report)
        settings.write_text('{"mesh_setup":{"token_ref":"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH"}}')
        self.assertEqual(self.install(['--settings-file', str(settings)])[0], 1)

    def test_report_human_default_and_explicit_json(self):
        (self.root / 'install-report.json').write_text('{"ok":true,"steps":[{"name":"health","ok":true,"detail":"ready"}]}')
        for args, machine in ((['report'], False), (['report', '--json'], True)):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.cmd_report(cli.build_parser().parse_args(args)), 0)
            if machine:
                self.assertTrue(json.loads(out.getvalue())['ok'])
            else:
                self.assertIn('STATE', out.getvalue())
                self.assertIn('health', out.getvalue())

    def test_ngrok_requires_explicit_public_confirmation(self):
        args = cli.build_parser().parse_args(['install', '--non-interactive', '--ingress', 'ngrok', '--host', 'fixed.ngrok.app', '--ngrok-config', '/tmp/test-ngrok.yml'])
        with mock.patch.object(cli, 'confirm', return_value=False), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                cli.ask_install_questions(args)

    def test_help_verb_remains_available(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(['help']), 0)
        self.assertIn('Loopback MCP control plane', out.getvalue())



class PublicOAuthReadinessTests(unittest.TestCase):
    host = "loopback.example.com"

    def responses(self, route, *, missing=None, wrong_issuer=False):
        base = "https://" + self.host
        if route == missing:
            return 404, {}, b"not found"
        if route == "/mcp":
            return 401, {"WWW-Authenticate": f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource/mcp"'}, b""
        if route.startswith("/.well-known/oauth-protected-resource"):
            data = {"resource": base + "/mcp", "authorization_servers": [base]}
        else:
            data = {"issuer": "http://127.0.0.1:2026" if wrong_issuer else base,
                    "authorization_endpoint": base + "/oauth/authorize",
                    "token_endpoint": base + "/oauth/token",
                    "revocation_endpoint": base + "/oauth/revoke"}
        return 200, {}, json.dumps(data).encode()

    def run_checks(self, **options):
        base = "https://" + self.host
        def request(url, **kwargs):
            self.assertTrue(url.startswith(base + "/"))
            self.assertFalse(kwargs["follow"])
            self.assertNotIn("headers", kwargs)
            return self.responses(url[len(base):], **options)
        with mock.patch.object(cli, "http", side_effect=request):
            return cli.public_oauth_checks(self.host)

    def test_public_discovery_complete(self):
        results = self.run_checks()
        self.assertEqual(len(results), 5)
        self.assertTrue(all(item["ok"] for item in results))

    def test_mcp_reachable_but_discovery_blocked(self):
        missing = "/.well-known/oauth-protected-resource/mcp"
        results = self.run_checks(missing=missing)
        self.assertTrue(results[0]["ok"])
        self.assertEqual([item["route"] for item in results if not item["ok"]], [missing])

    def test_wrong_public_issuer_is_not_healthy(self):
        results = self.run_checks(wrong_issuer=True)
        self.assertEqual([item["route"] for item in results if not item["ok"]],
                         ["/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"])


if __name__ == '__main__':
    unittest.main()

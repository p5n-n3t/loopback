"""Stateful Tailscale CLI fixture with the real gateway configuration store."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from helpers import RUNTIME  # noqa: F401
from config import ConfigStore
from ingress import IngressError, IngressManager



HOST = "box.ts.net"
LOCAL = "http://127.0.0.1:2026"
STATUS = ["tailscale", "serve", "status", "--json"]
OURS = {"Handlers": {"/": {"Proxy": LOCAL}}}


class FakeTS:
    """Stateful tailscale CLI substitute for ingress._run."""
    def __init__(self):
        self.routes = {}            # (host, port) -> {"Handlers": ...}
        self.funnel = set()         # {(host, port)}
        self.calls = []             # raw argv, including sudo
        self.status_calls = 0
        self.fail = lambda cmd: False
        self.after_mutate_fail = lambda cmd: False

    def add(self, port, proxy=LOCAL, handlers=None):
        self.routes[(HOST, port)] = {
            "Handlers": handlers or {"/": {"Proxy": proxy}}}

    def raw(self):
        return {
            "BackendState": "Running", "Self": {}, "Foreground": {},
            "Web": {f"{h}:{p}": c for (h, p), c in self.routes.items()},
            "AllowFunnel": {f"{h}:{p}": True for h, p in self.funnel},
        }

    @staticmethod
    def norm(argv):
        return argv[3:] if argv[:3] == ["sudo", "-n", "--"] else argv

    @property
    def mutations(self):
        out = []
        for raw in self.calls:
            c = self.norm(raw)
            if c[:1] == ["tailscale"] and c[1:2] in (["serve"], ["funnel"]) \
                    and c[2:3] != ["status"]:
                out.append(raw)
        return out

    def _reply(self, cmd, ok, stdout="", stderr=""):
        return {"ok": ok, "stdout": stdout, "stderr": stderr,
                "cmd": " ".join(cmd), "returncode": 0 if ok else 1}

    def __call__(self, argv, timeout=None):
        raw = list(argv)
        self.calls.append(raw)
        c = self.norm(raw)
        if c == STATUS:
            self.status_calls += 1
            if self.fail(c):
                return self._reply(c, False, stderr="status down")
            return self._reply(c, True, json.dumps(self.raw()))
        if self.fail(c):
            return self._reply(c, False, stderr="injected")
        if c[:1] == ["tailscale"] and c[1:2] in (["serve"], ["funnel"]):
            port = int(next(a.split("=", 1)[1] for a in c
                             if a.startswith("--https=")))
            key = (HOST, port)
            if c[-1] == "off":
                self.routes.pop(key, None)
                self.funnel.discard(key)
            else:
                self.routes[key] = {"Handlers": {"/": {"Proxy": c[-1]}}}
                (self.funnel.add if c[1] == "funnel" else self.funnel.discard)(key)
                if self.after_mutate_fail(c):
                    return self._reply(c, False, stderr="partial")
            return self._reply(c, True)
        return self._reply(c, False, stderr="unexpected")



class TailscaleStateMachineTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config = ConfigStore(SimpleNamespace(config_dir=str(root)))
        ctx = SimpleNamespace(config=self.config, cfg_dir=root, identity=SimpleNamespace(home=str(root)),
                              refresh_auth_urls=Mock())
        self.ts = FakeTS()
        self.m = IngressManager(ctx)
        self.enterContext(patch("ingress._run", new=self.ts))
        self.enterContext(patch.object(self.m, "_tailscale_status", side_effect=self.ts.raw))
        self.enterContext(patch("ingress.shutil.which", return_value="/usr/bin/tailscale"))

    @property
    def cfg(self):
        return self.config.data["ingress"]["tailscale"]

    def enable(self, port=443, mode="serve"):
        self.cfg.update(enabled=True, mode=mode, https_port=port)
        self.ts.add(port)
        if mode == "funnel":
            self.ts.funnel.add((HOST, port))

    def test_exact_matching_unowned_route_is_refused(self):
        self.ts.add(443)
        with self.assertRaisesRegex(IngressError, "occupied"):
            self.m.apply_tailscale(True, "serve", 443)
        self.assertEqual(self.ts.mutations, [])
        self.assertEqual(self.ts.routes[(HOST, 443)], OURS)
        self.assertFalse(self.cfg["enabled"])

    def test_matching_route_with_extra_handler_is_refused(self):
        handlers = {"/": {"Proxy": LOCAL},
                    "/api": {"Proxy": "http://127.0.0.1:4000"}}
        self.ts.add(443, handlers=handlers)
        with self.assertRaisesRegex(IngressError, "occupied"):
            self.m.apply_tailscale(True, "serve", 443)
        self.assertEqual(self.ts.mutations, [])
        self.assertEqual(self.ts.routes[(HOST, 443)]["Handlers"], handlers)

    def test_matching_route_on_other_port_survives_enable(self):
        self.ts.add(8443)
        self.m.apply_tailscale(True, "serve", 443)
        self.assertEqual(self.ts.routes[(HOST, 8443)], OURS)
        self.assertEqual(self.ts.mutations, [
            ["tailscale", "serve", "--bg", "--https=443", LOCAL],
        ])

    def test_move_uses_only_scoped_sudo_commands(self):
        self.enable(443)
        self.ts.add(8443)
        self.m.apply_tailscale(True, "serve", 10000, use_sudo=True)
        self.assertEqual(self.ts.mutations, [
            ["sudo", "-n", "--", "tailscale", "serve", "--https=443", "off"],
            ["sudo", "-n", "--", "tailscale", "serve",
             "--bg", "--https=10000", LOCAL],
        ])
        self.assertNotIn((HOST, 443), self.ts.routes)
        self.assertIn((HOST, 10000), self.ts.routes)
        self.assertEqual(self.ts.routes[(HOST, 8443)], OURS)
        self.assertEqual(self.cfg["https_port"], 10000)

    def test_disable_uses_funnel_mode_and_preserves_other_ports(self):
        self.enable(443, "funnel")
        self.ts.add(8443)
        self.m.apply_tailscale(False)
        self.assertEqual(self.ts.mutations, [
            ["tailscale", "funnel", "--https=443", "off"],
        ])
        self.assertNotIn((HOST, 443), self.ts.routes)
        self.assertEqual(self.ts.routes[(HOST, 8443)], OURS)
        self.assertFalse(self.cfg["enabled"])

    def test_new_command_failure_restores_previous_port(self):
        self.enable(443)
        self.ts.fail = lambda c: ("--bg" in c and "--https=8443" in c)
        with self.assertRaisesRegex(IngressError, "failed"):
            self.m.apply_tailscale(True, "serve", 8443)
        self.assertEqual(self.ts.routes[(HOST, 443)], OURS)
        self.assertNotIn((HOST, 8443), self.ts.routes)
        self.assertEqual(self.ts.mutations, [
            ["tailscale", "serve", "--https=443", "off"],
            ["tailscale", "serve", "--bg", "--https=8443", LOCAL],
            ["tailscale", "serve", "--bg", "--https=443", LOCAL],
        ])
        self.assertEqual(self.cfg["https_port"], 443)

    def test_save_failure_rolls_back_routes_and_config(self):
        self.enable(443)
        self.enterContext(patch.object(self.config, "save", side_effect=OSError("disk full")))
        with self.assertRaisesRegex(IngressError, "could not save"):
            self.m.apply_tailscale(True, "serve", 8443)
        self.assertEqual(self.cfg["https_port"], 443)
        self.assertTrue(self.cfg["enabled"])
        self.assertEqual(self.ts.routes[(HOST, 443)], OURS)
        self.assertNotIn((HOST, 8443), self.ts.routes)
        self.assertEqual(self.ts.mutations, [
            ["tailscale", "serve", "--https=443", "off"],
            ["tailscale", "serve", "--bg", "--https=8443", LOCAL],
            ["tailscale", "serve", "--https=8443", "off"],
            ["tailscale", "serve", "--bg", "--https=443", LOCAL],
        ])

    def test_disable_does_not_touch_an_unowned_matching_route(self):
        self.ts.add(443)
        self.m.apply_tailscale(False)
        self.assertEqual(self.ts.routes[(HOST, 443)], OURS)
        self.assertFalse(self.ts.mutations)

    def test_save_failure_after_disable_restores_only_our_rule(self):
        self.enable()
        self.ts.add(8443, "http://127.0.0.1:4000")
        original = self.ts.raw()
        with patch.object(self.config, "save", side_effect=OSError("disk full")), self.assertRaises(IngressError):
            self.m.apply_tailscale(False)
        self.assertEqual(self.ts.raw(), original)

    def test_partial_command_failure_restores_old_listener(self):
        self.enable()
        self.ts.after_mutate_fail = lambda cmd: "--https=8443" in cmd
        with self.assertRaises(IngressError):
            self.m.apply_tailscale(True, "serve", 8443)
        self.assertEqual(self.ts.routes, {(HOST, 443): OURS})

    def test_inspection_failure_and_foreground_records_are_protected(self):
        self.enable()
        for data in (None, [], {"Foreground": {"other": self.ts.raw()}}, {"TCP": {"443": {"TCPForward": "other"}}}):
            with self.subTest(data=data), patch.object(self.ts, "raw", return_value=data), self.assertRaises(IngressError):
                self.m.apply_tailscale(False)
        self.assertFalse(self.ts.mutations)

    def test_failed_removal_does_not_report_disabled(self):
        self.enable()
        self.ts.fail = lambda c: c[-1] == "off"
        with self.assertRaises(IngressError):
            self.m.apply_tailscale(False)
        self.assertTrue(self.cfg["enabled"])
        self.assertIn((HOST, 443), self.ts.routes)

    def test_success_without_a_listener_is_not_accepted(self):
        self.enterContext(patch.object(self.ts, "raw", return_value={"BackendState": "Running", "Web": {}}))
        with self.assertRaises(IngressError):
            self.m.apply_tailscale(True)
        self.assertFalse(self.cfg["enabled"])

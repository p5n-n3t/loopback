from __future__ import annotations

import unittest
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from helpers import RUNTIME  # noqa: F401
from route_selection import recommend_routes
from fleet import FleetStore
from machine_identity import route_binding


class RouteSelectionTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.excluded = []
        self.ssh = [{"name": "lab-ssh", "host": "192.0.2.10",
                     "last_probe": {"status": "healthy", "latency_ms": 25, "checked_at": 995}}]
        self.nodes = [{"name": "lab-mcp", "url": "https://fixture.example/mcp", "enabled": True}]
        ssh = route_binding("ssh", self.ssh[0])
        node = route_binding("node", self.nodes[0])
        self.ssh[0]["last_probe"].update(route_binding=ssh)
        self.node_probe = {"status": "healthy", "latency_ms": 10, "checked_at": 995,
                           "route_binding": node, "can_execute": True}
        self.host = {"id": "machine-1", "identity_status": "linked", "state": "existing",
                     "sources": [{"provider": "ssh_target", "record_id": "lab-ssh", "route_binding": ssh},
                                 {"provider": "mcp_node", "record_id": "lab-mcp", "route_binding": node}]}
        policy = SimpleNamespace(check_fleet=Mock(), check_tool=Mock(), shell_enabled=lambda target: (True, None),
                                 target_policy=lambda target: {"profile": "admin"}, check_path=Mock())
        self.ctx = SimpleNamespace(
            config=SimpleNamespace(data={"discovery": {"excluded_targets": self.excluded}}),
            ssh=SimpleNamespace(list=lambda: self.ssh), fleet=SimpleNamespace(list=lambda: self.nodes),
            scanner=SimpleNamespace(snapshot=lambda **kwargs: {"hosts": [self.host]}),
            topology=SimpleNamespace(stale_after_seconds=60,
                                     state=lambda: {"gateway->node:lab-mcp": self.node_probe}),
            policy=policy,
        )

    def recommend(self, **kwargs):
        return recommend_routes(self.ctx, "machine-1", "pwd", now=self.now, **kwargs)

    def test_deterministic_health_and_explicit_override(self):
        self.assertEqual(self.recommend()["selected"]["id"], "node:lab-mcp")
        self.assertEqual(self.recommend(route_id="ssh:lab-ssh")["selected"]["id"], "ssh:lab-ssh")
        self.assertIsNone(self.recommend(route_id="ssh:unrelated")["selected"])

    def test_invalid_history_never_produces_a_false_success_sample(self):
        for value in (True, 1, "broken", {}, [1, None, "ok"], [True] + [None] * 8):
            self.node_probe["recent_success"] = value
            self.assertEqual(self.recommend()["selected"]["samples"], 0)
        self.node_probe["status"] = {}
        self.assertIsNone(self.recommend(route_id="node:lab-mcp")["selected"])

    def test_unavailable_credentials_prevent_recommendation(self):
        self.ctx.fleet.get = Mock(side_effect=ValueError("credential mismatch"))
        self.assertIsNone(self.recommend(route_id="node:lab-mcp")["selected"])
        self.assertEqual(self.recommend()["selected"]["id"], "ssh:lab-ssh")

    def test_unreadable_registry_is_preserved_and_mixed_revisions_fail_closed(self):
        with tempfile.TemporaryDirectory() as folder:
            store = FleetStore(Path(folder))
            store.upsert("first", "https://one.test/mcp", "fixture1")
            store.upsert("second", "https://two.test/mcp", "fixture2")
            original = store.path.read_bytes()
            store.secret_path.write_text("{")
            with self.assertRaisesRegex(ValueError, "nodes.secrets.json"):
                store.upsert("first", "https://three.test/mcp", "fixture3")
            with self.assertRaises(ValueError):
                store.remove("first")
            self.assertEqual(store.path.read_bytes(), original)
            self.assertEqual(store.secret_path.read_text(), "{")
            store.secret_path.write_text('{":first":"stale","first":"fixture3"}')
            with self.assertRaisesRegex(ValueError, "credentials changed"):
                store.get("first")
            store.path.write_text("null")
            with self.assertRaises(ValueError):
                store.upsert("third", "https://three.test/mcp")
            self.assertEqual(store.path.read_text(), "null")

    def test_exclusion_and_identity_conflict_prevent_selection(self):
        self.excluded.append("fixture.example")
        self.assertEqual(self.recommend()["selected"]["id"], "ssh:lab-ssh")
        self.assertIsNone(self.recommend(route_id="node:lab-mcp")["selected"])
        self.host["identity_status"] = "single"
        self.assertIsNone(self.recommend()["selected"])

    def test_stale_or_disabled_and_unknown_never_rank_as_fast(self):
        self.now = 1080
        self.assertIsNone(self.recommend()["selected"])
        self.now = 1000
        self.nodes[0]["enabled"] = False
        self.assertEqual(self.recommend()["selected"]["id"], "ssh:lab-ssh")

    def test_policy_denied_route_is_filtered_before_ranking(self):
        self.ctx.policy.target_policy = lambda name: {"profile": "admin", "deny_command_patterns": ["pwd"]} if name == "lab-mcp" else {"profile": "admin"}
        self.assertEqual(self.recommend()["selected"]["id"], "ssh:lab-ssh")
        denied = self.recommend(route_id="node:lab-mcp")
        self.assertIsNone(denied["selected"])
        self.assertIn("denied", denied["reason"])

    def test_changed_destination_expires_snapshot_and_direct_recommendation(self):
        for record, field, value, rid in [
            (self.ssh[0], "host", "192.0.2.11", "ssh:lab-ssh"),
            (self.ssh[0], "identity_file", "/fixture/changed", "ssh:lab-ssh"),
            (self.ssh[0], "use_ssh_config", True, "ssh:lab-ssh"),
            (self.nodes[0], "url", "https://other.example/mcp", "node:lab-mcp"),
            (self.nodes[0], "credential_revision", "next", "node:lab-mcp"),
        ]:
            with self.subTest(field=field):
                original = dict(record)
                record[field] = value
                self.assertIsNone(self.recommend(route_id=rid)["selected"])
                self.assertIsNone(recommend_routes(self.ctx, rid, "pwd", now=self.now)["selected"])
                record.clear()
                record.update(original)

    def test_healthy_without_verified_execution_is_ineligible(self):
        for flag in [None, False, 1, "yes"]:
            self.node_probe["can_execute"] = flag
            self.assertIsNone(self.recommend(route_id="node:lab-mcp")["selected"])

    def test_rejected_health_and_malformed_values(self):
        for key, value in [("status", "auth_failed"), ("latency_ms", float("nan")), ("latency_ms", False),
                           ("latency_ms", -1), ("checked_at", self.now + 5), ("route_binding", None)]:
            with self.subTest(key=key):
                before = self.node_probe.get(key)
                self.node_probe[key] = value
                self.assertIsNone(self.recommend(route_id="node:lab-mcp")["selected"])
                self.node_probe[key] = before

    def test_separate_credential_revision_and_no_secret_forwarding_on_retarget(self):
        with tempfile.TemporaryDirectory() as root:
            store = FleetStore(Path(root))
            url = self.nodes[0]["url"]
            before = store.upsert("victim", url, "fixture-only-1")
            unchanged = store.upsert("victim", url + "/", description="renamed")
            self.assertEqual(route_binding("node", before), route_binding("node", unchanged))
            changed = store.upsert("victim", url, "fixture-only-2")
            self.assertNotEqual(route_binding("node", changed), route_binding("node", before))
            self.assertNotIn("fixture-only", repr(store.list()))
            store.upsert("victim", "https://different.example/mcp")
            self.assertFalse(store.get("victim")[1])

    def test_measured_direct_wins_close_call_only_for_the_exact_peer(self):
        self.ssh[0]["last_probe"]["latency_ms"] = 10
        self.host["sources"].append({"provider": "tailscale", "account": "fixture", "record_id": "a",
                                     "addresses": ["192.0.2.10"]})
        self.ctx.topology.traffic = SimpleNamespace(cached=lambda: {("fixture", "a"): {"path": "direct"}})
        result = self.recommend()["selected"]
        self.assertEqual((result["id"], result["path"]), ("ssh:lab-ssh", "direct"))
        self.ctx.topology.traffic = SimpleNamespace(cached=lambda: {("fixture", "a"): {"path": "derp"}})
        self.assertEqual(self.recommend()["selected"]["id"], "node:lab-mcp")
        self.host["sources"][-1]["addresses"] = ["192.0.2.44"]
        self.assertEqual(self.recommend(route_id="ssh:lab-ssh")["selected"]["path"], "unknown")

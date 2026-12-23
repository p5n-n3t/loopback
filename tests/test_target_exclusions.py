from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from helpers import RUNTIME  # noqa: F401
from target_exclusions import ssh_exclusion
from workers import WorkerManager
from discovery import DiscoveryService


class CurrentTargetExclusionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.ctx = SimpleNamespace(
            cfg_dir=Path(self.temp.name),
            config=SimpleNamespace(data={"discovery": {"excluded_targets": []}}),
            ssh=SimpleNamespace(get=lambda alias: {"name": alias, "host": "lab.example.test"},
                                _ssh_args=Mock(return_value=["ssh", "lab.example.test"])),
        )

    def exclude(self, item):
        self.ctx.config.data["discovery"]["excluded_targets"] = [item]

    def test_alias_endpoint_and_case_insensitive_exclusion(self):
        for entry in ("LAB-ALIAS", "LAB.EXAMPLE.TEST", "lab"):
            self.exclude(entry)
            self.assertEqual(ssh_exclusion(self.ctx, "lab-alias"), entry)

    def test_registered_worker_cannot_contact_newly_excluded_endpoint(self):
        manager = WorkerManager(self.ctx)
        self.exclude("lab.example.test")
        with patch("workers.subprocess.run") as run:
            with self.assertRaisesRegex(ValueError, "excluded"):
                manager.call("lab-alias", {"action": "discover"})
            with self.assertRaisesRegex(ValueError, "excluded"):
                manager.install("lab-alias")
            run.assert_not_called()
        self.ctx.ssh._ssh_args.assert_not_called()

    def test_cached_discovery_does_not_report_excluded_alias_as_live(self):
        with patch("cloudflare_inventory.CloudflareInventory.cached", return_value={}):
            discovery = DiscoveryService(self.ctx)
        discovery.hosts = {"lab-alias": {"target": "lab-alias", "status": "ok", "routes": [{"name": "old"}]}}
        self.exclude("lab.example.test")
        host = discovery.cached()["hosts"][0]
        self.assertEqual(host["status"], "excluded")
        self.assertEqual(host["routes"], [])

from __future__ import annotations

import unittest

from helpers import RUNTIME  # noqa: F401
from machine_identity import identity_key, group_records, members_from_keys, source_binding
from scan import merge_candidates, migrate_state


def record(provider, account, identity, name="lab", address="192.0.2.10"):
    return dict(provider=provider, account=account, record_id=identity, name=name,
                addresses=[address], observed_at=100, online=True, kind="unknown", ssh=None)


class IdentitySecurityTests(unittest.TestCase):
    def test_delimiter_and_account_collision(self):
        first = record("tailscale", "one|two", "device")
        second = record("tailscale", "one", "two|device")
        self.assertNotEqual(identity_key(first), identity_key(second))
        self.assertEqual(members_from_keys([identity_key(first)])[0]["account"], "one|two")
        groups, conflicts = group_records([first, second])
        self.assertEqual(len(groups), 2)
        self.assertTrue(any(c["kind"] == "shared_address" for c in conflicts))

    def test_requires_explicit_owner_verified_mapping(self):
        first = record("tailscale", "one", "device")
        second = record("worker", None, "device")
        members = members_from_keys([identity_key(first), identity_key(second)])
        groups, _ = group_records([first, second], [{"members": members}])
        self.assertEqual(len(groups), 2)
        groups, _ = group_records([first, second], [{"kind": "owner_verified", "members": members,
                                                        "bindings": {identity_key(second): source_binding(second)}}])
        self.assertEqual(len(groups), 1)
        self.assertEqual(len(groups[0]["endpoints"]), 2)

    def test_legacy_weak_group_splits_without_probe_trust(self):
        first = record("tailscale", "one", "device")
        second = record("ssh_config", None, "device")
        old = {"schema_version": 1, "hosts": {"old": {"id": "old",
                "sources": [first, second], "axes": {"ssh": {"state": "ok"}}}}}
        state = migrate_state(old)
        self.assertEqual(len(state["hosts"]), 2)
        for host in state["hosts"].values():
            self.assertEqual(host["state"], "stale")
            self.assertEqual(host["axes"], {})
        self.assertEqual(state["schema_version"], 1)

    def test_duplicate_identity_deduplicates_and_preserves_sources(self):
        first = record("tailscale", "one", "device")
        second = record("tailscale", "one", "device", address="192.0.2.11")
        hosts, _ = merge_candidates([first, second])
        self.assertEqual(len(hosts), 1)
        self.assertEqual(len(hosts[0]["endpoints"]), 1)
        self.assertEqual(set(hosts[0]["addresses"]), {"192.0.2.10", "192.0.2.11"})

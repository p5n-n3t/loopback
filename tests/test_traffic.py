from __future__ import annotations

import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

from helpers import RUNTIME  # noqa: F401
from traffic import TrafficSampler, connection_path


def status(tx=100, rx=200, *, account="example.ts.net", self_id="self", online=True):
    return {"BackendState": "Running", "CurrentTailnet": {"Name": account}, "Self": {"ID": self_id},
            "Peer": {"nodekey:example": {"ID": "peer", "TxBytes": tx, "RxBytes": rx,
                                        "Active": online, "CurAddr": "192.0.2.10:1234", "Relay": "nyc"}}}


class TrafficTests(unittest.TestCase):
    def setUp(self):
        self.clock = 0.0
        self.state = status()
        self.reader = Mock(side_effect=lambda: self.state)
        self.sampler = TrafficSampler(reader=self.reader, clock=lambda: self.clock, wall=lambda: self.clock + 1000)

    def sample(self, seconds=5, **kwargs):
        self.clock += seconds
        self.state = status(**kwargs)
        return self.sampler.sample()[("example.ts.net", "peer")]

    def test_measured_direction_idle_and_coalescence(self):
        key = ("example.ts.net", "peer")
        self.assertEqual(self.sampler.sample()[key]["state"], "unknown")
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda _: self.sampler.sample(), range(16)))
        self.reader.assert_called_once()
        sample = self.sample(tx=150, rx=300)
        self.assertEqual(sample["tx_bytes_per_second"], 10)
        self.assertEqual(sample["rx_bytes_per_second"], 20)
        self.assertEqual(sample["path"], "direct")
        sample = self.sample(tx=150, rx=300)
        self.assertEqual(sample["state"], "measured")
        self.assertEqual(sample["tx_bytes_per_second"], 0)

    def test_reset_missing_bad_and_stale(self):
        self.sampler.sample()
        self.assertEqual(self.sample(tx=99)["state"], "unknown")
        self.assertEqual(self.sample(tx=True)["state"], "unknown")
        self.assertEqual(self.sample(tx=100)["state"], "unknown")
        self.assertEqual(self.sample(tx=110)["state"], "measured")
        self.clock += 16
        self.assertEqual(self.sampler.cached()[("example.ts.net", "peer")]["state"], "stale")
        self.assertEqual(self.sample(tx=120)["state"], "unknown")

    def test_account_self_and_peer_disappearance_reset(self):
        self.sampler.sample()
        self.assertEqual(self.sample(tx=150, self_id="other")["state"], "unknown")
        self.clock += 5
        self.state = status(account="other.ts.net")
        self.assertEqual(self.sampler.sample()[("other.ts.net", "peer")]["state"], "unknown")
        self.clock += 5
        self.state = {**status(), "Peer": {}}
        self.assertEqual(self.sampler.sample(), {})
        self.assertEqual(self.sample(tx=300)["state"], "unknown")

    def test_relay_evidence(self):
        self.assertEqual(connection_path({"Relay": "nyc"}), "unknown")
        self.assertEqual(connection_path({"Active": True, "Relay": "nyc"}), "derp")
        self.assertEqual(connection_path({"Active": True, "PeerRelay": "192.0.2.3:1234:2", "Relay": "nyc"}), "peer-relay")

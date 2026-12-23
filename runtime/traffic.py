"""Coalesced local Tailscale peer counter measurements.

Counters describe bytes between the local device and a peer. They cannot
establish traffic between two other devices.
"""
from __future__ import annotations

import copy
import json
import math
import subprocess
import threading
import time
from typing import Any

MAX_PEERS = 500
MAX_OUTPUT = 8 * 1024 * 1024


def unknown(*, state: str = "unknown", sampled_at: float | None = None, path: str = "unknown") -> dict[str, Any]:
    return {"state": state, "tx_bytes_per_second": None, "rx_bytes_per_second": None,
            "interval_seconds": None, "sampled_at": sampled_at, "source": "tailscale-status", "path": path}


def connection_path(peer: dict) -> str:
    # The Relay field also identifies a peer's home DERP region. Active
    # connection evidence is required before classifying an actual path.
    if not peer.get("Active"):
        return "unknown"
    if peer.get("PeerRelay"):
        return "peer-relay"
    if peer.get("CurAddr"):
        return "direct"
    if peer.get("Relay"):
        return "derp"
    return "unknown"


def _counter(peer: dict, key: str) -> int | None:
    value = peer.get(key)
    # Disallow booleans, fractional, negative and non-finite measurements.
    return value if type(value) is int and 0 <= value < 2**63 else None


def _read_status() -> dict | None:
    try:
        result = subprocess.run(["tailscale", "status", "--json"], capture_output=True, timeout=5,
                                stdin=subprocess.DEVNULL, check=False)
        if result.returncode or len(result.stdout) > MAX_OUTPUT:
            return None
        status = json.loads(result.stdout)
        return status if isinstance(status, dict) else None
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


class TrafficSampler:
    def __init__(self, *, reader=_read_status, clock=time.monotonic, wall=time.time,
                 interval_seconds: float = 5, stale_seconds: float = 15):
        self.reader = reader
        self.clock, self.wall = clock, wall
        self.interval = interval_seconds
        self.stale = stale_seconds
        self._lock = threading.Lock()
        self._sampled: float | None = None
        self._previous: dict[tuple, tuple[int, int]] = {}
        self._rates: dict[tuple[str, str], dict] = {}

    def sample(self) -> dict[tuple[str, str], dict]:
        """One bounded sample at most per interval across all dashboard clients."""
        with self._lock:
            now = self.clock()
            if self._sampled is not None and 0 <= now - self._sampled < self.interval:
                return self._snapshot(now)
            status = self.reader()
            now, wall = self.clock(), self.wall()
            elapsed = None if self._sampled is None else now - self._sampled
            self._sampled = now
            previous, self._previous = self._previous, {}
            self._rates = {}
            if not isinstance(status, dict) or status.get("BackendState") != "Running":
                return {}
            tailnet, self_node, peers = status.get("CurrentTailnet"), status.get("Self"), status.get("Peer")
            account = (tailnet.get("Name") if isinstance(tailnet, dict) else None) or status.get("MagicDNSSuffix")
            self_id = (self_node.get("ID") or self_node.get("PublicKey")) if isinstance(self_node, dict) else None
            if not isinstance(account, str) or not account or not isinstance(self_id, str) or not self_id or not isinstance(peers, dict):
                return {}
            for key, peer in list(peers.items())[:MAX_PEERS]:
                if not isinstance(peer, dict):
                    continue
                identity = peer.get("ID") or key
                if not isinstance(identity, str) or not identity:
                    continue
                # Include the public peer key so a key rotation/reset cannot be
                # mistaken for continuous counters on the same node ID.
                generation = (account, self_id, identity, str(key))
                tx, rx = _counter(peer, "TxBytes"), _counter(peer, "RxBytes")
                path = connection_path(peer)
                rate = unknown(sampled_at=wall, path=path)
                old = previous.get(generation)
                if tx is not None and rx is not None:
                    self._previous[generation] = (tx, rx)
                    if old is not None and elapsed is not None and 0 < elapsed <= self.stale and tx >= old[0] and rx >= old[1]:
                        rate.update(state="measured", tx_bytes_per_second=(tx - old[0]) / elapsed,
                                    rx_bytes_per_second=(rx - old[1]) / elapsed, interval_seconds=elapsed)
                self._rates[(account, identity)] = rate
            return self._snapshot(now)

    def _snapshot(self, now: float) -> dict[tuple[str, str], dict]:
        if self._sampled is None or not math.isfinite(now - self._sampled):
            return {}
        if now - self._sampled > self.stale or now < self._sampled:
            return {key: unknown(state="stale", sampled_at=value["sampled_at"]) for key, value in self._rates.items()}
        return copy.deepcopy(self._rates)

    def cached(self) -> dict[tuple[str, str], dict]:
        with self._lock:
            return self._snapshot(self.clock())

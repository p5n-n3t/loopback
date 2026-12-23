"""A dashboard refresh and maintenance cycle share one bounded batch."""
from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

from helpers import RUNTIME  # noqa: F401
from topology import TopologyBuilder


class ConcurrentRefreshTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        ctx = SimpleNamespace(cfg_dir=Path(self.enterContext(tempfile.TemporaryDirectory())),
                              config=SimpleNamespace(data={}), scanner=SimpleNamespace(list_if_stale=Mock()))
        self.builder = TopologyBuilder(ctx)
        self.builder._edge_skeletons = lambda: [{"id": "clients->gateway"}]
        self.builder.history = Mock()
        self.builder.build = self.builder.state

    async def test_cancel_one_waiter_persists_one_sample_then_permits_a_new_batch(self):
        started, release = asyncio.Event(), asyncio.Event()
        async def local():
            started.set()
            await release.wait()
            return {"status": "healthy", "latency_ms": 1}

        self.builder._probe_local = AsyncMock(side_effect=local)
        callers = [asyncio.create_task(self.builder.refresh()) for _ in range(8)]
        await asyncio.wait_for(started.wait(), 4)
        callers[0].cancel()
        with self.assertRaises(asyncio.CancelledError):
            await callers[0]
        release.set()
        replies = await asyncio.wait_for(asyncio.gather(*callers[1:]), 4)
        self.assertTrue(all(r["clients->gateway"]["latency_ms"] == 1 for r in replies))
        self.builder.ctx.scanner.list_if_stale.assert_called_once_with()
        self.builder.history.record.assert_called_once()
        self.builder._probe_local.assert_awaited_once()
        self.assertFalse(self.builder._refresh_tasks)
        await self.builder.refresh()
        self.assertEqual(self.builder.history.record.call_count, 2)

    async def test_failure_is_shared_and_does_not_poison_future_refreshes(self):
        self.builder._refresh_once = AsyncMock(side_effect=[OSError("unavailable"), {"ok": True}])
        results = await asyncio.gather(self.builder.refresh(), self.builder.refresh(), return_exceptions=True)
        self.assertTrue(all(isinstance(x, OSError) for x in results))
        self.assertEqual(await self.builder.refresh(), {"ok": True})
        self.assertEqual(self.builder._refresh_once.await_count, 2)

"""Privacy, ownership and lifecycle tests for persistent operation traces."""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runtime"))
from traces import TraceStore


class TraceImportLimitsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="loopback-traces-import-")
        self.addCleanup(self.tmp.cleanup)
        self.store = TraceStore(Path(self.tmp.name))

    def insert_legacy_audit(self, rows):
        db = sqlite3.connect(self.store.path)
        try:
            db.execute("CREATE TABLE IF NOT EXISTS audit_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, "
                       "tool TEXT NOT NULL, status TEXT NOT NULL, duration_ms INTEGER NOT NULL DEFAULT 0, target TEXT, detail TEXT, "
                       "principal TEXT, principal_kind TEXT)")
            db.executemany("INSERT INTO audit_events(ts,tool,status,duration_ms,target,detail,principal,principal_kind) "
                           "VALUES(?,?,?,?,?,?,?,?)", rows)
            db.commit()
        finally:
            db.close()

    def test_gateway_attachment_not_prematurely_timed_out(self):
        owner = "owner:attach"
        tool = "ssh_execute"
        target = "host1"
        receipt = "a" * 32

        trace_id = self.store.attach_gateway(owner, tool, target, receipt)
        self.assertIsNotNone(trace_id)
        self.store.reconcile(now=time.time() + 1)
        trace = self.store.get(trace_id, owner)
        self.assertEqual(trace["state"], "gateway_observed")
        self.store.stage(receipt, "received", {"timeout_seconds": 100})
        self.store.reconcile(now=time.time() + 80)
        self.assertEqual(self.store.get(trace_id, owner)["state"], "received")

    def test_malformed_legacy_rows_are_skipped(self):
        malformed_rows = []
        base_ts = time.time()

        for i in range(550):
            if i % 3 == 0:
                detail = "not-a-json-object"
            elif i % 3 == 1:
                detail = json.dumps({"receipt_id": f"{i:032x}", "unknown_stage": True})
            else:
                detail = json.dumps([{"receipt_id": f"{i:032x}"}])

            malformed_rows.append((
                base_ts + i / 1000,
                "ssh_execute",
                "invalid_stage" if i % 3 == 1 else "completed",
                0,
                "target1",
                detail,
                "owner:malformed",
                "oauth"
            ))

        self.insert_legacy_audit(malformed_rows)
        count = self.store.backfill_ssh_receipts(None)
        self.assertEqual(count, 0)

    def test_backfill_imports_520_valid_legacy_rows_idempotent_and_append_one(self):
        receipts = [f"{i:032x}" for i in range(520)]
        base_ts = time.time()

        event_pairs = [(receipt, stage) for receipt in receipts
                       for stage in ("received", "ssh_dispatch_attempted", "completed")]
        legacy_rows = [(base_ts + n / 1000, "ssh_execute", stage, 123, "target1",
                        json.dumps({"receipt_id": receipt, "returncode": 0}),
                        "owner:batch", "oauth")
                       for n, (receipt, stage) in enumerate(event_pairs)]

        self.insert_legacy_audit(legacy_rows)

        count = self.store.backfill_ssh_receipts(None)
        self.assertEqual(count, 520)

        imported = self.store.recent(owner="owner:batch", limit=600)
        self.assertEqual(len(imported), 500)  # public display limit
        self.assertTrue(all(item["state"] == "completed" for item in imported))

        idempotent_count = self.store.backfill_ssh_receipts(None)
        self.assertEqual(idempotent_count, 0)

        new_receipt = "f" * 32
        new_rows = [(base_ts + 2000, "ssh_execute", stage, 50, "target1",
                     json.dumps({"receipt_id": new_receipt, "returncode": 0}),
                     "owner:batch", "oauth")
                    for stage in ("received", "ssh_dispatch_attempted", "completed")]
        self.insert_legacy_audit(new_rows)

        append_count = self.store.backfill_ssh_receipts(None)
        self.assertEqual(append_count, 1)

        final = self.store.recent(owner="owner:batch", limit=600)
        self.assertEqual(len(final), 500)
        with self.store._connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM operation_traces").fetchone()[0], 521)

    def test_no_cross_owner_update_on_legacy_collision(self):
        receipt = "c" * 32
        base_ts = time.time()

        owner1_rows = [(base_ts + n / 1000, "ssh_execute", stage, 0, "target1",
                        json.dumps({"receipt_id": receipt, "returncode": 0}),
                        "owner:one", "oauth")
                       for n, stage in enumerate(("received", "ssh_dispatch_attempted", "completed"))]
        self.insert_legacy_audit(owner1_rows)

        self.assertEqual(self.store.backfill_ssh_receipts(None), 1)

        owner2_rows = [(base_ts + 100 + n / 1000, "ssh_execute", stage, 0, "target2",
                        json.dumps({"receipt_id": receipt, "returncode": 1}),
                        "owner:two", "oauth")
                       for n, stage in enumerate(("received", "ssh_dispatch_attempted", "completed"))]
        self.insert_legacy_audit(owner2_rows)

        self.assertEqual(self.store.backfill_ssh_receipts(None), 0)

        trace1 = self.store.recent(owner="owner:one", limit=10)
        self.assertEqual(len(trace1), 1)
        self.assertEqual(trace1[0]["target"], "target1")
        self.assertEqual(trace1[0]["returncode"], 0)

        trace2 = self.store.recent(owner="owner:two", limit=10)
        self.assertEqual(len(trace2), 0)

    def test_no_cross_target_update_on_live_receipt(self):
        owner = "owner:target"
        receipt = "d" * 32

        attached1 = self.store.attach_gateway(owner, "ssh_execute", "target1", receipt)
        self.assertIsNotNone(attached1)

        self.store.stage(receipt, "received", {})
        self.store.stage(receipt, "completed", {"returncode": 0})

        trace1 = self.store.get(attached1, owner)
        self.assertEqual(trace1["target"], "target1")
        self.assertEqual(trace1["state"], "completed")

        attached2 = self.store.attach_gateway(owner, "ssh_execute", "target2", receipt)
        self.assertEqual(attached2, attached1)

        trace_check = self.store.get(attached1, owner)
        self.assertEqual(trace_check["target"], "target1")

    def test_safe_detail_rejects_free_text_in_error_type_and_required_scope(self):
        with self.subTest("invalid details"):
            safe1 = self.store._safe_detail({"error_type": "arbitrary free text message"})
            self.assertNotIn("error_type", safe1)

            safe2 = self.store._safe_detail({"error_type": "timeout"})
            self.assertEqual(safe2.get("error_type"), "timeout")

            safe3 = self.store._safe_detail({"required_scope": "user provided error string"})
            self.assertNotIn("required_scope", safe3)

            safe4 = self.store._safe_detail({"required_scope": "scope:valid"})
            self.assertEqual(safe4.get("required_scope"), "scope:valid")

    def test_safe_detail_handles_nonfinite_and_overflow_values(self):
        with self.subTest("invalid details"):
            safe1 = self.store._safe_detail({"returncode": float('inf')})
            self.assertNotIn("returncode", safe1)

            safe2 = self.store._safe_detail({"returncode": float('-inf')})
            self.assertNotIn("returncode", safe2)

            safe3 = self.store._safe_detail({"returncode": float('nan')})
            self.assertNotIn("returncode", safe3)

            safe4 = self.store._safe_detail({"duration_ms": 10**100})
            self.assertNotIn("duration_ms", safe4)

            safe5 = self.store._safe_detail({"http_status": -10**50})
            self.assertNotIn("http_status", safe5)

            safe6 = self.store._safe_detail({"returncode": 127, "duration_ms": 1000})
            self.assertEqual(safe6.get("returncode"), 127)
            self.assertEqual(safe6.get("duration_ms"), 1000)


if __name__ == "__main__":
    unittest.main()

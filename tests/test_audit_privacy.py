"""Audit records must be safe both on disk and when older data is returned."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from helpers import RUNTIME  # noqa: F401
from audit import AuditStore


class AuditPrivacyTests(unittest.TestCase):
    def setUp(self):
        self.directory = self.enterContext(tempfile.TemporaryDirectory())
        self.audit = AuditStore(Path(self.directory))

    def test_redacts_before_persistence_and_scrubs_legacy_rows(self):
        secret = "lbk_fixture_onlycredential"
        self.audit.record("read_file", "ok", detail={"nested": [{"password": "sentinel"}], "user_agent": secret},
                          target="https://user:sentinel@fixture.example", principal=f"token {secret}")
        with self.audit._connect() as db:
            row = dict(db.execute("SELECT * FROM audit_events").fetchone())
            db.execute("UPDATE audit_events SET detail=?, target=?", (json.dumps({"token": "sentinel"}), secret))
        for data in (row, self.audit.recent()):
            self.assertNotIn(secret, str(data))
            self.assertNotIn("sentinel", str(data))
            self.assertIn("[REDACTED]", str(data))

    def test_oversized_json_is_summarized_as_valid_bounded_data(self):
        self.audit.record("execute", "ok", detail={"message": "x" * 5000})
        with self.audit._connect() as db:
            payload = db.execute("SELECT detail FROM audit_events").fetchone()[0]
        self.assertLessEqual(len(payload.encode()), 4000)
        self.assertTrue(json.loads(payload)["truncated"])

    def test_invalid_limits_cannot_empty_audit(self):
        self.audit.record("execute", "ok")
        for cap in (0, -1):
            with self.assertRaises(ValueError):
                self.audit.prune(max_rows=cap)
        self.assertEqual(len(self.audit.recent()), 1)

    def test_max_rows_keeps_the_newest_entries_with_gaps(self):
        for i in range(6):
            self.audit.record("execute", "ok", detail={"index": i})
        with self.audit._connect() as db:
            db.execute("DELETE FROM audit_events WHERE id = 4")
        self.assertEqual(self.audit.prune(max_rows=3), 2)
        self.assertEqual([item["detail"]["index"] for item in self.audit.recent()], [5, 4, 2])
        self.assertEqual(self.audit.prune(max_rows=3), 0)

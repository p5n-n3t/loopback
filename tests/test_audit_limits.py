"""Audit limits and data safety tests for Loopback.

Tests verify that audit records maintain privacy, handle edge cases safely,
and prevent information leakage through size, format, or malformed data.
"""
from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from helpers import RUNTIME  # noqa: F401
from audit import AuditStore


class AuditLimitsTests(unittest.TestCase):
    """Test audit store limits, data safety, and privacy guarantees."""

    def setUp(self):
        self.directory = self.enterContext(tempfile.TemporaryDirectory())
        self.audit = AuditStore(Path(self.directory))

    def test_malformed_legacy_detail_json_arrays_handled_safely(self):
        """Verify malformed JSON in detail column does not crash recent() retrieval."""
        self.audit.record("execute", "ok", detail={"valid": "data"})
        # Valid legacy non-object JSON must also be handled safely.
        with self.audit._connect() as db:
            db.execute(
                "INSERT INTO audit_events(ts,tool,status,duration_ms,target,detail,principal,principal_kind) VALUES(?,?,?,?,?,?,?,?)",
                (
                    time.time(),
                    "malformed_tool",
                    "ok",
                    0,
                    None,
                    '[{"legacy": "array"}]',
                    None,
                    None,
                ),
            )
        # Should not raise; malformed detail becomes empty dict
        rows = self.audit.recent()
        self.assertEqual(len(rows), 2)
        malformed_row = [r for r in rows if r.get("tool") == "malformed_tool"][0]
        self.assertEqual(malformed_row["detail"], {}, "Malformed JSON should become empty dict")

    def test_malformed_metadata_inserted_via_sql_is_scrubbed(self):
        """Verify data inserted directly via SQL that bypasses redaction is scrubbed on retrieval."""
        secret = "lbk_unredacted_bypass"
        with self.audit._connect() as db:
            db.execute(
                "INSERT INTO audit_events(ts,tool,status,duration_ms,target,principal,principal_kind) VALUES(?,?,?,?,?,?,?)",
                (
                    time.time(),
                    "sql_bypass",
                    "ok",
                    100,
                    f"http://{secret}@example.com",
                    f"service:{secret}",
                    "system",
                ),
            )
        rows = self.audit.recent()
        bypass_row = [r for r in rows if r.get("tool") == "sql_bypass"][0]
        row_str = str(bypass_row)
        self.assertNotIn(secret, row_str, "Unredacted secret leaked from SQL-inserted row")
        self.assertIn("[REDACTED]", row_str, "Redaction not applied to SQL-inserted data")

    def test_oversized_tool_name_and_status_accepted_bounded(self):
        """Oversized structured names are bounded."""
        long_tool = "a" * 1000
        long_status = "b" * 500
        self.audit.record(long_tool, long_status, detail={"ok": True})
        rows = self.audit.recent()
        self.assertEqual(rows[0]["tool"], "unknown")
        self.assertEqual(rows[0]["status"], "unknown")

    def test_target_and_principal_kind_are_safe_names(self):
        """Verify target and principal_kind retain valid names, redact sensitive values."""
        self.audit.record(
            "api_call",
            "ok",
            target="https://user:lbk_secret@example.com/path",
            principal="user@domain.com",
            principal_kind="http_basic_auth",
        )
        rows = self.audit.recent()
        row = rows[0]
        self.assertIn("[REDACTED]", row.get("target", ""), "Secret not redacted in target")
        self.assertNotIn("lbk_secret", str(row), "Bearer canary secret leaked")
        self.assertEqual(row.get("principal_kind"), "http_basic_auth", "principal_kind overwritten")

    def test_top_tools_never_leak_secrets(self):
        """Verify stats() top_tools aggregation does not expose tool names as secrets."""
        fake_bearer = "bearer_lbk_fixture_canary123"
        for i in range(5):
            self.audit.record(fake_bearer, "ok")
        stats = self.audit.stats()
        top_tools = stats.get("top_tools", [])
        self.assertTrue(len(top_tools) > 0, "No top tools recorded")
        tool_names = [t.get("tool") for t in top_tools]
        self.assertNotIn("[REDACTED]", tool_names, "Tool name was redacted in stats")
        self.assertNotIn(fake_bearer, tool_names)
        with self.audit._connect() as db:
            db.execute("UPDATE audit_events SET tool=?, status=?, principal_kind=?", (fake_bearer, fake_bearer, fake_bearer))
        self.assertNotIn(fake_bearer, str(self.audit.stats()))
        self.assertNotIn(fake_bearer, str(self.audit.recent()))

    def test_size_bytes_handling_sidecars_when_present(self):
        """Verify size_bytes() correctly reports database file size with WAL sidecars."""
        self.audit.record("size_test", "ok", detail={"data": "x" * 100})
        size = self.audit.size_bytes()
        self.assertGreater(size, 0, "Database file size is zero")
        # Measure the main database and stable sidecars.
        db_path = self.audit.path
        self.assertTrue(db_path.exists(), "Main database file does not exist")
        footprint = sum(p.stat().st_size for p in (db_path, Path(str(db_path)+"-wal"), Path(str(db_path)+"-shm")) if p.exists())
        self.assertEqual(size, footprint)

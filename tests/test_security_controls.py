"""Tests for runtime/security_controls.py.

All tests use synthetic, disposable data in isolated temp directories.
No production state, live network, credentials or external services.
"""
from __future__ import annotations

import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runtime"))

from security_controls import VALID_SCOPES, Control, ControlDenied, SecurityControls


def _controls() -> SecurityControls:
    td = tempfile.mkdtemp(prefix="lb-sc-test-")
    return SecurityControls(td)


class TestPause(unittest.TestCase):
    def test_returns_control_id(self):
        sc = _controls()
        cid = sc.pause("grant", "fam-1", "testing")
        self.assertTrue(cid.startswith("sc_"))

    def test_idempotency_key_is_stable(self):
        sc = _controls()
        cid1 = sc.pause("grant", "fam-1", "testing", idempotency_key="idem-1")
        cid2 = sc.pause("grant", "fam-1", "testing", idempotency_key="idem-1")
        self.assertEqual(cid1, cid2)
        # Only one row in the DB (INSERT OR IGNORE).
        self.assertEqual(len(sc.list_controls()), 1)

    def test_invalid_scope_raises(self):
        sc = _controls()
        with self.assertRaises(ValueError):
            sc.pause("unknown_scope", "ref", "reason")

    def test_past_expires_at_raises(self):
        sc = _controls()
        with self.assertRaises(ValueError):
            sc.pause("grant", "fam-1", "reason", expires_at=time.time() - 1)

    def test_empty_ref_raises(self):
        sc = _controls()
        with self.assertRaises(ValueError):
            sc.pause("grant", "", "reason")

    def test_empty_reason_raises(self):
        sc = _controls()
        with self.assertRaises(ValueError):
            sc.pause("grant", "ref", "")

    def test_all_valid_scopes_accepted(self):
        sc = _controls()
        for scope in VALID_SCOPES:
            ref = "*" if scope == "gateway" else "some-ref"
            cid = sc.pause(scope, ref, "test")
            self.assertIsNotNone(cid)

    def test_api_token_scope_accepted(self):
        sc = _controls()
        self.assertIn("api_token", VALID_SCOPES)
        cid = sc.pause("api_token", "tok123", "suspicious activity")
        self.assertTrue(cid.startswith("sc_"))


class TestResume(unittest.TestCase):
    def test_resume_returns_true_once(self):
        sc = _controls()
        cid = sc.pause("grant", "fam-1", "test")
        self.assertTrue(sc.resume(cid))
        self.assertFalse(sc.resume(cid))  # already lifted

    def test_resume_unknown_returns_false(self):
        sc = _controls()
        self.assertFalse(sc.resume("sc_nonexistent"))

    def test_resumed_control_no_longer_active(self):
        sc = _controls()
        cid = sc.pause("grant", "fam-1", "test")
        sc.resume(cid)
        self.assertEqual(sc.active("grant", "fam-1"), [])


class TestActive(unittest.TestCase):
    def test_active_returns_matching_control(self):
        sc = _controls()
        sc.pause("grant", "fam-1", "investigating")
        result = sc.active("grant", "fam-1")
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], Control)
        self.assertEqual(result[0].scope, "grant")
        self.assertEqual(result[0].ref, "fam-1")

    def test_active_does_not_cross_scopes(self):
        sc = _controls()
        sc.pause("grant", "shared-ref", "g-pause")
        # Same ref but different scope must not match.
        self.assertEqual(sc.active("tool", "shared-ref"), [])

    def test_active_does_not_cross_refs(self):
        sc = _controls()
        sc.pause("grant", "fam-1", "pause-1")
        self.assertEqual(sc.active("grant", "fam-2"), [])

    def test_expired_control_not_active(self):
        sc = _controls()
        # expires_at must be in the future at creation time, so we
        # create it and then manipulate our clock query by directly
        # checking is_active with a far-future now.
        cid = sc.pause("grant", "fam-1", "short-lived",
                        expires_at=time.time() + 1)
        ctrl = sc.get(cid)
        self.assertIsNotNone(ctrl)
        # Expired in the future relative to our synthetic clock.
        self.assertTrue(ctrl.is_active(time.time()))
        # Expired after the expiry timestamp.
        self.assertFalse(ctrl.is_active(time.time() + 10))

    def test_multiple_active_controls_cumulative(self):
        sc = _controls()
        sc.pause("grant", "fam-1", "reason-a")
        sc.pause("grant", "fam-1", "reason-b")
        result = sc.active("grant", "fam-1")
        self.assertEqual(len(result), 2)


class TestListControls(unittest.TestCase):
    def test_list_active_only_by_default(self):
        sc = _controls()
        cid1 = sc.pause("grant", "fam-1", "active")
        cid2 = sc.pause("tool", "execute", "also-active")
        sc.resume(cid1)
        controls = sc.list_controls()
        ids = {c["control_id"] for c in controls}
        self.assertNotIn(cid1, ids)
        self.assertIn(cid2, ids)

    def test_list_include_inactive(self):
        sc = _controls()
        cid = sc.pause("grant", "fam-1", "test")
        sc.resume(cid)
        controls = sc.list_controls(include_inactive=True)
        ids = {c["control_id"] for c in controls}
        self.assertIn(cid, ids)

    def test_as_dict_has_expected_keys(self):
        sc = _controls()
        sc.pause("gateway", "*", "emergency stop")
        rows = sc.list_controls()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        for key in ("control_id", "scope", "ref", "reason", "created_at", "expires_at",
                    "resumed_at", "created_by", "active"):
            self.assertIn(key, row)
        self.assertTrue(row["active"])


class TestCheckMethods(unittest.TestCase):
    def test_check_grant_raises_when_paused(self):
        sc = _controls()
        sc.pause("grant", "fam-9", "investigation")
        with self.assertRaises(ControlDenied) as ctx:
            sc.check_grant("fam-9")
        self.assertEqual(str(ctx.exception), "grant_paused")
        self.assertTrue(ctx.exception.control_id.startswith("sc_"))

    def test_check_grant_no_free_text_in_message(self):
        sc = _controls()
        sc.pause("grant", "fam-9", "OWNER PRIVATE REASON")
        with self.assertRaises(ControlDenied) as ctx:
            sc.check_grant("fam-9")
        # Owner reason must NOT appear in the exception message.
        self.assertNotIn("OWNER PRIVATE REASON", str(ctx.exception))

    def test_check_grant_passes_when_not_paused(self):
        sc = _controls()
        sc.check_grant("fam-other")  # should not raise

    def test_check_grant_passes_after_resume(self):
        sc = _controls()
        cid = sc.pause("grant", "fam-9", "investigation")
        sc.resume(cid)
        sc.check_grant("fam-9")  # should not raise

    def test_check_api_token_raises_when_paused(self):
        sc = _controls()
        sc.pause("api_token", "tok-abc", "leaked")
        with self.assertRaises(ControlDenied) as ctx:
            sc.check_api_token("tok-abc")
        self.assertEqual(str(ctx.exception), "api_token_paused")
        self.assertNotIn("leaked", str(ctx.exception))

    def test_check_api_token_passes_for_different_id(self):
        sc = _controls()
        sc.pause("api_token", "tok-abc", "leaked")
        sc.check_api_token("tok-xyz")  # different token, should not raise

    def test_check_api_token_passes_after_resume(self):
        sc = _controls()
        cid = sc.pause("api_token", "tok-abc", "leaked")
        sc.resume(cid)
        sc.check_api_token("tok-abc")  # should not raise

    def test_check_tool_raises_when_paused(self):
        sc = _controls()
        sc.pause("tool", "execute", "maint")
        with self.assertRaises(ControlDenied) as ctx:
            sc.check_tool("execute")
        self.assertEqual(str(ctx.exception), "tool_paused")

    def test_check_tool_does_not_affect_other_tools(self):
        sc = _controls()
        sc.pause("tool", "execute", "maint")
        sc.check_tool("read_file")  # should not raise

    def test_check_target_raises_when_paused(self):
        sc = _controls()
        sc.pause("target", "node-1", "unreachable")
        with self.assertRaises(ControlDenied) as ctx:
            sc.check_target("node-1")
        self.assertEqual(str(ctx.exception), "target_paused")

    def test_check_gateway_raises_when_paused(self):
        sc = _controls()
        sc.pause("gateway", "*", "emergency")
        with self.assertRaises(ControlDenied) as ctx:
            sc.check_gateway()
        self.assertEqual(str(ctx.exception), "gateway_paused")

    def test_check_gateway_ignores_other_scopes(self):
        sc = _controls()
        sc.pause("grant", "fam-1", "other pause")
        sc.check_gateway()  # gateway not paused, should not raise


class TestCheckAll(unittest.TestCase):
    """check_all exercises the cumulative gateway→grant/api_token→tool→target order."""

    def test_no_controls_passes(self):
        sc = _controls()
        sc.check_all("read_file", family_id="fam-1", target="node-1")

    def test_gateway_blocks_first(self):
        sc = _controls()
        sc.pause("gateway", "*", "emergency")
        sc.pause("grant", "fam-1", "also paused")
        with self.assertRaises(ControlDenied) as ctx:
            sc.check_all("execute", family_id="fam-1")
        self.assertEqual(str(ctx.exception), "gateway_paused")

    def test_grant_blocks_when_gateway_clear(self):
        sc = _controls()
        sc.pause("grant", "fam-2", "suspicious activity")
        with self.assertRaises(ControlDenied) as ctx:
            sc.check_all("execute", family_id="fam-2")
        self.assertEqual(str(ctx.exception), "grant_paused")

    def test_unaffected_grant_proceeds(self):
        sc = _controls()
        sc.pause("grant", "fam-2", "paused")
        sc.check_all("execute", family_id="fam-3")  # different family, no block

    def test_api_token_blocks_when_paused(self):
        sc = _controls()
        sc.pause("api_token", "tok-99", "compromised")
        with self.assertRaises(ControlDenied) as ctx:
            sc.check_all("execute", api_token_id="tok-99")
        self.assertEqual(str(ctx.exception), "api_token_paused")

    def test_api_token_does_not_block_other_tokens(self):
        sc = _controls()
        sc.pause("api_token", "tok-99", "compromised")
        sc.check_all("execute", api_token_id="tok-other")  # different token, no block

    def test_api_token_no_free_text_in_denial(self):
        sc = _controls()
        sc.pause("api_token", "tok-77", "PRIVATE REASON")
        with self.assertRaises(ControlDenied) as ctx:
            sc.check_all("execute", api_token_id="tok-77")
        self.assertNotIn("PRIVATE REASON", str(ctx.exception))

    def test_oauth_family_and_api_token_independent(self):
        sc = _controls()
        sc.pause("grant", "fam-A", "paused")
        # API token from a different principal not blocked by OAuth grant pause.
        sc.check_all("read_file", api_token_id="tok-B", family_id=None)

    def test_tool_blocks_regardless_of_grant(self):
        sc = _controls()
        sc.pause("tool", "execute", "maint")
        with self.assertRaises(ControlDenied) as ctx:
            sc.check_all("execute", family_id="fam-ok")
        self.assertEqual(str(ctx.exception), "tool_paused")

    def test_local_target_checked(self):
        sc = _controls()
        sc.pause("target", "local", "would-block-remote")
        with self.assertRaises(ControlDenied) as ctx:
            sc.check_all("execute", family_id=None, target="local")
        self.assertEqual(str(ctx.exception), "target_paused")

    def test_remote_target_checked(self):
        sc = _controls()
        sc.pause("target", "node-remote", "unreachable")
        with self.assertRaises(ControlDenied) as ctx:
            sc.check_all("ssh_execute", family_id=None, target="node-remote")
        self.assertEqual(str(ctx.exception), "target_paused")

    def test_no_family_id_skips_grant_check(self):
        sc = _controls()
        sc.pause("grant", "fam-1", "paused")
        sc.check_all("read_file", family_id=None)  # no grant to check

    def test_no_api_token_id_skips_api_token_check(self):
        sc = _controls()
        sc.pause("api_token", "tok-1", "paused")
        sc.check_all("read_file", api_token_id=None)  # no token to check

    def test_lift_grant_then_proceed(self):
        sc = _controls()
        cid = sc.pause("grant", "fam-5", "initial pause")
        with self.assertRaises(ControlDenied):
            sc.check_all("read_file", family_id="fam-5")
        sc.resume(cid)
        sc.check_all("read_file", family_id="fam-5")  # should pass now

    def test_lift_api_token_then_proceed(self):
        sc = _controls()
        cid = sc.pause("api_token", "tok-5", "initial pause")
        with self.assertRaises(ControlDenied):
            sc.check_all("read_file", api_token_id="tok-5")
        sc.resume(cid)
        sc.check_all("read_file", api_token_id="tok-5")  # should pass now

    def test_cumulative_grant_then_tool(self):
        sc = _controls()
        cid_grant = sc.pause("grant", "fam-6", "grant pause")
        cid_tool = sc.pause("tool", "execute", "tool pause")
        # gateway→grant order: grant blocks first (before tool check).
        with self.assertRaises(ControlDenied) as ctx:
            sc.check_all("execute", family_id="fam-6")
        self.assertEqual(str(ctx.exception), "grant_paused")
        sc.resume(cid_grant)
        # grant clear, tool still blocks.
        with self.assertRaises(ControlDenied) as ctx:
            sc.check_all("execute", family_id="fam-6")
        self.assertEqual(str(ctx.exception), "tool_paused")
        sc.resume(cid_tool)
        sc.check_all("execute", family_id="fam-6")  # all clear

    def test_cumulative_api_token_then_tool(self):
        sc = _controls()
        cid_tok = sc.pause("api_token", "tok-6", "token pause")
        cid_tool = sc.pause("tool", "execute", "tool pause")
        with self.assertRaises(ControlDenied) as ctx:
            sc.check_all("execute", api_token_id="tok-6")
        self.assertEqual(str(ctx.exception), "api_token_paused")
        sc.resume(cid_tok)
        with self.assertRaises(ControlDenied) as ctx:
            sc.check_all("execute", api_token_id="tok-6")
        self.assertEqual(str(ctx.exception), "tool_paused")
        sc.resume(cid_tool)
        sc.check_all("execute", api_token_id="tok-6")  # all clear


class TestPrune(unittest.TestCase):
    def test_prune_removes_nothing_when_nothing_old(self):
        sc = _controls()
        sc.pause("grant", "fam-1", "recent")
        count = sc.prune()
        self.assertEqual(count, 0)
        self.assertEqual(len(sc.list_controls()), 1)

    def test_get_returns_none_for_missing(self):
        sc = _controls()
        self.assertIsNone(sc.get("sc_does_not_exist"))

    def test_get_returns_control(self):
        sc = _controls()
        cid = sc.pause("tool", "execute", "maintenance")
        ctrl = sc.get(cid)
        self.assertIsNotNone(ctrl)
        self.assertEqual(ctrl.scope, "tool")
        self.assertEqual(ctrl.ref, "execute")


class TestPersistence(unittest.TestCase):
    def test_control_survives_new_instance(self):
        td = tempfile.mkdtemp(prefix="lb-sc-persist-")
        sc1 = SecurityControls(td)
        cid = sc1.pause("grant", "fam-persist", "must survive")
        # New instance reads same DB.
        sc2 = SecurityControls(td)
        controls = sc2.active("grant", "fam-persist")
        self.assertEqual(len(controls), 1)
        self.assertEqual(controls[0].control_id, cid)

    def test_resumed_control_persists_as_inactive(self):
        td = tempfile.mkdtemp(prefix="lb-sc-persist-")
        sc1 = SecurityControls(td)
        cid = sc1.pause("grant", "fam-persist", "test")
        sc1.resume(cid)
        sc2 = SecurityControls(td)
        self.assertEqual(sc2.active("grant", "fam-persist"), [])
        # Visible with include_inactive.
        rows = sc2.list_controls(include_inactive=True)
        self.assertTrue(any(r["control_id"] == cid for r in rows))


if __name__ == "__main__":
    unittest.main()

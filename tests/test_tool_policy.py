"""Tool policy persistence: authoritative server-side merge, bulk controls, tools/list visibility and tools/call refusal.

Regression for the confirmed defect where sequential checkbox changes discarded earlier denials
(the UI cached the PUT envelope as the policy object and the second write lost the first).
"""
from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from helpers import fresh_config_dir, load_server, rpc

from starlette.testclient import TestClient


class ToolPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = fresh_config_dir()
        cls.server = load_server()
        cls.client_cm = TestClient(cls.server.app, base_url="http://127.0.0.1:2026")
        cls.c = cls.client_cm.__enter__()
        cls.c.post("/admin/login", data={"credential": cls.server.AUTH.machine_token})
        cls.csrf = {"X-Loopback-CSRF": cls.c.get("/api/admin/session").json()["csrf"]}
        value, _ = cls.server.AUTH.create_api_token("tests", ["loopback:read", "loopback:exec"], ttl_seconds=3600, created_by="tests")
        cls.h = {"Authorization": "Bearer " + value}

    @classmethod
    def tearDownClass(cls):
        cls.client_cm.__exit__(None, None, None)

    def setUp(self):
        self.c.put("/api/admin/policy", json={
            "profile": "restricted", "allowed_tools": ["*"], "denied_tools": [],
            "allow_browser": False, "allow_desktop": False,
        }, headers=self.csrf)

    def usable(self) -> list[str]:
        """Tools that policy alone controls (browser/desktop tools stay gated by their category switch)."""
        return sorted(n for n, on in self.tools().items() if on)

    def tools(self) -> dict[str, bool]:
        return {t["name"]: t["enabled"] for t in self.c.get("/api/admin/tools").json()}

    def change(self, body):
        r = self.c.post("/api/admin/policy/tools", json=body, headers=self.csrf)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def policy(self):
        return self.c.get("/api/admin/policy").json()

    def listed(self) -> set[str]:
        r = rpc(self.c, self.h, "tools/list")
        self.assertEqual(r.status_code, 200, r.text)
        return {t["name"] for t in r.json()["result"]["tools"]}

    def test_sequential_disables_keep_earlier_denials(self):
        names = self.usable()[:3]
        self.change({"changes": {names[0]: False}})
        self.change({"changes": {names[1]: False}})
        res = self.change({"changes": {names[2]: False}})
        self.assertEqual(sorted(self.policy()["denied_tools"]), names)
        self.assertEqual(self.policy()["allowed_tools"], ["*"])
        enabled = {t["name"]: t["enabled"] for t in res["tools"]}
        self.assertFalse(any(enabled[n] for n in names))
        # Re-enabling the middle one leaves the other two denied.
        self.change({"changes": {names[1]: True}})
        self.assertEqual(sorted(self.policy()["denied_tools"]), [names[0], names[2]])

    def test_response_carries_policy_and_catalog(self):
        name = self.usable()[0]
        res = self.change({"changes": {name: False}})
        self.assertIn("policy", res)
        self.assertIn("denied_tools", res["policy"])
        self.assertIn("tools", res)
        self.assertIn("warnings", res)

    def test_deselect_all_writes_explicit_deny_all_and_hides_everything(self):
        self.change({"all": False})
        self.assertEqual(self.policy()["denied_tools"], ["*"])
        self.assertFalse(any(self.tools().values()))
        self.assertEqual(self.listed(), set())
        r = rpc(self.c, self.h, "tools/call", {"name": "machine_info", "arguments": {}})
        self.assertEqual(r.status_code, 200)
        self.assertIn("denied by policy", r.json()["error"]["message"])

    def test_enable_one_after_deny_all_expands_marker(self):
        self.change({"all": False})
        self.change({"changes": {"machine_info": True}})
        pol = self.policy()
        self.assertNotIn("*", pol["denied_tools"])
        self.assertNotIn("machine_info", pol["denied_tools"])
        self.assertTrue(self.tools()["machine_info"])
        self.assertEqual(sum(self.tools().values()), 1)
        self.assertIn("machine_info", self.listed())
        r = rpc(self.c, self.h, "tools/call", {"name": "machine_info", "arguments": {}})
        self.assertNotIn("error", r.json(), r.text)

    def test_select_all_restores_wildcard(self):
        self.change({"all": False})
        self.change({"all": True})
        self.assertEqual(self.policy()["denied_tools"], [])
        self.assertEqual(self.policy()["allowed_tools"], ["*"])
        self.assertTrue(all(t for n, t in self.tools().items() if n not in self.server.TOOL_META or self.server.TOOL_META[n]["category"] not in ("browser", "desktop")))

    def test_filtered_bulk_only_touches_named_tools(self):
        names = self.usable()
        subset = names[:2]
        self.change({"all": False, "names": subset})
        self.assertEqual(sorted(self.policy()["denied_tools"]), subset)
        self.assertTrue(self.tools()[names[3]])
        # Disabling the remaining usable tools by name denies exactly those names; category-gated tools
        # (browser/desktop) were never named, so the explicit deny-all marker is reserved for "all".
        self.change({"all": False, "names": names[2:]})
        self.assertEqual(sorted(self.policy()["denied_tools"]), names)
        self.assertEqual(self.listed(), set())

    def test_explicit_allow_list_is_preserved(self):
        names = self.usable()
        keep = names[:2]
        self.c.put("/api/admin/policy", json={"allowed_tools": keep, "denied_tools": []}, headers=self.csrf)
        self.change({"changes": {names[2]: True}})
        self.assertEqual(sorted(self.policy()["allowed_tools"]), sorted(keep + [names[2]]))
        self.change({"changes": {keep[0]: False}})
        pol = self.policy()
        self.assertNotIn(keep[0], pol["allowed_tools"])
        self.assertIn(keep[0], pol["denied_tools"])

    def test_unknown_or_malformed_requests_are_rejected(self):
        r = self.c.post("/api/admin/policy/tools", json={"changes": {"no_such_tool": True}}, headers=self.csrf)
        self.assertEqual(r.status_code, 400)
        self.assertIn("no_such_tool", r.text)
        r = self.c.post("/api/admin/policy/tools", json={"changes": {"machine_info": "yes"}}, headers=self.csrf)
        self.assertEqual(r.status_code, 400)
        r = self.c.post("/api/admin/policy/tools", json={}, headers=self.csrf)
        self.assertEqual(r.status_code, 400)
        r = self.c.post("/api/admin/policy/tools", json={"changes": {"machine_info": False}})
        self.assertEqual(r.status_code, 403)  # CSRF

    def test_policy_survives_reload_from_disk(self):
        names = self.usable()[:2]
        self.change({"changes": {names[0]: False, names[1]: False}})
        on_disk = json.loads((Path(self.cfg) / "policy.json").read_text())
        self.assertEqual(sorted(on_disk["denied_tools"]), names)
        self.assertEqual(on_disk["allowed_tools"], ["*"])

    def test_catalog_and_list_distinguish_policy_from_dependencies(self):
        baseline = self.listed()
        before = {t["name"]: t for t in self.c.get("/api/admin/tools").json()}
        self.assertEqual({t["name"] for t in before.values() if t["advertised"]}, baseline)
        optional = {t["name"] for t in before.values()
                    if t["category"] in {"browser", "desktop"} and not t["name"].endswith("_status")}
        self.assertEqual(set(before) - baseline, optional)
        self.assertIn("browser_status", baseline)
        self.assertIn("desktop_status", baseline)
        self.assertTrue(before["browser_open"]["configured"])
        self.assertFalse(before["browser_open"]["advertised"])

        response = self.c.put("/api/admin/policy", json={"allow_browser": True, "allow_desktop": True}, headers=self.csrf)
        self.assertEqual(response.status_code, 200, response.text)
        with patch.object(self.server.CTX.browser, "_which", return_value=None), \
                patch.object(self.server.CTX.desktop, "status", side_effect=AssertionError("catalog probed desktop")):
            after = {t["name"]: t for t in self.c.get("/api/admin/tools").json()}
        self.assertEqual(self.listed(), set(before))
        self.assertTrue(after["browser_open"]["registered"])
        self.assertTrue(after["browser_open"]["advertised"])
        self.assertEqual(after["browser_open"]["readiness"], "unavailable")
        self.assertEqual(after["browser_open"]["client_authorization"], "unknown")
        self.assertEqual(after["browser_open"]["verification"], "unknown")
        narrowed = self.change({"changes": {"browser_open": False}})["tools"]
        self.assertEqual({t["name"] for t in narrowed if t["advertised"]}, self.listed())
        self.assertNotIn("browser_open", self.listed())

    def test_profile_blocks_execution_without_hiding_configured_tools(self):
        res = self.c.put("/api/admin/policy", json={"profile": "read-only", "allow_browser": True}, headers=self.csrf)
        self.assertEqual(res.status_code, 200, res.text)
        catalog = {t["name"]: t for t in self.c.get("/api/admin/tools").json()}
        listing = self.listed()
        for name in ("browser_open", "process_kill", "write_file", "docx_replace_text"):
            with self.subTest(name=name):
                self.assertIn(name, listing)
                self.assertTrue(catalog[name]["advertised"])
                self.assertEqual(catalog[name]["readiness"], "blocked")
                self.assertEqual(catalog[name]["policy_profile"], "read-only")

    def test_tools_list_audit_observes_names_without_inferring_client_permissions(self):
        names = self.listed()
        value, _ = self.server.AUTH.create_api_token("read only", ["loopback:read"], ttl_seconds=3600, created_by="tests")
        res = rpc(self.c, {"Authorization": "Bearer " + value}, "tools/list")
        self.assertEqual(res.status_code, 200, res.text)
        self.assertEqual({t["name"] for t in res.json()["result"]["tools"]}, names)
        entry = next(event for event in self.server.AUDIT.recent() if event["tool"] == "tools/list")
        self.assertEqual(entry["detail"]["registered_count"], len(self.tools()))
        self.assertEqual(entry["detail"]["advertised_count"], len(names))
        fingerprint = hashlib.sha256("\n".join(sorted(names)).encode()).hexdigest()
        self.assertEqual(entry["detail"]["tool_names_sha256"], fingerprint)

    def test_browser_tools_warn_when_category_gate_is_off(self):
        browser = [t["name"] for t in self.c.get("/api/admin/tools").json() if t["category"] == "browser" and t["name"] != "browser_status"]
        if not browser:
            self.skipTest("no browser tools registered")
        res = self.change({"changes": {browser[0]: True}})
        self.assertTrue(any(browser[0] in w for w in res["warnings"]))
        self.assertFalse(self.tools()[browser[0]])


if __name__ == "__main__":
    unittest.main()

"""Independent disposable HTTP proof of cumulative admission controls."""
import unittest
from unittest.mock import patch
from starlette.testclient import TestClient
from helpers import fresh_config_dir, load_server, call_tool


class SecurityIntegration(unittest.TestCase):
    def test_owner_pause_and_restore_two_independent_tokens(self):
        fresh_config_dir()
        server = load_server()
        with TestClient(server.app, base_url="http://127.0.0.1:2026") as client:
            token_a, ref_a = server.AUTH.create_api_token("fixture A", ["loopback:read"], ttl_seconds=60, created_by="test")
            token_b, ref_b = server.AUTH.create_api_token("fixture B", ["loopback:read"], ttl_seconds=60, created_by="test")
            def call(token):
                return call_tool(client, {"Authorization": "Bearer " + token}, "list_dir", {"path": "~"})
            def allowed(token):
                response = call(token)
                self.assertEqual(response.status_code, 200)
                self.assertNotIn("error", response.json(), response.text)
            def denied(token):
                response = call(token)
                self.assertEqual(response.json()["error"]["code"], -32001)
            allowed(token_a)
            allowed(token_b)
            self.assertEqual(client.get("/api/admin/security/controls").status_code, 401)
            self.assertEqual(client.post("/admin/login", data={"credential": server.AUTH.machine_token}, follow_redirects=False).status_code, 303)
            headers = {"X-Loopback-CSRF": client.get("/api/admin/session").json()["csrf"]}
            self.assertEqual(client.post("/api/admin/security/pause", json={"scope":"api_token","ref":ref_a["id"],"reason":"fixture"}).status_code,403)
            def pause(scope, ref):
                result = client.post("/api/admin/security/pause", headers=headers, json={"scope":scope,"ref":ref,"reason":"fixture"})
                self.assertEqual(result.status_code, 201, result.text)
                return result.json()["control_id"]
            def resume(cid):
                result = client.post("/api/admin/security/resume", headers=headers, json={"control_id":cid})
                self.assertEqual(result.status_code, 200, result.text)
            first = pause("api_token", ref_a["id"])
            denied(token_a)
            allowed(token_b)
            outer = pause("gateway", "")
            denied(token_a)
            denied(token_b)
            resume(first)
            denied(token_a)
            denied(token_b)
            resume(outer)
            allowed(token_a)
            allowed(token_b)
            self.assertEqual(client.get("/api/admin/security/controls").json()["controls"], [])
            events = client.get("/api/admin/security/events").json()
            self.assertTrue(events["gaps"])
            matching = [event for event in events["events"] if event["control_ref"] == first]
            self.assertTrue(any(event["decision"] == "deny" for event in matching))
            self.assertTrue(all(event["principal_ref"] is None for event in matching))
            value = client.get("/api/admin/security/value").json()
            self.assertFalse(value["comparison_ready"])
            self.assertGreater(value["observed_audit_records"], 0)
            import_path = "/api/admin/security/value/import"
            records = [
                {"type":"attempt","attempt_id":"fixture-a","receipt_id":"fixture-r","task_id":"fixture-t",
                 "arm":"cli","task_type":"reconcile","billing":"known_incremental","charge":"2","currency":"USD","provenance":"receipt"},
                {"type":"job","task_id":"fixture-t","arm":"cli","accepted":True,"inclusion_reason":"verified","task_type":"reconcile"},
            ]
            self.assertEqual(client.post(import_path, json={"records":records}).status_code,403)
            imported = client.post(import_path, headers=headers, json={"records":records})
            self.assertEqual(imported.status_code,200,imported.text)
            self.assertEqual(imported.json()["inserted"],2)
            self.assertEqual(client.post(import_path, headers=headers, json={"records":records}).json()["skipped"],2)
            value = client.get("/api/admin/security/value").json()
            self.assertEqual(value["display_arms"][0]["direct_cost"],2)
            self.assertFalse(value["comparison_ready"])
            bad = {**records[1],"task_id":"malformed","accepted":"false"}
            self.assertEqual(client.post(import_path,headers=headers,json={"records":[bad]}).status_code,400)
            self.assertEqual(client.post(import_path,headers=headers,content=b" "*524289).status_code,413)
            advisory = client.get("/api/admin/security/advisories").json()
            self.assertEqual(advisory["coverage"], "unknown")
            self.assertFalse(advisory["authenticated_source"])
            self.assertFalse(advisory["auto_refresh"])
            path = "/api/admin/security/advisories/refresh"
            request = {"packages":[{"name":"fixture-package","ecosystem":"PyPI"}]}
            self.assertEqual(client.post(path, headers=headers, json=request).status_code,400)
            request["consent"] = True
            from security_advisories import OsvRefreshResult
            response = OsvRefreshResult(ok=True, packages_queried=1, advisories_found=0,
                                        package_advisories=(), errors=(), source_label="fixture",
                                        issued_at="2026-12-23T00:00:00Z", coverage="full")
            with patch("admin_api.OsvRefresher.refresh", return_value=response) as refresh:
                self.assertEqual(client.post(path, json=request).status_code,403)
                result = client.post(path, headers=headers, json=request)
                self.assertEqual(result.status_code,200,result.text)
                self.assertEqual(result.json()["coverage"],"full")
                refresh.assert_called_once()
            self.assertEqual(client.get("/api/admin/security/learning").json()["state"], "disabled")
            path = "/api/admin/security/learning"
            for action, expected in [("enable", True), ("freeze", True), ("reset", True), ("disable", False)]:
                response = client.post(path, headers=headers, json={"action":action})
                self.assertEqual(response.status_code, 200, response.text)
                self.assertIs(response.json()["enabled"], expected)
                self.assertFalse(response.json()["automatic_enforcement"])
            self.assertTrue(client.get("/api/admin/security/resources").json()["admission_enabled"])
            from security_limits import AdmissionResult
            from jobs import QuotaExceeded
            with patch.object(server, "admit", return_value=AdmissionResult(False, "fixture pressure")):
                with self.assertRaises(QuotaExceeded):
                    server._check_resource_admission("job", server.CTX.cfg_dir)
                with self.assertRaises(QuotaExceeded):
                    server._check_resource_admission("terminal", server.CTX.cfg_dir)
            previous = server.CTX.config.data["max_mcp_request_bytes"]
            try:
                server.CTX.config.save({"max_mcp_request_bytes": 200})
                oversized = client.post("/mcp", headers={"Authorization": "Bearer " + token_a,
                    "Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
                    content=b" " * 201)
                self.assertEqual(oversized.status_code, 413, oversized.text)
            finally:
                server.CTX.config.save({"max_mcp_request_bytes": previous})

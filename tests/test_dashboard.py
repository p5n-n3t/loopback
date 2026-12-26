from __future__ import annotations

import unittest

from helpers import fresh_config_dir, load_server

from starlette.testclient import TestClient


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = fresh_config_dir()
        cls.server = load_server()
        cls.client_cm = TestClient(cls.server.app, base_url="http://127.0.0.1:2026")
        cls.c = cls.client_cm.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client_cm.__exit__(None, None, None)

    def setUp(self):
        self.c.cookies.clear()

    def test_isolation_loss_requires_confirmation_and_cannot_be_restored_silently(self):
        self.c.post("/admin/login", data={"credential": self.server.AUTH.machine_token})
        headers = {"X-Loopback-CSRF": self.c.get("/api/admin/session").json()["csrf"]}
        url = "/api/admin/config"
        before = self.c.get(url).json()["sandbox"]
        for patch in ({"backend": "none"}, {"require_enforcement": False}, {"acknowledge_unenforced": True},
                      {"require_enforcement": 0}, []):
            self.assertEqual(self.c.put(url, headers=headers, json={"sandbox": patch}).status_code, 400)
        self.assertEqual(self.c.get(url).json()["sandbox"], before)
        disabled = {"backend": "none", "require_enforcement": False, "acknowledge_unenforced": True}
        result = self.c.put(url, headers=headers, json={"sandbox": disabled, "confirm_isolation_loss": True})
        self.assertEqual(result.status_code, 200)
        self.assertNotIn("confirm_isolation_loss", self.server.CTX.config.data)
        self.assertFalse(self.server.CTX.sandbox.enforced())
        self.assertEqual(self.c.put(url, headers=headers, json={"sandbox": before}).status_code, 200)
        self.assertEqual(self.c.post(url + "/rollback", headers=headers, json={}).status_code, 400)
        self.assertEqual(self.c.get(url).json()["sandbox"], before)

    def test_shell_requires_session(self):
        r = self.c.get("/admin", follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertTrue(r.headers["location"].startswith("/admin/login"))

    def test_shell_has_csp_and_no_inline_script(self):
        self.c.post("/admin/login", data={"credential": self.server.AUTH.machine_token})
        r = self.c.get("/admin")
        self.assertEqual(r.status_code, 200)
        csp = r.headers.get("content-security-policy", "")
        self.assertIn("script-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertEqual(r.headers.get("cache-control"), "no-store")
        self.assertNotIn("<script>", r.text)
        self.assertNotIn("onclick=", r.text)
        self.assertNotIn(self.server.AUTH.machine_token, r.text)
        for needle in ("Connections", "Tools", "Security", "System isolation", "Accessible folders", "Activity", "Settings"):
            self.assertIn(needle, r.text)
        self.c.get("/admin/logout")

    def test_static_assets_cached_and_traversal_refused(self):
        r = self.c.get("/admin/static/app.js")
        self.assertEqual(r.status_code, 200)
        self.assertIn("javascript", r.headers["content-type"])
        self.assertIn("max-age", r.headers.get("cache-control", ""))
        etag = r.headers.get("etag")
        self.assertTrue(etag)
        self.assertEqual(self.c.get("/admin/static/app.js", headers={"If-None-Match": etag}).status_code, 304)
        for bad in ("/admin/static/../server.py", "/admin/static/..%2fserver.py", "/admin/static/.hidden", "/admin/static/app.py", "/admin/static/%2e%2e/auth.py"):
            r = self.c.get(bad)
            self.assertNotIn("def tool_catalog", r.text, bad)
            self.assertNotIn("class AuthStore", r.text, bad)
            if "%2" in bad or ".hidden" in bad or bad.endswith(".py") and ".." not in bad:
                self.assertIn(r.status_code, {400, 404}, bad)
        total = sum(len(self.c.get(f"/admin/static/{n}").content) for n in ("index.html", "app.css", "app.js", "topology.js", "dotrix.js",
                                                                                 "loopback-symbol.png", "loopback-wordmark.png"))
        self.assertLess(total, 256 * 1024, "dashboard bundle must stay small")

    def test_login_page_mentions_enrollment_when_no_password(self):
        r = self.c.get("/admin/login")
        self.assertEqual(r.status_code, 200)
        self.assertIn("loopback auth enroll", r.text)
        self.assertNotIn("loopback_token", r.text)  # no credential in query strings anywhere




class DashboardEndpointTests(unittest.TestCase):
    def test_tailscale_nonstandard_port_is_the_same_in_login_oauth_cli_and_mcp(self):
        from pathlib import Path
        import cli
        host = "lab.tail.example:8443"
        base = "https://" + host
        config = fresh_config_dir(ingress={
            "cloudflare": {"enabled": True, "hostname": "edge.example.test"},
            "tailscale": {"enabled": True, "dns_name": "lab.tail.example.", "mode": "serve", "https_port": 8443},
        })
        server = load_server()
        self.assertIn(base + "/mcp", cli.urls(Path(config))["public"])
        self.assertIn(base + "/mcp", server.CTX.config.resource_uris())
        self.assertIn(base, server._allowed_origins())
        self.assertNotIn("https://lab.tail.example", server._allowed_origins())
        with TestClient(server.app, base_url=base) as client:
            self.assertIn(f"<code>{host}</code>", client.get("/admin/login").text)
            self.assertIn('data-testid="endpoint-provider">Tailscale Serve<', client.get("/admin/login").text)
            self.assertEqual(client.get("/.well-known/oauth-authorization-server").json()["issuer"], base)
            self.assertEqual(client.get("/.well-known/oauth-protected-resource/mcp").json()["resource"], base + "/mcp")
            self.assertIn(base + "/.well-known/oauth-protected-resource/mcp", client.get("/mcp").headers["www-authenticate"])
            client.post("/admin/login", data={"credential": server.AUTH.machine_token})
            self.assertEqual(client.get("/api/admin/session").json()["endpoint"]["host"], host)

    def test_active_provider_matches_login_and_authenticated_shell(self):
        fresh_config_dir(ingress={
            "cloudflare": {"enabled": True, "hostname": "edge.example.test"},
            "tailscale": {"enabled": True, "dns_name": "lab.tail.example.", "mode": "serve"},
            "ngrok": {"enabled": True, "hostname": "other.example.test"},
        })
        server = load_server()
        with TestClient(server.app) as client:
            for host, provider in (("edge.example.test", "Cloudflare"), ("lab.tail.example", "Tailscale Serve"),
                               ("other.example.test", "ngrok"), ("127.0.0.1:2026", "Local")):
                client.base_url = ("http://" if provider == "Local" else "https://") + host
                client.cookies.clear()
                with self.subTest(host=host):
                    for response in (client.get("/admin/login"), client.post("/admin/login", data={"credential": "wrong"})):
                        self.assertIn(f'data-testid="endpoint-provider">{provider}<', response.text)
                        self.assertIn(f"<code>{host}</code>", response.text)
                        self.assertNotIn("other.example.test", response.text if provider != "ngrok" else "")
                    response = client.post("/admin/login", data={"credential": server.AUTH.machine_token})
                    self.assertEqual(response.status_code, 200)
                    self.assertIn(f'data-host="{host}"', response.text)
                    self.assertIn(f'data-testid="endpoint-provider">{provider}<', response.text)
                    info = client.get("/api/admin/session").json()
                    self.assertEqual(info["endpoint"], {"provider": provider, "host": host})

    def test_untrusted_headers_and_disabled_ingress_do_not_label_the_dashboard(self):
        fresh_config_dir(ingress={"cloudflare": {"enabled": False, "hostname": "retired.example.test"},
                                  "tailscale": {"enabled": True, "mode": "funnel", "dns_name": "lab.tail.example"}})
        server = load_server()
        config = server.CTX.config
        self.assertEqual(config.dashboard_endpoint("LAB.tail.example:443")["provider"], "Tailscale Funnel")
        for host in ("retired.example.test", "untrusted.example", "lab.tail.example.evil", "user@lab.tail.example",
                     "lab.tail.example:5555", "lab.tail.example,evil.example", "<script>"):
            self.assertEqual(config.dashboard_endpoint(host)["provider"], "Unrecognized")
        with TestClient(server.app, base_url="http://localhost:2026") as client:
            page = client.get("/admin/login", headers={"X-Forwarded-Host": "lab.tail.example"}).text
            self.assertIn("<code>localhost:2026</code>", page)
            self.assertNotIn("lab.tail.example", page)


if __name__ == "__main__":
    unittest.main()

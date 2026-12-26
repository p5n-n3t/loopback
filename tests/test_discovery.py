"""Read-only discovery: classification, partial hosts, exclusions, topology nodes and the admin API."""
from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from helpers import fresh_config_dir, load_server

from starlette.testclient import TestClient

import discovery
import node_agent

# The desktop's existing RotoXY route (Oct 28 read-only sample): Funnel 443, "/" → 127.0.0.1:2030.
ROTOXY_SERVE = {"AllowFunnel": {"jq-xubuntu1.bigeye-escalator.ts.net:443": True},
                "Foreground": {"abc": {"Web": {"jq-xubuntu1.bigeye-escalator.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:2030"}}}},
                                       "AllowFunnel": {"jq-xubuntu1.bigeye-escalator.ts.net:443": True}}},
                "Web": {"jq-xubuntu1.bigeye-escalator.ts.net:8443": {"Handlers": {"/mcp": {"Proxy": "http://127.0.0.1:3031"}}}}}


def snapshot(**over):
    base = {"observed_at": time.time(), "hostname": "jq-xubuntu1",
            "tailscale": {"status": "ok", "dns_name": "jq-xubuntu1.bigeye-escalator.ts.net", "routes": node_agent.tailscale_routes(ROTOXY_SERVE)},
            "cloudflared": {"status": "ok", "processes": [{"pid": 4242, "args": "tunnel run --token=<redacted>", "config_file": None, "ingress": []},
                                                           {"pid": 4343, "args": "tunnel --config /etc/cloudflared/config.yml run", "config_file": "/etc/cloudflared/config.yml",
                                                            "ingress": [{"tunnel": "mcp-gw"}, {"hostname": "mcp.example.com"}, {"service": "http://127.0.0.1:3000"}]}]},
            "listeners": {"status": "ok", "items": [{"address": "127.0.0.1", "port": 2030, "pid": None, "process": None},
                                                      {"address": "127.0.0.1", "port": 3031, "pid": 77, "process": "python3"},
                                                      {"address": "0.0.0.0", "port": 443, "pid": None, "process": None}]},
            "bindings": [{"name": "ora1-system", "port": 3031, "exposure": "tailscale-serve", "https_port": 8443, "hostname": None,
                          "running": True, "tunnel_pid": None, "tailscale_owned": True}]}
    base.update(over)
    return base


class ClassificationTests(unittest.TestCase):
    def test_tailscale_routes_flatten_background_and_foreground_handlers(self):
        routes = node_agent.tailscale_routes(ROTOXY_SERVE)
        funnel = next(r for r in routes if r["host_port"].endswith(":443"))
        self.assertEqual(funnel, {"provider": "tailscale", "mode": "funnel", "host_port": "jq-xubuntu1.bigeye-escalator.ts.net:443",
                                  "path": "/", "target": "http://127.0.0.1:2030", "foreground": True})
        self.assertEqual(next(r for r in routes if r["path"] == "/mcp")["mode"], "serve")

    def test_proxy_backend_port_is_retained_when_url_has_a_path(self):
        raw = snapshot(tailscale={"status": "ok", "routes": [{"host_port": "example.ts.net:443", "path": "/gateway", "target": "http://127.0.0.1:3031/mcp"}]})
        host = discovery.classify_host("local", raw)
        self.assertEqual(host["routes"][0]["target_port"], 3031)
        self.assertEqual(host["routes"][0]["kind"], "mcp-gateway")

    def test_external_backend_reusing_managed_port_stays_external(self):
        raw = snapshot(tailscale={"status": "ok", "routes": [
            {"host_port": "example.ts.net:8443", "path": "/", "target": "http://another-host:3031"}
        ]})
        host = discovery.classify_host("local", raw)
        self.assertEqual(host["routes"][0]["owner"], "external")
        self.assertEqual(host["routes"][0]["kind"], "route")

    def test_https_listener_metadata_is_not_a_tcp_route(self):
        routes = node_agent.tailscale_routes({"TCP": {"443": {"HTTPS": True}, "8443": {"TCPForward": "127.0.0.1:3000"}}})
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0]["target"], "tcp:127.0.0.1:3000")

    def test_rotoxy_is_external_managed_binding_is_managed_and_nothing_is_mutated(self):
        host = discovery.classify_host("local", snapshot(), gateway_port=2026, controller_ingress={"tailscale": {"enabled": False}, "cloudflare": {}})
        rotoxy = next(r for r in host["routes"] if r["path"] == "/" and r["port"] == 443)
        self.assertEqual(rotoxy["owner"], "external")
        self.assertEqual(rotoxy["hostname"], "jq-xubuntu1.bigeye-escalator.ts.net")
        self.assertEqual(rotoxy["target"], "http://127.0.0.1:2030")
        self.assertEqual(rotoxy["exposure"], "public")
        self.assertIn("never changes it", rotoxy["note"])
        managed = next(r for r in host["routes"] if r["path"] == "/mcp")
        self.assertEqual((managed["owner"], managed["owned_by"], managed["kind"], managed["exposure"]), ("managed", "ora1-system", "mcp-gateway", "tailnet"))
        cf = [r for r in host["routes"] if r["provider"] == "cloudflare"]
        self.assertEqual({r["owner"] for r in cf}, {"external"})
        self.assertEqual(next(r for r in cf if r["pid"] == 4343)["hostname"], "mcp.example.com")
        self.assertEqual(next(r for r in cf if r["pid"] == 4343)["kind"], "mcp-gateway")
        self.assertIn("configured in Cloudflare", next(r for r in cf if r["pid"] == 4242)["note"])
        self.assertNotIn("token=", str(host).replace("token=<redacted>", ""))
        listeners = {item["port"]: item for item in host["listeners"]}
        self.assertEqual(listeners[2030]["owner"], "unknown")
        self.assertEqual((listeners[3031]["owner"], listeners[3031]["owned_by"]), ("managed", "ora1-system"))
        self.assertTrue(listeners[3031]["mcp_candidate"])
        self.assertFalse(host["partial"])

    def test_partial_host_when_tailscale_is_missing(self):
        host = discovery.classify_host("ora5", snapshot(tailscale={"status": "unavailable", "routes": [], "dns_name": None, "error": "tailscale not available"}))
        self.assertTrue(host["partial"])
        self.assertEqual(host["tailscale"]["status"], "unavailable")
        self.assertEqual([r["provider"] for r in host["routes"]], ["cloudflare", "cloudflare"])


class CloudflaredDiscoveryTests(unittest.TestCase):
    def test_cloudflared_process_args_redact_split_and_inline_secrets(self):
        real_path = Path
        with tempfile.TemporaryDirectory() as temp:
            root = real_path(temp)
            proc = root / "proc" / "1234"
            proc.mkdir(parents=True)
            (proc / "comm").write_text("cloudflared\n")
            config = root / "safe-config.yml"
            config.write_text("tunnel: example-tunnel\n")
            secrets = ["SPLIT_TOKEN_SECRET", "/secret/token-file", "/secret/credentials-file",
                       "INLINE_TOKEN_SECRET", "/secret/inline-token-file", "/secret/inline-credentials",
                       "INLINE_CREDENTIALS_SECRET", "/secret/origin-cert"]
            argv = ["cloudflared", "tunnel", "--token", secrets[0], "--token-file", secrets[1],
                    "--credentials-file", secrets[2], "--token=" + secrets[3],
                    "--token-file=" + secrets[4], "--credentials-file=" + secrets[5],
                    "--credentials-contents=" + secrets[6], "--origincert", secrets[7],
                    "--config", str(config), "run"]
            (proc / "cmdline").write_bytes(b"\0".join(arg.encode() for arg in argv) + b"\0")

            def proc_path(value):
                path = real_path(value)
                return root / "proc" if str(path) == "/proc" else path

            with patch.object(node_agent, "Path", side_effect=proc_path):
                result = node_agent.cloudflared_processes()

        self.assertEqual(len(result), 1)
        entry = result[0]
        self.assertEqual(entry["config_file"], str(config))
        self.assertIn("--config " + str(config), entry["args"])
        for secret in secrets:
            self.assertNotIn(secret, str(result))
        self.assertIn("example-tunnel", str(result))


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.calls: list[str] = []
        root = Path(tempfile.mkdtemp())

        def call(target, payload, timeout=25):
            self.calls.append(target)
            self.assertEqual(payload, {"action": "discover"})
            if target == "ora3":
                raise ValueError("Worker did not respond")
            if target == "ora7":
                raise ValueError("Unknown binding action")
            return snapshot(hostname=target)

        self.ctx = SimpleNamespace(cfg_dir=root, config=SimpleNamespace(data={"port": 2026, "ingress": {}, "discovery": {"excluded_targets": ["ora2", "ora4"]}}),
                                   workers=SimpleNamespace(call=call, targets=lambda: ["local", "ora1", "ora3", "ora7", "ora2"]), ingress=None,
                                   audit=SimpleNamespace(record=lambda *a, **k: None))
        self.svc = discovery.DiscoveryService(self.ctx, cache_seconds=30)

    def test_excluded_targets_are_never_contacted_and_failures_are_partial_not_absent(self):
        inv = self.svc.inventory()
        self.assertNotIn("ora2", self.calls)
        self.assertNotIn("ora4", self.calls)
        by = {h["target"]: h for h in inv["hosts"]}
        self.assertEqual(by["ora2"]["status"], "excluded")
        self.assertEqual(by["ora4"]["status"], "excluded")
        self.assertEqual(by["ora3"]["status"], "unreachable")
        self.assertFalse(by["ora3"]["last_known"])
        self.assertEqual(by["ora7"]["error"], discovery.OLD_WORKER)
        self.assertEqual(by["ora1"]["status"], "ok")
        self.assertEqual(inv["hosts"][0]["target"], "local")
        self.assertEqual(inv["summary"]["external"], 6)  # 3 external routes on each of local and ora1
        self.assertEqual(inv["summary"]["managed"], 2)
        self.assertEqual(inv["excluded_targets"], ["ora2", "ora4"])

    def test_zero_cache_duration_refresh_returns_without_recursion(self):
        self.svc.cache_seconds = 0
        inventory = self.svc.inventory()
        self.assertTrue(inventory["hosts"])
        self.assertLess(len(self.calls), 10)

    def test_cache_and_last_known_on_later_failure(self):
        self.svc.inventory()
        n = len(self.calls)
        self.svc.inventory()
        self.assertEqual(len(self.calls), n, "second call within the cache window performs no I/O")
        original = self.ctx.workers.call

        def flaky(target, payload, timeout=25):
            if target == "ora1":
                raise ValueError("ssh: connect timed out")
            return original(target, payload, timeout)

        self.ctx.workers.call = flaky
        inv = self.svc.refresh()
        ora1 = next(h for h in inv["hosts"] if h["target"] == "ora1")
        self.assertEqual(ora1["status"], "unreachable")
        self.assertTrue(ora1["last_known"])
        self.assertTrue(ora1["routes"], "last known routes are kept, not reported as none")
        self.assertNotIn("ssh:", str(inv))

    def test_reassigned_ssh_alias_drops_old_inventory_and_correlation(self):
        record = {"host": "192.0.2.1", "port": 22}
        self.ctx.ssh = SimpleNamespace(get=lambda _: dict(record))
        self.svc.inventory()
        self.assertIn("ora1", [host["target"] for host in self.svc.cached()["hosts"]])
        record["host"] = "192.0.2.2"
        self.assertNotIn("ora1", [host["target"] for host in self.svc.cached()["hosts"]])
        original = self.ctx.workers.call

        def failed(target, payload, timeout=20):
            if target == "ora1":
                raise ValueError("Worker did not respond")
            return original(target, payload, timeout)

        self.ctx.workers.call = failed
        host = next(item for item in self.svc.refresh()["hosts"] if item["target"] == "ora1")
        self.assertEqual(host["status"], "unreachable")
        self.assertFalse(host["last_known"])
        self.assertEqual(host["routes"], [])


class TopologyAndApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fresh_config_dir()
        cls.server = load_server()
        cls.client_cm = TestClient(cls.server.app, base_url="http://127.0.0.1:2026")
        cls.c = cls.client_cm.__enter__()
        cls.c.post("/admin/login", data={"credential": cls.server.AUTH.machine_token})
        cls.csrf = {"X-Loopback-CSRF": cls.c.get("/api/admin/session").json()["csrf"]}

    @classmethod
    def tearDownClass(cls):
        cls.client_cm.__exit__(None, None, None)

    def test_api_and_topology_show_external_routes_without_probing(self):
        with patch.object(self.server.CTX.workers, "call", lambda target, payload, timeout=25: snapshot()):
            r = self.c.get("/api/admin/discovery")
            self.assertEqual(r.status_code, 200, r.text)
            data = r.json()
            self.assertEqual(data["hosts"][0]["target"], "local")
            self.assertTrue(any(x["path"] == "/" and x["owner"] == "external" for x in data["hosts"][0]["routes"]))
            r = self.c.post("/api/admin/discovery/refresh", headers=self.csrf)
            self.assertEqual(r.status_code, 200, r.text)
        graph = self.server.CTX.topology.build()
        routes = [n for n in graph["nodes"] if n["id"].startswith("route:")]
        self.assertTrue(routes)
        rotoxy = next(n for n in routes if n["detail"]["path"] == "/")
        self.assertEqual(rotoxy["ownership"], "external")
        self.assertEqual(rotoxy["label"], "jq-xubuntu1.bigeye-escalator.ts.net/")
        self.assertEqual(rotoxy["detail"]["target"], "http://127.0.0.1:2030")
        self.assertTrue(any(e["from"] == "clients" and e["to"] == rotoxy["id"] for e in graph["edges"]))
        self.assertTrue(any(e["from"] == rotoxy["id"] and e["to"] == "gateway" for e in graph["edges"]))
        # The managed binding route belongs to a service node, not a second route node.
        self.assertFalse(any(n["detail"].get("owned_by") == "ora1-system" for n in routes))
        self.assertEqual(graph["legend"]["ownership"], ["managed", "external", "unknown"])

    def test_topology_draws_provider_host_evidence_and_declared_endpoints(self):
        catalog = {"observed_at": time.time(), "stale": False, "source": "fixture", "tunnels": [
            {"id": "abc", "host": "local", "host_association": "matched", "host_evidence": "observed-tunnel-id",
             "ingress": [{"hostname": "gateway.example", "service": "http://127.0.0.1:8000"}]}]}
        inventory = {"cloudflare_catalog": catalog, "hosts": [{"target": "local", "status": "ok", "routes": [],
                     "mcp_endpoints": [{"name": "declared gateway", "url": "https://other.example/mcp", "transport": "http"}]}]}
        with patch.object(self.server.CTX.discovery, "cached", return_value=inventory):
            graph = self.server.CTX.topology.build()
        provider = next(n for n in graph["nodes"] if n["id"].startswith("provider:cloudflare:"))
        self.assertEqual(provider["detail"]["host_association"], "matched")
        self.assertTrue(any(e["from"] == provider["id"] and e["to"] == "gateway" for e in graph["edges"]))
        self.assertFalse(any(n["id"].startswith("declared-mcp:") for n in graph["nodes"]))

    def test_topology_first_load_does_not_contact_remote_inventory(self):
        with patch.object(self.server.CTX.discovery, "cached", return_value={"generated_at": None, "hosts": []}), \
             patch.object(self.server.CTX.discovery, "refresh") as collect, \
             patch.object(self.server.CTX.workers, "snapshot") as worker_sample, \
             patch.object(self.server.CTX.topology, "build", return_value={"nodes": [], "edges": []}):
            response = self.c.get("/api/admin/topology")
            self.assertEqual(response.status_code, 200)
            collect.assert_not_called()
            worker_sample.assert_not_called()

    def test_topology_refresh_collects_discovery_before_build(self):
        async def build_after_discovery():
            collect.assert_called_once()
            return {"nodes": [], "edges": []}

        with patch.object(self.server.CTX.discovery, "refresh") as collect, \
             patch.object(self.server.CTX.topology, "refresh", new=AsyncMock(side_effect=build_after_discovery)):
            response = self.c.post("/api/admin/topology/refresh", headers=self.csrf)
            self.assertEqual(response.status_code, 200, response.text)

    def test_topology_includes_unmanaged_candidates_without_probing(self):
        hosts = [
            {"id": "local", "managed": True},
            {"id": "h_online", "display_name": "unmanaged-vm", "provider_ids": {"tailscale": "peer1"},
             "state": "new", "online": True, "addresses": ["100.64.0.10"], "managed": False},
            {"id": "h_offline", "display_name": "offline-vm", "provider_ids": {"tailscale": "peer2"},
             "state": "offline", "online": False},
            {"id": "h_excluded", "display_name": "excluded-vm", "excluded": True},
            {"id": "h_managed", "display_name": "managed-vm", "managed": True},
            {"id": "h_stale", "display_name": "stale-vm", "state": "stale", "online": True},
        ]
        scanner = self.server.CTX.scanner
        with patch.object(scanner, "snapshot", return_value={"hosts": hosts}), \
             patch.object(scanner, "list_hosts", side_effect=AssertionError("build must not scan")):
            graph = self.server.CTX.topology.build()
        by_id = {n["id"]: n for n in graph["nodes"]}
        self.assertEqual(by_id["candidate:h_online"]["status"], "untested")
        self.assertEqual(by_id["candidate:h_offline"]["status"], "disconnected")
        self.assertEqual(by_id["candidate:h_stale"]["status"], "stale")
        self.assertNotIn("candidate:h_excluded", by_id)
        self.assertNotIn("candidate:h_managed", by_id)
        edge = next(e for e in graph["edges"] if e["to"] == "candidate:h_online")
        self.assertFalse(edge["direct"])
        self.assertEqual(edge["protocol"], "inventory")
        self.assertEqual(edge["status"], "untested")

    def test_registered_alias_observation_does_not_duplicate_host(self):
        target = {"name": "fixture", "host": "fixture", "use_ssh_config": True}
        hosts = [
            {"id": "h_alias", "display_name": "fixture", "provider_ids": {"ssh_config": "fixture"}},
            {"id": "h_ts", "display_name": "fixture", "provider_ids": {"tailscale": "different-network"},
             "state": "new", "online": True},
        ]
        topo = self.server.CTX.topology
        with patch.object(topo, "_ssh_targets", return_value=[target]), \
             patch.object(self.server.CTX.scanner, "snapshot", return_value={"hosts": hosts}):
            graph = topo.build()
        by_id = {n["id"]: n for n in graph["nodes"]}
        self.assertNotIn("candidate:h_alias", by_id)
        self.assertEqual(by_id["ssh:fixture"]["detail"]["discovery_observations"][0]["providers"], ["ssh_config"])
        self.assertEqual(by_id["candidate:h_ts"]["label"], "fixture · Tailscale")

    def test_topology_refresh_lists_candidates(self):
        with patch.object(self.server.CTX.scanner, "list_hosts") as listing, \
             patch.object(self.server.CTX.discovery, "refresh"), \
             patch.object(self.server.CTX.topology, "refresh", new=AsyncMock(return_value={"nodes": [], "edges": []})):
            response = self.c.post("/api/admin/topology/refresh", headers=self.csrf)
        self.assertEqual(response.status_code, 200)
        listing.assert_called_once()

    def test_refresh_requires_csrf(self):
        self.assertEqual(self.c.post("/api/admin/discovery/refresh").status_code, 403)


if __name__ == "__main__":
    unittest.main()

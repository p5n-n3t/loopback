"""Two independent Loopback servers on disposable local sockets and config directories."""
from __future__ import annotations

import asyncio
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from helpers import MCP_HEADERS, RUNTIME, call_tool, tool_text
from bootstrap import build_context
from fleet import FleetStore, call_remote_tool


@unittest.skipUnless(sys.platform.startswith("linux"), "uses Unix socket inheritance and sandbox")
class FleetIntegrationTests(unittest.TestCase):
    def _listen(self):
        listener = self.enterContext(socket.socket())
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        return listener

    def _context(self, root, listener):
        directory = root / "config"
        with patch.dict("os.environ", {"LOOPBACK_CONFIG_DIR": str(directory)}):
            ctx = build_context(directory, start_managers=False)
        ctx.config.save({
            "port": listener.getsockname()[1],
            "maintenance": {"update_channel": "off", "probe_interval_seconds": 0},
            "shield": {"enabled": False},
        })
        ctx.policy.save({"allowed_roots": [{"path": str(root / "workspace"), "mode": "rw"}]})
        return ctx

    def _token(self, ctx, name, scopes):
        token, _ = ctx.auth.create_api_token(name, scopes, ttl_seconds=60, created_by="fleet test")
        return token

    def _start(self, ctx, listener):
        log_path = ctx.cfg_dir / "fixture.log"
        log = self.enterContext(log_path.open("w"))
        with patch.dict("os.environ", {"LOOPBACK_CONFIG_DIR": str(ctx.cfg_dir)}):
            child = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "server:app", "--app-dir", str(RUNTIME),
                 "--fd", str(listener.fileno())],
                pass_fds=(listener.fileno(),), stdout=log, stderr=log,
            )

        def stop():
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)

        self.addCleanup(stop)
        base_url = f"http://127.0.0.1:{ctx.config.port}"
        client = self.enterContext(httpx.Client(base_url=base_url, timeout=10, trust_env=False))
        deadline = time.monotonic() + 10
        while child.poll() is None and time.monotonic() < deadline:
            try:
                if client.get("/healthz", timeout=.2).is_success:
                    return client
            except httpx.HTTPError:
                time.sleep(.05)
        self.fail(f"Loopback fixture did not start: {log_path.read_text()}")

    def test_separate_gateways_route_once_and_enforce_their_own_policy(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="fleet-test-", dir=Path.home())))
        controller_workspace = root / "controller" / "workspace"
        node_workspace = root / "node" / "workspace"
        for workspace in (controller_workspace, node_workspace):
            workspace.mkdir(parents=True)
            (workspace / "identity").write_text(workspace.parent.name)
        controller_socket, node_socket = self._listen(), self._listen()
        controller = self._context(controller_workspace.parent, controller_socket)
        node = self._context(node_workspace.parent, node_socket)
        scopes = ["loopback:read", "loopback:exec", "loopback:fleet"]
        controller_token = self._token(controller, "controller", scopes)
        node_token = self._token(node, "node", scopes)
        node_read_token = self._token(node, "node-read-only", ["loopback:read"])
        controller_url = f"http://127.0.0.1:{controller.config.port}/mcp"
        node_url = f"http://127.0.0.1:{node.config.port}/mcp"
        fleet = FleetStore(controller.cfg_dir)
        controller.fleet = fleet
        fleet.upsert("second", node_url, node_token)
        fleet.upsert("scoped-read", node_url, node_read_token)
        fleet.upsert("shell-disabled", node_url, node_token)
        fleet.upsert("controller-alias", controller_url, controller_token)
        controller.policy.set_target_policy("shell-disabled", {"allow_shell": False})
        FleetStore(node.cfg_dir).upsert("first", controller_url, controller_token)

        client = self._start(controller, controller_socket)
        node_client = self._start(node, node_socket)
        headers = {"Authorization": f"Bearer {controller_token}"}
        node_headers = {"Authorization": f"Bearer {node_token}"}

        def invoke(name, **arguments):
            response = call_tool(client, headers, name, arguments)
            self.assertEqual(response.status_code, 200)
            return response

        def forwarded(response, *, denied=False):
            result = response.json()["result"]
            self.assertFalse(result.get("isError"), tool_text(response))
            payload = result["structuredContent"]
            self.assertEqual(bool(payload.get("isError")), denied, payload)
            return payload

        read_probe = asyncio.run(controller.topology.probe_node("scoped-read"))
        self.assertEqual(read_probe["status"], "healthy")
        self.assertIs(read_probe["can_execute"], False)
        self.assertIs(asyncio.run(controller.topology.probe_node("second"))["can_execute"], True)
        recommendation = invoke("route_recommend", machine_id="node:second", command="pwd")
        self.assertEqual(recommendation.json()["result"]["structuredContent"]["selected"]["id"], "node:second")

        node_file = node_workspace / "identity"
        controller_file = controller_workspace / "identity"
        reads_node = invoke("node_read_file", node="second", path=str(node_file))
        self.assertEqual(forwarded(reads_node)["structuredContent"]["content"], "node")
        wrong_side = invoke("node_read_file", node="second", path=str(controller_file))
        self.assertIn("policy_denied", forwarded(wrong_side, denied=True)["content"][0]["text"])
        local_deny = invoke("read_file", path=str(node_file))
        self.assertIn("policy_denied", tool_text(local_deny))
        reverse = call_tool(node_client, node_headers, "node_read_file", {"node": "first", "path": str(controller_file)})
        self.assertEqual(forwarded(reverse)["structuredContent"]["content"], "controller")
        wrong_token = node_client.post("/mcp", headers={**MCP_HEADERS, **headers}, json={
            "jsonrpc": "2.0", "id": 1, "method": "tools/list",
        })
        self.assertEqual(wrong_token.status_code, 401)

        for alias, message in [("scoped-read", "Node request failed"), ("shell-disabled", "policy_denied")]:
            denied = invoke("node_execute", node=alias, command="printf x >> identity", cwd=str(node_workspace))
            self.assertIn(message, tool_text(denied))
        self.assertEqual(node_file.read_text(), "node")
        execution = invoke("node_execute", node="second", command="printf x >> identity", cwd=str(node_workspace))
        self.assertEqual(forwarded(execution)["structuredContent"]["returncode"], 0)
        self.assertEqual(node_file.read_text(), "nodex")
        self.assertEqual(controller_file.read_text(), "controller")

        self_route = invoke("node_call", node="controller-alias", tool="machine_info")
        self.assertIn("points back to this gateway", tool_text(self_route))
        self.assertEqual(asyncio.run(controller.topology.probe_node("controller-alias"))["status"], "excluded")
        loop = invoke("node_call", node="second", tool="node_call",
                      arguments={"node": "first", "tool": "machine_info"})
        self.assertIn("cannot dispatch through another Loopback node", tool_text(loop))

    def test_node_call_deadline_covers_the_mcp_handshake(self):
        async def exercise():
            request_arrived = asyncio.Event()

            async def stalled(reader, writer):
                try:
                    await reader.readuntil(b"\r\n\r\n")
                    request_arrived.set()
                    await reader.read()
                finally:
                    writer.close()
                    await writer.wait_closed()

            async with await asyncio.start_server(stalled, "127.0.0.1", 0) as endpoint:
                port = endpoint.sockets[0].getsockname()[1]
                started = time.monotonic()
                with self.assertRaisesRegex(TimeoutError, "timed out after 1s"):
                    await call_remote_tool(f"http://127.0.0.1:{port}/mcp", None, "machine_info", {}, 1)
                self.assertTrue(request_arrived.is_set())
                self.assertLess(time.monotonic() - started, 3)

        asyncio.run(exercise())

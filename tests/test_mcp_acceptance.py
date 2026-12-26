"""HTTP MCP behavioral acceptance against disposable account-owned fixtures.

The optional automation fixture profile adds a private X server, Chromium
and an inert loopback SSH peer. No test creates a provider route.
"""
from __future__ import annotations

import asyncio
import json
import os
import socket
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from helpers import call_tool, fresh_config_dir, load_server, rpc, tool_text
import httpx
from starlette.testclient import TestClient


class MCPAcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.coverage = {}
        cls.cfg = fresh_config_dir()
        cls.server = load_server()
        cls.client_cm = TestClient(cls.server.app, base_url="http://127.0.0.1:2026")
        cls.client = cls.client_cm.__enter__()
        value, _ = cls.server.AUTH.create_api_token(
            "acceptance", ["loopback:read", "loopback:write", "loopback:exec", "loopback:fleet"],
            ttl_seconds=3600, created_by="tests",
        )
        cls.headers = {"Authorization": "Bearer " + value}

    @classmethod
    def tearDownClass(cls):
        try:
            if os.getenv("LOOPBACK_AUTOMATION_FIXTURES"):
                catalog = {entry["name"] for entry in cls.server.tool_catalog()}
                missing = sorted(catalog - set(cls.coverage))
                report = [{"tool": name, "verdict": cls.coverage.get(name, {}).get("verdict", "UNKNOWN"),
                           "fixture": cls.coverage.get(name, {}).get("fixture")} for name in sorted(catalog)]
                if Path("/evidence").is_dir():
                    Path("/evidence/mcp-tools.json").write_text(json.dumps(report, indent=2) + "\n")
                if missing:
                    raise AssertionError(f"Unexercised tools: {missing}")
        finally:
            cls.client_cm.__exit__(None, None, None)

    def setUp(self):
        self.exercised = set()
        self.tmp = tempfile.TemporaryDirectory(prefix="mcp-acceptance-", dir=Path(self.server.CTX.identity.home))
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def tearDown(self):
        verdict = "PASS" if self._outcome.success else "FAIL"
        for name in self.exercised:
            if self.coverage.get(name, {}).get("verdict") != "FAIL":
                self.coverage[name] = {"verdict": verdict, "fixture": self._testMethodName}

    def tool(self, name, **arguments):
        self.exercised.add(name)
        response = call_tool(self.client, self.headers, name, arguments)
        self.assertEqual(response.status_code, 200, name)
        body = response.json()
        self.assertNotIn("error", body, name)
        result = body["result"]
        self.assertFalse(result.get("isError"), f"{name}: {result.get('content')}")
        data = result.get("structuredContent")
        self.assertIsNotNone(data, name)
        if isinstance(data, dict) and set(data) == {"result"}:
            return data["result"]
        return data

    @unittest.skipUnless(os.getenv("LOOPBACK_AUTOMATION_FIXTURES"), "needs the isolated automation profile")
    def test_browser_session(self):
        from automation_fixtures import browser_case
        browser_case(self)

    @unittest.skipUnless(os.getenv("LOOPBACK_AUTOMATION_FIXTURES"), "needs the isolated automation profile")
    def test_desktop_session(self):
        from automation_fixtures import desktop_case
        desktop_case(self)

    @unittest.skipUnless(os.getenv("LOOPBACK_AUTOMATION_FIXTURES"), "needs the isolated automation profile")
    def test_ssh_session(self):
        from automation_fixtures import ssh_case
        ssh_case(self)

    def test_catalog_and_scope_denial(self):
        response = rpc(self.client, self.headers, "tools/list")
        tools = response.json()["result"]["tools"]
        names = {item["name"] for item in tools}
        self.assertIn("read_file", names)
        self.assertIn("execute", names)
        self.assertIn("node_list", names)
        catalog = {item["name"] for item in self.server.tool_catalog()}
        self.assertTrue(names <= catalog)
        self.assertTrue(all(name in self.server.TOOL_META for name in catalog))
        read_token, _ = self.server.AUTH.create_api_token(
            "read-only", ["loopback:read"], ttl_seconds=60, created_by="tests")
        target = self.root / "denied.txt"
        denied = call_tool(self.client, {"Authorization": "Bearer " + read_token},
                           "write_file", {"path": str(target), "content": "denied"})
        self.assertFalse(target.exists())
        self.assertTrue(denied.status_code >= 400 or denied.json().get("error")
                        or denied.json().get("result", {}).get("isError"))

    def test_files_and_git(self):
        target = self.root / "file.txt"
        self.assertEqual(self.tool("write_file", path=str(target), content="one\ntwo\n")["bytes"], 8)
        self.tool("write_file", path=str(target), content="three\n", append=True)
        self.assertEqual(self.tool("read_file", path=str(target), start_line=2, max_lines=1)["content"], "two")
        patched = self.tool("patch_file", path=str(target), old_text="two", new_text="changed")
        self.assertEqual(patched["replacements"], 1)
        self.assertIn("two", Path(patched["backup"]).read_text())
        self.assertEqual(target.read_text(), "one\nchanged\nthree\n")
        self.assertIn("file.txt", [entry["name"] for entry in self.tool("list_dir", path=str(self.root))["entries"]])
        self.assertEqual(self.tool("search_text", query="changed", path=str(self.root), glob="*.txt")["returned"], 1)
        self.assertEqual(self.tool("tail_file", path=str(target), lines=1)["content"], "three\n")
        subprocess.run(["git", "init", "-b", "acceptance", str(self.root)], check=True, capture_output=True)
        info = self.tool("git_info", path=str(self.root))
        self.assertEqual(Path(info["root"]), self.root.resolve())
        self.assertEqual(info["branch"], "acceptance")
        denied = call_tool(self.client, self.headers, "read_file", {"path": "/etc/shadow"})
        self.assertIn("policy_denied", tool_text(denied))

    def test_documents_with_readback(self):
        from docx import Document
        from openpyxl import Workbook, load_workbook
        from pypdf import PdfReader, PdfWriter
        doc_path, edited = self.root / "fixture.docx", self.root / "edited.docx"
        document = Document()
        document.add_paragraph("before before")
        document.save(doc_path)
        self.assertIn("before before", self.tool("docx_text", path=str(doc_path))["paragraphs"])
        self.assertEqual(self.tool("docx_replace_text", path=str(doc_path), old_text="before", new_text="after",
                                   output_path=str(edited))["replacements"], 2)
        self.assertEqual(Document(edited).paragraphs[0].text, "after after")
        sheet_path, written = self.root / "fixture.xlsx", self.root / "edited.xlsx"
        book = Workbook()
        book.active["A1"] = "before"
        book.save(sheet_path)
        self.assertEqual(self.tool("xlsx_read_range", path=str(sheet_path), sheet="Sheet", cell_range="A1:A1")["values"], [["before"]])
        self.assertEqual(self.tool("xlsx_write_range", path=str(sheet_path), sheet="Sheet", start_cell="B1",
                                   values=[[7, 8]], output_path=str(written))["cells"], 2)
        self.assertEqual(load_workbook(written).active["C1"].value, 8)
        pdf, merged, extracted = (self.root / name for name in ("fixture.pdf", "merged.pdf", "extracted.pdf"))
        writer = PdfWriter()
        writer.add_blank_page(width=72, height=72)
        writer.add_blank_page(width=144, height=144)
        with pdf.open("wb") as handle:
            writer.write(handle)
        self.assertEqual(self.tool("pdf_text", path=str(pdf))["total_pages"], 2)
        self.assertEqual(self.tool("pdf_merge", paths=[str(pdf), str(pdf)], output_path=str(merged))["pages"], 4)
        self.assertEqual(len(PdfReader(merged).pages), 4)
        self.assertEqual(self.tool("pdf_extract_pages", path=str(pdf), pages=[2], output_path=str(extracted))["pages"], [2])
        self.assertEqual(int(PdfReader(extracted).pages[0].mediabox.width), 144)

    @unittest.skipIf(sys.platform.startswith("win"), "POSIX shell and PTY")
    def test_command_job_and_terminal(self):
        execution = self.tool("execute", command="printf acceptance-execute", cwd=str(self.root))
        self.assertEqual(execution["returncode"], 0)
        self.assertEqual(execution["stdout"], "acceptance-execute")
        job = self.tool("job_start", command="printf acceptance-job; sleep 60", cwd=str(self.root))
        jid = job["id"]
        try:
            self.assertIn(jid, [entry["id"] for entry in self.tool("job_list")])
            for _ in range(30):
                output = self.tool("job_output", job_id=jid)
                if "acceptance-job" in output["content"]:
                    break
                time.sleep(.1)
            self.assertIn("acceptance-job", output["content"])
        finally:
            self.tool("job_stop", job_id=jid)
        term = self.tool("terminal_start", cwd=str(self.root))
        tid = term["id"]
        try:
            self.tool("terminal_write", terminal_id=tid, data="printf 'acceptance-%s' terminal\n")
            for _ in range(30):
                output = self.tool("terminal_read", terminal_id=tid, clear=False)
                if "acceptance-terminal" in output["content"]:
                    break
                time.sleep(.1)
            self.assertIn("acceptance-terminal", output["content"])
            self.assertEqual(self.tool("terminal_resize", terminal_id=tid, rows=40, cols=100)["rows"], 40)
        finally:
            self.tool("terminal_close", terminal_id=tid)

    @unittest.skipIf(sys.platform.startswith("win"), "POSIX signal")
    def test_process_signal_owned_fixture(self):
        marker = "loopback-process-fixture-" + os.urandom(12).hex()
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", marker])
        try:
            self.assertIn(child.pid, [item["pid"] for item in self.tool("process_list", query=marker)["processes"]])
            result = self.tool("process_kill", pid=child.pid)
            self.assertIn(child.pid, result["pids"])
            self.assertLess(child.wait(timeout=5), 0)
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=5)

    def test_system_and_registry(self):
        self.assertEqual(self.tool("machine_info")["home"], str(self.root.parent))
        self.assertIn("sandbox", self.tool("diagnostics"))
        self.assertIn("profile", self.tool("policy_status"))
        self.assertIn("sandbox", self.tool("permissions"))
        self.assertIn("nodes", self.tool("connections"))
        self.assertIn("local", [entry["name"] for entry in self.tool("node_list")])
        self.assertIsInstance(self.tool("ssh_target_list"), list)
        # The fixture does not enable desktop/browser execution; report status separately.
        for name in ("browser_status", "desktop_status"):
            response = call_tool(self.client, self.headers, name)
            if response.json().get("result", {}).get("isError") or response.json().get("error"):
                self.assertNotIn(name, {item["name"] for item in rpc(self.client, self.headers, "tools/list").json()["result"]["tools"]})
            else:
                self.assertIn("enabled_by_policy", response.json()["result"]["structuredContent"])

    def test_disposable_remote_node(self):
        """A second real HTTP gateway with a separate, revocable credential."""
        from bootstrap import build_context

        remote = self.root / "remote"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        with patch.dict(os.environ, {"LOOPBACK_CONFIG_DIR": str(remote)}):
            ctx = build_context(remote, start_managers=False)
            ctx.config.save({"port": port, "maintenance": {"update_channel": "off", "probe_interval_seconds": 0},
                             "shield": {"enabled": False}})
            read, _ = ctx.auth.create_api_token("read", ["loopback:read"], ttl_seconds=600, created_by="tests")
            full, _ = ctx.auth.create_api_token("full", ["loopback:read", "loopback:exec"], ttl_seconds=600, created_by="tests")
            log = self.enterContext((self.root / "remote.log").open("w"))
            child = subprocess.Popen([sys.executable, "-m", "uvicorn", "server:app", "--app-dir",
                                      str(Path(self.server.__file__).parent), "--port", str(port), "--host", "127.0.0.1"],
                                     stdout=log, stderr=log)

        def cleanup():
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
        self.addCleanup(cleanup)
        base = f"http://127.0.0.1:{port}"
        for _ in range(200):
            self.assertIsNone(child.poll(), "remote fixture gateway exited")
            try:
                if httpx.get(base + "/healthz", timeout=.4, trust_env=False).is_success:
                    break
            except httpx.HTTPError:
                time.sleep(.1)
        else:
            self.fail("remote fixture did not start")
        gateway = self.server.CTX
        name = "disposable"
        node = "node:" + name
        self.addCleanup(gateway.fleet.remove, name)
        self.addCleanup(gateway.topology.forget, "gateway->" + node)
        gateway.fleet.upsert(name, base + "/mcp", read)
        def probe():
            result = asyncio.run(gateway.topology.probe_node(name))
            self.assertNotIn(read, json.dumps(result))
            self.assertNotIn(full, json.dumps(result))
            return result

        def route():
            return self.tool("route_recommend", machine_id=node, command="pwd")["selected"]

        restricted = probe()
        self.assertEqual(restricted["status"], "healthy", restricted)
        self.assertIs(restricted["can_execute"], False)
        self.assertIsNone(route())
        gateway.fleet.upsert(name, base + "/mcp", full)
        self.assertIsNone(route())
        self.assertTrue(probe()["can_execute"])
        self.assertEqual(route()["id"], node)
        manifest = self.tool("node_call", node=name, tool="machine_info")["structuredContent"]
        self.assertEqual(manifest["home"], str(self.root.parent))
        # Landlock grants children of the directory containing protected
        # gateway state individually. Keep the writable workspace separate.
        workspace = self.root / "workspace"
        workspace.mkdir()
        fixture = workspace / "record"
        self.assertFalse(fixture.exists())
        execution = self.tool("node_execute", node=name, command="printf once >> " + shlex.quote(str(fixture)))
        self.assertEqual(execution["structuredContent"]["returncode"], 0, execution["structuredContent"]["stderr"])
        self.assertEqual(fixture.read_text(), "once")
        readback = self.tool("node_read_file", node=name, path=str(fixture))
        self.assertIn("once", readback["structuredContent"]["content"])
        self.assertIn("sandbox", self.tool("node_diagnostics", node=name)["structuredContent"])
        policy = gateway.policy
        before = policy.data["require_approval_patterns"]
        original = "printf approved >> " + shlex.quote(str(fixture))
        try:
            policy.save({"require_approval_patterns": [*before, "printf approved"]})
            for tool, args in [
                ("node_execute", {"command": original}),
                ("node_call", {"tool": "execute", "arguments": {"command": original}}),
            ]:
                response = call_tool(self.client, self.headers, tool, {"node": name, **args})
                self.assertIn("approval_required", tool_text(response))
                self.assertEqual(fixture.read_text(), "once")
            pending = policy.pending()[0]
            policy.approve(pending["id"])
            gateway.fleet.upsert(name, base + "/mcp", full)
            response = call_tool(self.client, self.headers, "node_execute",
                                 {"node": name, "command": original, "gateway_approval_id": pending["id"]})
            self.assertIn("approval_required", tool_text(response))
            self.assertEqual(fixture.read_text(), "once")
        finally:
            policy.save({"require_approval_patterns": before})
        gateway.fleet.upsert(name, base + "/mcp", "invalid-fixture")
        self.assertIsNone(route())
        self.assertEqual(probe()["status"], "auth_failed")
        self.assertIsNone(route())
        self.assertEqual(fixture.read_text(), "once")

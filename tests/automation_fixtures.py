"""Disposable positive MCP fixtures for the explicit isolated automation profile."""
from __future__ import annotations

import asyncio
import base64
from contextlib import contextmanager
import http.server
import os
from pathlib import Path
import re
import subprocess
import threading
import time
from unittest.mock import patch

from helpers import call_tool, rpc, tool_text


def verify_namespace():
    if (not os.getenv("HOST_NET_NS") or os.getenv("HOST_NET_NS") == os.readlink("/proc/self/ns/net")
            or not Path("/fixture-ssh/ssh").is_file() or Path.home() != Path("/home/loopback-test")
            or {line.split(":")[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]} != {"lo"}):
        raise RuntimeError("Disposable automation fixtures require the isolated runner")


def wait_for(predicate, reason, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(.1)
    raise AssertionError(reason)


@contextmanager
def fixture_process(args, *, stdout=subprocess.DEVNULL):
    child = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=stdout, stderr=subprocess.DEVNULL)
    try:
        yield child
    finally:
        if child.poll() is None:
            child.terminate()
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)


@contextmanager
def enable_case(test, name):
    verify_namespace()
    policy = test.server.POLICY
    flag = "allow_" + name
    saved = policy.data[flag]
    try:
        policy.save({flag: True})
        tools = rpc(test.client, test.headers, "tools/list").json()["result"]["tools"]
        enabled = {entry["name"] for entry in test.server.tool_catalog() if entry["enabled"]}
        test.assertEqual(enabled, {entry["name"] for entry in tools})
        yield
    finally:
        policy.save({flag: saved})
        test.assertEqual(policy.data[flag], saved)


def browser_case(test):
    # Chromium cannot nest user namespaces in the runner. This is deliberately
    # limited to the private, loopback-only synthetic site, never shipped in runtime.
    class Site(http.server.BaseHTTPRequestHandler):
        seen = []

        def do_GET(self):
            self.seen.append(self.path)
            body = (b'<h1>Saved</h1>' if self.path.startswith("/done") else
                    b'<form action="/done"><label>Note<input name="note"></label><button>Save</button></form>')
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with enable_case(test, "browser"), patch.dict(os.environ, {"AGENT_BROWSER_ARGS": "--no-sandbox"}), \
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site) as httpd:
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        url = "http://127.0.0.1:%d/" % httpd.server_port
        session = "fixture"
        try:
            status = test.tool("browser_status")
            test.assertTrue(status["enabled_by_policy"] and status["dependency_installed"])
            test.assertIsNone(status["functional"])
            result = test.tool("browser_open", url=url, session=session)
            test.assertEqual(result["final_url"], url)
            test.assertTrue(test.tool("browser_status")["functional"]["ok"])
            try:
                snapshot = test.tool("browser_snapshot", session=session)["snapshot"]

                def ref(label):
                    found = re.search(r'"' + label + r'".*?\[ref=(e\d+)\]', snapshot)
                    test.assertIsNotNone(found, snapshot)
                    return "@" + found[1]
                test.tool("browser_fill", ref=ref("Note"), text="verified", session=session)
                test.tool("browser_click", ref=ref("Save"), session=session)
                test.assertEqual(test.tool("browser_get_url", session=session)["url"], url + "done?note=verified")
                test.assertEqual(Site.seen.count("/done?note=verified"), 1)
                test.assertIn("Saved", test.tool("browser_snapshot", session=session, interactive_only=False)["snapshot"])
            finally:
                test.tool("browser_close", session=session)
            test.assertEqual(test.tool("browser_status")["open_sessions"], 0)
            failed = call_tool(test.client, test.headers, "browser_snapshot", {"session": session})
            test.assertTrue(failed.json()["result"]["isError"], tool_text(failed))
        finally:
            httpd.shutdown()
            thread.join(timeout=3)
            test.assertFalse(thread.is_alive())


def desktop_case(test):
    verify_namespace()
    Path("/tmp/.X11-unix").mkdir(exist_ok=True, mode=0o700)
    with enable_case(test, "desktop"), patch.dict(os.environ, {"DISPLAY": ":91", "XDG_SESSION_TYPE": "x11"}), \
            fixture_process(["Xvfb", ":91", "-nolisten", "tcp", "-screen", "0", "1024x768x24"]):
        def output(*args):
            return subprocess.run(args, text=True, capture_output=True, timeout=3).stdout.strip()
        wait_for(lambda: output("xdotool", "getdisplaygeometry") == "1024 768", "private display not ready")
        status = test.tool("desktop_status")
        test.assertTrue(status["available"] and status["enabled_by_policy"], status)
        test.assertEqual(status["x11"]["geometry"], [1024, 768])
        events = test.root / "events"
        with fixture_process(["openbox", "--sm-disable"]), events.open("w") as stream:
            # Openbox advertises its name before it has finished initializing.
            wait_for(lambda: "_NET_CLIENT_LIST(WINDOW)" in output("xprop", "-root", "_NET_CLIENT_LIST"),
                     "private WM not ready", timeout=30)
            with fixture_process(["stdbuf", "-oL", "xev", "-name", "LoopbackFixture",
                                  "-geometry", "420x240+50+50", "-event", "keyboard", "-event", "button"], stdout=stream):
                wait_for(lambda: "LoopbackFixture" in output("wmctrl", "-l"), "window not mapped by Openbox", timeout=30)
                def window():
                    return next((w for w in test.tool("desktop_windows")["windows"]
                                 if w["title"] == "LoopbackFixture"), None)
                wid = wait_for(window, "event fixture window not visible")["window_id"]
                test.tool("desktop_activate_window", window_id=wid)
                test.assertEqual(int(output("xdotool", "getactivewindow")), int(wid, 0))
                geometry = dict(line.split("=", 1) for line in output("xdotool", "getwindowgeometry", "--shell", wid).splitlines())
                test.tool("desktop_click", x=int(geometry["X"]) + 100, y=int(geometry["Y"]) + 80)
                test.tool("desktop_type", text="abc")
                test.tool("desktop_key", keys="Return")
                wait_for(lambda: "Return" in events.read_text(), "key event missing")
                log = events.read_text()
                test.assertIn("ButtonPress event", log)
                for letter in "abc":
                    test.assertIn(f", {letter})", log)
                test.exercised.add("desktop_screenshot")
                response = call_tool(test.client, test.headers, "desktop_screenshot")
                result = response.json()["result"]
                if result.get("isError"):
                    test.fail(tool_text(response))
                content = result["content"][0]
                test.assertEqual(content["type"], "image")
                image = base64.b64decode(content["data"], validate=True)
                test.assertEqual(image[:8], b"\x89PNG\r\n\x1a\n")
                test.assertEqual(tuple(int.from_bytes(image[i:i + 4], "big") for i in (16, 20)), (1024, 768))


def ssh_case(test):
    verify_namespace()
    import asyncssh

    # An inert, single-use SSH server. No subprocess or command evaluation on
    # the server side. Only the known probe and exact literal test are accepted.
    from ssh_targets import _PROBE_SCRIPT, SSHTargetStore
    import shlex
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    client_key = asyncssh.generate_private_key("ssh-ed25519")
    key_path = test.root / "fixture_key"
    key_path.write_bytes(client_key.export_private_key())
    key_path.chmod(0o600)
    allow = client_key.convert_to_public()
    requests = []

    class Peer(asyncssh.SSHServer):
        def begin_auth(self, username):
            return True

        def public_key_auth_supported(self):
            return True

        def validate_public_key(self, username, key):
            return username == "fixture" and key == allow

    command = "printf verified"
    expected = SSHTargetStore._remote_command(command, None)

    async def receive(process):
        requests.append(process.command)
        if process.command == "sh -c " + shlex.quote(_PROBE_SCRIPT):
            process.stdout.write("__LB_HOSTNAME=isolated\n__LB_UNAME=Linux 6.8 aarch64\n"
                                 "__LB_OS=fixture\n__LB_USER=fixture\n__LB_HOME=/home/fixture\n__LB_END=1\n")
        elif process.command == expected:
            process.stdout.write("verified")
        else:
            process.exit(2)
            return
        process.exit(0)

    async def exercise():
        async with await asyncssh.create_server(Peer, "127.0.0.1", 0, server_host_keys=[host_key],
                                                process_factory=receive) as listener:
            port = listener.get_port()
            ssh_dir = Path.home() / ".ssh"
            ssh_dir.mkdir(mode=0o700, exist_ok=True)
            known = ssh_dir / "known_hosts"
            old = known.read_bytes() if known.exists() else None
            known.write_bytes(f"[127.0.0.1]:{port} ".encode() + host_key.export_public_key())
            store = test.server.CTX.ssh
            name = "fixture-ssh"
            store.upsert(name=name, host="127.0.0.1", port=port, user="fixture", via="lan", identity_file=str(key_path))
            try:
                with patch.dict(os.environ, {"PATH": "/fixture-ssh:" + os.environ["PATH"]}):
                    probe = await asyncio.to_thread(store.probe, name)
                    test.assertEqual(probe["status"], "healthy", probe)
                    route = await asyncio.to_thread(test.tool, "route_recommend", machine_id="ssh:" + name, command=command)
                    test.assertEqual(route["selected"]["id"], "ssh:" + name)
                    result = await asyncio.to_thread(test.tool, "ssh_execute", target=name, command=command)
                    test.assertEqual(result["returncode"], 0, result)
                    test.assertEqual(result["stdout"], "verified")
                    test.assertEqual(requests, ["sh -c " + shlex.quote(_PROBE_SCRIPT), expected])
            finally:
                store.remove(name)
                if old is None:
                    known.unlink(missing_ok=True)
                    test.assertFalse(known.exists())
                else:
                    known.write_bytes(old)
                    test.assertEqual(known.read_bytes(), old)

    async def bounded():
        async with asyncio.timeout(45):
            await exercise()
    asyncio.run(bounded())

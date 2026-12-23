"""Interactive local installation and failure recovery inside isolated-tests.sh."""
from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import pty
import select
import signal
import subprocess
import time
from urllib.request import urlopen


def require(value, label):
    if not value:
        raise RuntimeError(label)
    print("PASS", label, flush=True)


def interactive(cancel=False):
    """Read actual prompts. Keep one-time credentials out of captured evidence."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execv("./install.sh", ["./install.sh"])
    expected = [(b"> ", b"1\n"), (b"> ", b"1\n"), (b"before login?", b"n\n"),
                (b"Browser policy stays disabled by default.", b"n\n")]
    data, progress, cursor = b"", 0, 0
    start = time.monotonic()
    try:
        while True:
            if time.monotonic() - start > 180:
                os.kill(pid, signal.SIGTERM)
                raise TimeoutError(f"Installer timed out after {progress} prompt(s)")
            if not select.select([fd], [], [], 1)[0]:
                continue
            try:
                block = os.read(fd, 8192)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    break
                raise
            if not block:
                break
            data += block
            if progress < len(expected):
                marker, reply = expected[progress]
                found = data.find(marker, cursor)
                if found >= 0:
                    cursor = found + len(marker)
                    os.write(fd, b"\x03" if cancel else reply)
                    progress += 1
        rc = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    finally:
        os.close(fd)
    if cancel:
        require(progress == 1 and rc != 0, "installer interrupted at its first prompt")
    else:
        if rc:
            # Never forward raw terminal output, even on a failed installation.
            raise RuntimeError(f"Installer returned {rc} after {progress} prompts")
        require(progress == len(expected), "Bash and Python received interactive responses")
        require(b"Generated dashboard account." in data and b"Generated connector setup key." in data,
                "one-time dashboard and connector credentials presented")
        print(f"Cold install elapsed {time.monotonic() - start:.2f}s", flush=True)


def main():
    if (os.getenv("HOST_NET_NS") in (None, os.readlink("/proc/self/ns/net")) or
            os.getenv("PIP_NO_INDEX") != "1" or Path.home() != Path("/home/loopback-test") or
            os.getenv("LOOPBACK_SERVICE_MANAGER") != "none" or Path.cwd() != Path("/work/source")):
        raise SystemExit("Use scripts/isolated-tests.sh with --wheelhouse in a disposable account")
    cfg = Path.home() / ".config/loopback"
    cli = Path.home() / ".local/bin/loopback"
    def run(*args, expected=0):
        result = subprocess.run([cli, *args], capture_output=True, timeout=180, stdin=subprocess.DEVNULL)
        if result.returncode != expected:
            raise RuntimeError(f"{args[0]} returned {result.returncode}, expected {expected}. Output suppressed.")
        return result.stdout

    def health():
        with urlopen("http://127.0.0.1:2026/healthz", timeout=5) as stream:
            return json.load(stream)["version"]

    interactive(cancel=True)
    require(not cfg.exists(), "cancellation left no configuration")
    try:
        interactive()
        original = health()
        report = json.loads((cfg / "install-report.json").read_text())
        require(report["ok"] and report["readiness"]["local"] == "PASS", "real gateway health and MCP initialize")
        require(report["readiness"]["client_authorization"] == "UNKNOWN", "no unearned client authorization")
        preserved = {k: (cfg / k).read_bytes() for k in ("token", "oauth-signing.key", "policy.json")}
        require(all(value.strip() not in (cfg / "install-report.json").read_bytes() for value in preserved.values()),
                "no persisted credentials in installer report")
        run("doctor", "--deep", "--json")
        require(b"Generated dashboard account." not in run("install", "--source", ".", "--non-interactive"),
                "repeat install preserves account")
        version = Path("runtime/version.py")
        version.write_text(version.read_text().replace(f'VERSION = "{original}"', 'VERSION = "88.0.1"'))
        run("upgrade", "--source", ".", "--yes")
        require(health() == "88.0.1", "upgrade served the new fixture version")
        run("rollback", "--yes")
        require(health() == original, "rollback served the original version")
        with Path("requirements.txt").open("a") as stream:
            stream.write("\nloopback-unavailable-test-package==9.9.9\n")
        run("upgrade", "--source", ".", "--yes", expected=1)
        require(health() == original, "unavailable package restored the earlier service")
        require(all((cfg / k).read_bytes() == data for k, data in preserved.items()),
                "credentials and restricted policy survived reinstall, upgrade and rollback")
    finally:
        if cli.exists():
            subprocess.run([cli, "down"], capture_output=True, timeout=45)


if __name__ == "__main__":
    main()

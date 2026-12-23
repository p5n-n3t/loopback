"""Drive the real bash entry point in a PTY with harmless dependencies."""
from __future__ import annotations

import os
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux interactive bootstrap")
class BootstrapShellTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "runtime").mkdir()
        self.script = self.root / "install.sh"
        shutil.copy2(Path(__file__).parents[1] / "install.sh", self.script)
        (self.root / "runtime/cli.py").write_text(
            'import os, sys\nprint("handoff", *sys.argv[1:])\n'
            'if "--non-interactive" not in sys.argv: print("stage1 answer",input())\n')
        # All network and privilege commands are test shims. A discovered CLI
        # only records an explicit call. No test may reach a real package manager.
        for cmd in ("curl", "sudo", "apt-get", "tailscale", "cloudflared", "doas", "dnf", "rpm", "yum", "brew"):
            self.stub(cmd, 'echo "$0 $*" >>"$HOME/calls"; exit 13')
        for cmd in ("python3.13", "python3.12", "python3.11", "python3"):
            self.stub(cmd, f'if [ "$1" = - ]; then cat >/dev/null; exit 0; fi\nexec "{sys.executable}" "$@"')

    def stub(self, cmd, body):
        path = self.root / cmd
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o700)

    def run_case(self, args, response=None, expected=0):
        import pty
        env = {"HOME": str(self.root), "PATH": str(self.root) + ":/usr/bin:/bin", "LC_ALL": "C"}
        master, slave = pty.openpty()
        try:
            if response is not None:
                os.write(master, response.encode())
            proc = subprocess.run(["bash", str(self.script), *args], env=env, cwd=self.root,
                                  stdin=slave if response is not None else subprocess.DEVNULL,
                                  capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, expected, proc.stdout + proc.stderr)
            self.assertFalse((self.root / "calls").exists(), "unexpected external operation")
            return proc.stdout + proc.stderr
        finally:
            os.close(slave)
            os.close(master)

    def test_both_selected_before_venv_handoff(self):
        output = self.run_case([], "4\nfixture-stage1\n")
        self.assertIn("--ingress both", output)
        self.assertIn("stage1 answer fixture-stage1", output)
        self.assertLess(output.index("cloudflared present"), output.index("handoff"))
        self.assertLess(output.index("tailscale present"), output.index("handoff"))

    def test_default_local_and_flags_skip_prompt(self):
        default = self.run_case([], "\nfixture-stage1\n")
        self.assertIn("--ingress local", default)
        explicit = self.run_case(["--ingress", "cloudflare"], "fixture-stage1\n")
        self.assertIn("stage1 answer fixture-stage1", explicit)
        self.assertEqual(explicit.count("--ingress cloudflare"), 1)
        unattended = self.run_case(["--non-interactive"])
        self.assertIn("handoff install --non-interactive", unattended)

    def test_invalid_or_missing_ingress_stops_before_packages(self):
        for args in (["--ingress"], ["--ingress=other"], ["--ingress", "--yes"]):
            with self.subTest(args=args):
                self.assertNotIn("handoff", self.run_case(args, expected=2))
        self.assertNotIn("handoff", self.run_case([], "9\n", expected=2))

    def test_help_is_available_when_streamed(self):
        result = subprocess.run(["bash", "-s", "--", "--help"], cwd=self.root, input=self.script.read_text(),
                                text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertIn("--ingress", result.stdout)

    def streamed(self, *, checksum="ok", tty=False):
        import fcntl
        import pty
        import termios
        name = "loopback-v4.0.0"
        archive = self.root / f"{name}.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(self.root / "runtime", arcname=name + "/runtime")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        sums = {"ok": f"{digest}  {archive.name}", "bad": f"{'f' * 64}  {archive.name}",
                "suffix": f"{digest}  other-{archive.name}"}
        (self.root / "SHA256SUMS").write_text(sums[checksum] + "\n")
        self.stub("curl", 'while [ "$#" -gt 0 ]; do if [ "$1" = "-o" ]; then '
                  'cp "$HOME/$2" "$2"; exit $?; fi; shift; done; exit 22')
        # A file named bash in the working directory must not become the source root.
        (self.root / "bash").write_text("unrelated")
        master, slave = pty.openpty()
        try:
            def terminal():
                os.setsid()
                if tty:
                    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
            if tty:
                os.write(master, b"4\nanswer-on-tty\n")
            env = {"HOME": str(self.root), "PATH": str(self.root) + ":/usr/bin:/bin", "LOOPBACK_VERSION": "4.0.0"}
            return subprocess.run(["/bin/bash", "-s"], input=self.script.read_text(), text=True, env=env,
                                  cwd=self.root, capture_output=True, timeout=12, preexec_fn=terminal, pass_fds=(slave,))
        finally:
            os.close(master)
            os.close(slave)

    def test_streamed_program_reads_prompts_from_controlling_terminal(self):
        result = self.streamed(tty=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("verified loopback-v4.0.0.tar.gz", result.stdout)
        self.assertIn("--ingress both", result.stdout)
        self.assertIn("stage1 answer answer-on-tty", result.stdout)

    def test_without_terminal_no_program_input_reaches_installer(self):
        result = self.streamed()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("handoff install --non-interactive", result.stdout)

    def test_release_digest_must_match_exact_archive(self):
        for checksum in ("bad", "suffix"):
            with self.subTest(checksum=checksum):
                result = self.streamed(checksum=checksum)
                self.assertEqual(result.returncode, 1)
                self.assertIn("checksum verification FAILED", result.stderr)
                self.assertNotIn("handoff", result.stdout)

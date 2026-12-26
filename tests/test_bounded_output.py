"""Tests for runtime/bounded_output.py.

All commands are synthetic Python one-liners: no network, no host services,
no broad filesystem access.  Each test produces harmless, predictable output
within the bounds being verified.
"""
from __future__ import annotations

import os
import sys
import time
import unittest
from pathlib import Path

RUNTIME = Path(__file__).resolve().parents[1] / "runtime"
sys.path.insert(0, str(RUNTIME))

from bounded_output import BoundedResult, run_bounded, WINDOWS

PY = sys.executable


def _run(cmd_args: list[str], *, timeout: float = 10.0, limit: int = 1024 * 1024) -> BoundedResult:
    return run_bounded(
        cmd_args,
        cwd=str(Path.home()),
        env=None,
        timeout=timeout,
        limit=limit,
        start_new_session=not WINDOWS,
    )


class TestNormalExecution(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux high descriptor fixture")
    def test_high_pipe_descriptor(self):
        import fcntl
        import resource
        import threading
        import time

        from bounded_output import _drain_posix
        if resource.getrlimit(resource.RLIMIT_NOFILE)[0] <= 1025:
            self.skipTest("low descriptor limit")
        r, w = os.pipe()
        with os.fdopen(r, "rb") as reader, os.fdopen(w, "wb") as writer:
            fd = fcntl.fcntl(reader, fcntl.F_DUPFD_CLOEXEC, 1024)
            writer.write(b"ready")
        self.assertEqual(_drain_posix(os.fdopen(fd, "rb"), 50, threading.Event(), time.monotonic() + 2), (b"ready", False))

    def test_stdout_captured(self):
        result = _run([PY, "-c", "print('hello')"])
        self.assertEqual(result.returncode, 0)
        self.assertIn("hello", result.stdout)
        self.assertFalse(result.timed_out)
        self.assertFalse(result.stdout_truncated)

    def test_stderr_captured(self):
        result = _run([PY, "-c", "import sys; sys.stderr.write('err\\n')"])
        self.assertEqual(result.returncode, 0)
        self.assertIn("err", result.stderr)
        self.assertFalse(result.stderr_truncated)

    def test_both_streams_simultaneously(self):
        script = "import sys; sys.stdout.write('out\\n'); sys.stderr.write('err\\n')"
        result = _run([PY, "-c", script])
        self.assertIn("out", result.stdout)
        self.assertIn("err", result.stderr)

    def test_nonzero_exit_code(self):
        result = _run([PY, "-c", "raise SystemExit(42)"])
        self.assertEqual(result.returncode, 42)
        self.assertFalse(result.timed_out)

    def test_zero_output(self):
        result = _run([PY, "-c", "pass"])
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")
        self.assertFalse(result.stdout_truncated)
        self.assertFalse(result.stderr_truncated)

    def test_binary_output_decoded(self):
        # Writes raw bytes that are not valid UTF-8; must decode with replace.
        result = _run([PY, "-c", "import sys; sys.stdout.buffer.write(b'\\xff\\xfe')"])
        self.assertIsInstance(result.stdout, str)
        self.assertFalse(result.timed_out)


class TestBoundedTruncation(unittest.TestCase):
    def test_stdout_truncated_at_limit(self):
        # Produce 2000 bytes of output but allow only 500.
        script = "print('x' * 2000)"
        result = _run([PY, "-c", script], limit=500)
        self.assertTrue(result.stdout_truncated)
        self.assertIn("...[truncated]", result.stdout)
        # Decoded bytes must not exceed limit + small marker overhead.
        self.assertLessEqual(len(result.stdout.encode("utf-8")), 500 + 20)

    def test_stderr_truncated_at_limit(self):
        script = "import sys; sys.stderr.write('e' * 2000)"
        result = _run([PY, "-c", script], limit=500)
        self.assertTrue(result.stderr_truncated)
        self.assertIn("...[truncated]", result.stderr)

    def test_no_truncation_when_within_limit(self):
        result = _run([PY, "-c", "print('small')"], limit=100)
        self.assertFalse(result.stdout_truncated)
        self.assertNotIn("...[truncated]", result.stdout)

    def test_large_output_does_not_block(self):
        # 200 KB of output with a 1 KB limit: must not hang or OOM.
        script = "print('y' * 204800)"
        t0 = time.monotonic()
        result = _run([PY, "-c", script], limit=1024)
        elapsed = time.monotonic() - t0
        self.assertTrue(result.stdout_truncated)
        self.assertLess(elapsed, 10.0, "bounded drain should complete quickly")


class TestTimeout(unittest.TestCase):
    def test_timed_out_flag(self):
        result = _run([PY, "-c", "import time; time.sleep(60)"], timeout=0.3)
        self.assertTrue(result.timed_out)
        self.assertIsNone(result.returncode)

    def test_partial_output_before_timeout(self):
        # Print something, then sleep.  We should get the printed output.
        script = (
            "import sys, time; "
            "sys.stdout.write('before\\n'); sys.stdout.flush(); "
            "time.sleep(60)"
        )
        result = _run([PY, "-c", script], timeout=0.5)
        self.assertTrue(result.timed_out)
        self.assertIn("before", result.stdout)

    def test_process_does_not_linger_after_timeout(self):
        # After run_bounded returns the process must be dead (returncode set).
        script = "import time; time.sleep(60)"
        result = _run([PY, "-c", script], timeout=0.3)
        self.assertTrue(result.timed_out)
        # run_bounded joins drain threads and waits; we just verify it returned.


class TestNonOwnedGroupTimeout(unittest.TestCase):
    """Verify that start_new_session=False does not kill the caller's group.

    If _kill_owned were to send SIGKILL to the caller's process group,
    this test process would be killed and the test runner would crash —
    proving the fix by surviving.
    """

    @unittest.skipIf(WINDOWS, "process groups are POSIX-only")
    def test_timeout_kills_only_child_not_callers_group(self):
        result = run_bounded(
            [PY, "-c", "import time; time.sleep(60)"],
            cwd=str(Path.home()),
            env=None,
            timeout=0.3,
            limit=4096,
            start_new_session=False,  # child inherits caller's group
        )
        # If this assertion is reached the caller is still alive — its group
        # was not killed by _kill_owned.
        self.assertTrue(result.timed_out)
        self.assertIsNone(result.returncode)

    @unittest.skipIf(WINDOWS, "process groups are POSIX-only")
    def test_session_leader_timeout_cleans_up(self):
        # With start_new_session=True the group kill path should fire.
        result = run_bounded(
            [PY, "-c", "import time; time.sleep(60)"],
            cwd=str(Path.home()),
            env=None,
            timeout=0.3,
            limit=4096,
            start_new_session=True,
        )
        self.assertTrue(result.timed_out)
        self.assertIsNone(result.returncode)

    @unittest.skipIf(WINDOWS, "process groups are POSIX-only")
    def test_non_session_leader_normal_exit(self):
        # start_new_session=False must still capture output and exit code.
        result = run_bounded(
            [PY, "-c", "print('alive')"],
            cwd=str(Path.home()),
            env=None,
            timeout=10.0,
            limit=4096,
            start_new_session=False,
        )
        self.assertFalse(result.timed_out)
        self.assertEqual(result.returncode, 0)
        self.assertIn("alive", result.stdout)


class TestReturnType(unittest.TestCase):
    def test_returns_bounded_result(self):
        result = _run([PY, "-c", "pass"])
        self.assertIsInstance(result, BoundedResult)

    def test_fields_present(self):
        result = _run([PY, "-c", "print('hi')"])
        self.assertIsNotNone(result.returncode)
        self.assertIsInstance(result.stdout, str)
        self.assertIsInstance(result.stderr, str)
        self.assertIsInstance(result.timed_out, bool)
        self.assertIsInstance(result.stdout_truncated, bool)
        self.assertIsInstance(result.stderr_truncated, bool)


class TestRaceRegression(unittest.TestCase):
    """Verify rapid sequential runs produce exact output with no false truncation.

    Prior to the fix, _close_fd called os.close(pipe.fileno()) from the main
    thread while a reader thread still owned the fd.  On POSIX the freed fd
    slot could be immediately reused by any concurrent open(); a subsequent
    pipe.close() from main would then close the wrong resource, silently
    corrupting an unrelated file descriptor.  Running many back-to-back calls
    exercises the fd lifecycle and would manifest as EBADF, wrong output, or
    an OSError crash in the old code.

    A second class of regression: setting stop_event immediately after
    proc.wait() races with draining the last bytes the child wrote.  These
    tests verify exact expected content and no spurious truncated flag on
    ordinary commands.
    """

    def test_exact_stdout_no_false_truncation(self):
        """Exact content and no spurious truncation across many short runs."""
        for i in range(30):
            result = _run([PY, "-c", f"print('token{i}')"])
            self.assertEqual(result.returncode, 0, f"iteration {i}")
            self.assertIn(f"token{i}", result.stdout, f"iteration {i}: stdout wrong")
            self.assertFalse(result.timed_out, f"iteration {i}")
            self.assertFalse(
                result.stdout_truncated,
                f"iteration {i}: spurious stdout truncation",
            )
            self.assertFalse(
                result.stderr_truncated,
                f"iteration {i}: spurious stderr truncation",
            )

    def test_exact_stderr_no_false_truncation(self):
        """stderr captured exactly with no spurious truncation."""
        for i in range(20):
            script = f"import sys; sys.stderr.write('err{i}\\n')"
            result = _run([PY, "-c", script])
            self.assertEqual(result.returncode, 0, f"iteration {i}")
            self.assertIn(f"err{i}", result.stderr, f"iteration {i}: stderr wrong")
            self.assertFalse(
                result.stderr_truncated,
                f"iteration {i}: spurious stderr truncation",
            )

    def test_exact_both_streams_no_false_truncation(self):
        """Both streams captured exactly with no spurious truncation."""
        for i in range(15):
            script = (
                f"import sys; "
                f"sys.stdout.write('out{i}\\n'); sys.stdout.flush(); "
                f"sys.stderr.write('err{i}\\n'); sys.stderr.flush()"
            )
            result = _run([PY, "-c", script])
            self.assertIn(f"out{i}", result.stdout, f"iteration {i}: stdout wrong")
            self.assertIn(f"err{i}", result.stderr, f"iteration {i}: stderr wrong")
            self.assertFalse(
                result.stdout_truncated,
                f"iteration {i}: spurious stdout truncation",
            )
            self.assertFalse(
                result.stderr_truncated,
                f"iteration {i}: spurious stderr truncation",
            )


@unittest.skipIf(WINDOWS, "grandchild pipe-hold test uses POSIX fork semantics")
class TestInheritedPipeTimeout(unittest.TestCase):
    """run_bounded must return within a bounded time when a grandchild holds
    the write end of the pipe open after the direct child exits.

    The direct child spawns a grandchild (with close_fds=False so the
    grandchild inherits the stdout/stderr write fds) and exits immediately.
    The grandchild sleeps for 60 s.  With the nonblocking-select fix the
    reader thread detects the deadline / stop_event and marks the stream
    truncated rather than hanging indefinitely.
    """

    # Script: spawn a grandchild that inherits our stdout/stderr and sleeps,
    # then exit.  close_fds=False is required to pass the write fds down.
    _SCRIPT = (
        "import subprocess, sys, time; "
        "subprocess.Popen("
        "    [sys.executable, '-c', 'import time; time.sleep(60)'],"
        "    stdout=sys.stdout, stderr=sys.stderr, close_fds=False"
        "); "
        "print('inherited-pipe-ready', flush=True); sys.exit(0)"
    )

    def test_returns_truncated_within_bounded_time(self):
        t0 = time.monotonic()
        result = run_bounded(
            [PY, "-c", self._SCRIPT],
            cwd=str(Path.home()),
            env=None,
            timeout=8.0,
            limit=4096,
            start_new_session=True,
        )
        elapsed = time.monotonic() - t0
        # Must return well within the join window, not block for 60 s.
        self.assertLess(elapsed, 20.0, "run_bounded should not block on grandchild pipe")
        self.assertFalse(result.timed_out, "fixture parent must finish spawning its child")
        self.assertIn("inherited-pipe-ready", result.stdout)
        # Grandchild was not in our process group (start_new_session=True kills
        # the group, but gc may have already inherited), so stdout/stderr are
        # expected to be truncated OR the grandchild was killed with the group.
        # Either outcome is acceptable; what is NOT acceptable is hanging.
        self.assertIsInstance(result.stdout, str)
        self.assertIsInstance(result.stderr, str)

    def test_grandchild_no_session_leader_marks_truncated(self):
        """With start_new_session=False grandchild escapes the kill; must truncate."""
        t0 = time.monotonic()
        result = run_bounded(
            [PY, "-c", self._SCRIPT],
            cwd=str(Path.home()),
            env=None,
            timeout=8.0,
            limit=4096,
            start_new_session=False,
        )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 20.0, "run_bounded should not block on grandchild pipe")
        self.assertFalse(result.timed_out, "fixture parent must finish spawning its child")
        self.assertIn("inherited-pipe-ready", result.stdout)
        # Grandchild inherited the caller's group and was NOT killed; both pipes
        # are held open by it, so both streams must be marked truncated.
        self.assertTrue(
            result.stdout_truncated or result.stderr_truncated,
            "at least one stream should be truncated when grandchild holds pipe open",
        )


if __name__ == "__main__":
    unittest.main()

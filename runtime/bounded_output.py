"""Bounded subprocess output capture without unbounded in-memory accumulation.

Drains stdout and stderr concurrently in background threads, capping each
stream at ``limit`` bytes.  After the limit is reached the pipe is still
drained (so the child never blocks on a full pipe buffer) but the extra
bytes are silently discarded.

On timeout the child is killed via ``_kill_owned``.  The kill strategy
depends on ``start_new_session``:
- ``True``  — the child is its own session/group leader (pgid == pid);
              we verify this and send SIGKILL to the whole process group,
              so shells and their children also die.
- ``False`` — the child inherited the caller's process group; we send
              SIGKILL *only to the child process*, never to the group,
              to avoid killing unrelated processes in the caller's group.

Pipe fd ownership: each reader thread owns its pipe end exclusively.  The
main thread must NEVER call close() or os.close() on a pipe that a reader
thread may be reading.  On POSIX, calling os.close(fd) from a different
thread is unsafe in two ways: (1) a blocking read() on that fd may not be
interrupted at all; (2) the fd slot freed by os.close() can immediately be
reused by any concurrent open(), so a later pipe.close() from main would
then close the wrong resource.

On POSIX each reader sets its fd to O_NONBLOCK and loops with poll(),
polling a ``threading.Event`` every ``_POLL_INTERVAL`` seconds so it exits
promptly when the main thread signals it.  The thread closes its own fd in
its finally block.

On Windows ReadFile on a named-pipe handle returns ERROR_BROKEN_PIPE when
the write end closes, which is sufficient for the normal case.  For the
grandchild-holds-write-end case the reader threads are daemon threads; the
main thread joins with a timeout, marks output truncated if the thread has
not finished, and does NOT close the pipes from outside.  The daemon thread
continues to drain in the background and closes the pipe when the write end
eventually closes or when the process exits.  Live daemon-reader count is
bounded at two per call; the truncated flags surface the residual state.

Residual limitation on POSIX with start_new_session=True: a grandchild that
escapes to a new session (double-fork daemon) is not in the killed process
group.  The reader marks the stream truncated when the deadline expires and
closes its fd, causing the grandchild to receive SIGPIPE/EPIPE on its next
write.  For containment beyond this, the caller should use a cgroup or
Landlock/seccomp sandbox.
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from typing import NamedTuple

WINDOWS = sys.platform.startswith("win")
_DRAIN_JOIN_SECONDS = 5.0
_READ_CHUNK = 8192
# How often the POSIX select loop re-checks stop_event and the deadline.
_POLL_INTERVAL = 0.05

if not WINDOWS:
    import fcntl as _fcntl
    import select as _select_mod


class BoundedResult(NamedTuple):
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool
    stdout_truncated: bool
    stderr_truncated: bool


def _drain_posix(
    pipe,
    limit: int,
    stop_event: threading.Event,
    deadline: float,
) -> tuple[bytes, bool]:
    """POSIX reader: non-blocking fd + poll loop.

    Thread owns *pipe* and closes it.  Main thread must not touch *pipe*.
    """
    fd = pipe.fileno()
    try:
        flags = _fcntl.fcntl(fd, _fcntl.F_GETFL)
        _fcntl.fcntl(fd, _fcntl.F_SETFL, flags | os.O_NONBLOCK)
    except OSError:
        pass

    chunks: list[bytes] = []
    total = 0
    truncated = False
    over_limit = False

    try:
        # select() rejects fds >= FD_SETSIZE, prematurely closing the pipe
        # and killing writers with SIGPIPE on busy gateways.
        poller = _select_mod.poll() if hasattr(_select_mod, "poll") else None
        if poller is not None:
            poller.register(fd, _select_mod.POLLIN)
        while True:
            if stop_event.is_set():
                if not over_limit:
                    truncated = True
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                if not over_limit:
                    truncated = True
                break

            try:
                wait = min(_POLL_INTERVAL, remaining)
                if poller is not None:
                    readable = poller.poll(max(1, int(wait * 1000)))
                else:
                    readable, _, _ = _select_mod.select([fd], [], [], wait)
            except (ValueError, OSError):
                break
            if not readable:
                continue

            try:
                chunk = os.read(fd, _READ_CHUNK)
            except BlockingIOError:
                continue
            except OSError:
                break

            if not chunk:  # EOF
                break

            if over_limit:
                # Keep draining to unblock the child; don't store.
                continue

            if total + len(chunk) > limit:
                keep = limit - total
                if keep > 0:
                    chunks.append(chunk[:keep])
                truncated = True
                over_limit = True
                continue

            chunks.append(chunk)
            total += len(chunk)
    finally:
        # Thread owns this fd; close here — never from the main thread.
        try:
            pipe.close()
        except OSError:
            pass

    return b"".join(chunks), truncated


def _drain_windows(
    pipe,
    limit: int,
    stop_event: threading.Event,
    deadline: float,  # noqa: ARG001 — checked between chunks only
) -> tuple[bytes, bool]:
    """Windows reader: blocking reads in a daemon thread.

    Thread owns *pipe* and closes it.  Main thread must not touch *pipe*.
    ``stop_event`` and ``deadline`` are checked between chunks; if the
    thread is blocked inside ReadFile they take effect only once data
    arrives or the write end closes.  The main thread should join with a
    timeout and mark output truncated if the thread has not finished.
    """
    chunks: list[bytes] = []
    total = 0
    truncated = False
    over_limit = False

    try:
        while True:
            if stop_event.is_set():
                if not over_limit:
                    truncated = True
                break
            if time.monotonic() >= deadline:
                if not over_limit:
                    truncated = True
                break
            try:
                chunk = pipe.read(_READ_CHUNK)
            except OSError:
                break
            if not chunk:
                break
            if over_limit:
                continue
            if total + len(chunk) > limit:
                keep = limit - total
                if keep > 0:
                    chunks.append(chunk[:keep])
                truncated = True
                over_limit = True
                continue
            chunks.append(chunk)
            total += len(chunk)
    finally:
        try:
            pipe.close()
        except OSError:
            pass

    return b"".join(chunks), truncated


def _drain(
    pipe,
    limit: int,
    stop_event: threading.Event,
    deadline: float,
) -> tuple[bytes, bool]:
    if WINDOWS:
        return _drain_windows(pipe, limit, stop_event, deadline)
    return _drain_posix(pipe, limit, stop_event, deadline)


def _kill_owned(proc: subprocess.Popen, *, is_session_leader: bool) -> None:
    """Kill *proc* without touching any process group we do not own.

    ``is_session_leader=True`` means the child was started with
    ``start_new_session=True`` and is therefore its own session/group
    leader (pgid == pid).  We verify this before sending ``SIGKILL`` to
    the group.  When ``is_session_leader=False`` the child may share the
    caller's process group; we send ``SIGKILL`` only to the child so we
    never kill unrelated processes.
    """
    if WINDOWS:
        try:
            proc.kill()
        except OSError:
            pass
        return

    killed_via_group = False
    if is_session_leader:
        try:
            pgid = os.getpgid(proc.pid)
            if pgid == proc.pid:
                os.killpg(pgid, signal.SIGKILL)
                killed_via_group = True
        except OSError:
            pass

    if not killed_via_group:
        try:
            proc.kill()
        except OSError:
            pass

    try:
        proc.wait(timeout=_DRAIN_JOIN_SECONDS)
    except subprocess.TimeoutExpired:
        pass


def run_bounded(
    argv: list[str],
    *,
    cwd: str,
    env: dict | None,
    timeout: float,
    limit: int,
    preexec_fn=None,
    start_new_session: bool = False,
) -> BoundedResult:
    """Run *argv* with per-stream output bounded to *limit* bytes.

    Parameters mirror the relevant subset of ``subprocess.Popen``.
    ``preexec_fn`` and ``start_new_session`` are ignored on Windows.

    Returns a :class:`BoundedResult` with decoded text fields; each stream
    already has ``\\n...[truncated]`` appended when it was cut short.
    """
    popen_kwargs: dict = {
        "cwd": cwd,
        "env": env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    if not WINDOWS:
        popen_kwargs["preexec_fn"] = preexec_fn
        popen_kwargs["start_new_session"] = start_new_session

    proc = subprocess.Popen(argv, **popen_kwargs)

    # Safety-net deadline for the grandchild-holds-write-end case.  Threads
    # exit naturally on EOF (normal path); the deadline and stop_event are
    # only needed when a grandchild keeps the write end alive past the join.
    # Budget: process timeout + two full join windows + a small margin.
    drain_deadline = time.monotonic() + timeout + 2 * _DRAIN_JOIN_SECONDS + 1.0
    stop_event = threading.Event()

    out_buf: list[bytes] = []
    err_buf: list[bytes] = []
    out_trunc: list[bool] = [False]
    err_trunc: list[bool] = [False]

    def _read(pipe, buf: list[bytes], trunc: list[bool]) -> None:
        data, did_trunc = _drain(pipe, limit, stop_event, drain_deadline)
        buf.append(data)
        trunc[0] = did_trunc

    # daemon=True: on Windows a thread blocked in ReadFile when a grandchild
    # holds the write end will not block process exit.
    t_out = threading.Thread(
        target=_read, args=(proc.stdout, out_buf, out_trunc), daemon=True
    )
    t_err = threading.Thread(
        target=_read, args=(proc.stderr, err_buf, err_trunc), daemon=True
    )
    t_out.start()
    t_err.start()

    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_owned(proc, is_session_leader=start_new_session)
    finally:
        # Phase 1 — EOF-drain grace: give readers time to drain the bytes the
        # child wrote before its write end closed naturally.  Normal commands
        # finish here; stop_event is NOT set so no spurious truncation occurs.
        # Both joins share a single wall-clock deadline to bound total latency.
        phase1_end = time.monotonic() + _DRAIN_JOIN_SECONDS
        t_out.join(timeout=max(0.0, phase1_end - time.monotonic()))
        t_err.join(timeout=max(0.0, phase1_end - time.monotonic()))

        # Phase 2 — forced stop: only reached when at least one reader is still
        # alive, meaning a grandchild holds the write end open.  Signal readers
        # and give them a few select-poll intervals to notice.  On POSIX the
        # select loop wakes within _POLL_INTERVAL; on Windows this is
        # best-effort (read may be blocked).
        if t_out.is_alive() or t_err.is_alive():
            stop_event.set()
            phase2_window = _POLL_INTERVAL * 4
            t_out.join(timeout=phase2_window)
            t_err.join(timeout=phase2_window)

        # Threads still alive after both phases: daemon threads will drain and
        # close the pipe in the background.  Mark output incomplete; do NOT
        # close the pipe from main to avoid fd-reuse races.
        if t_out.is_alive():
            out_trunc[0] = True
        if t_err.is_alive():
            err_trunc[0] = True

    returncode = None if timed_out else proc.returncode
    stdout_bytes = out_buf[0] if out_buf else b""
    stderr_bytes = err_buf[0] if err_buf else b""

    stdout_text = stdout_bytes.decode("utf-8", "replace")
    stderr_text = stderr_bytes.decode("utf-8", "replace")
    if out_trunc[0]:
        stdout_text += "\n...[truncated]"
    if err_trunc[0]:
        stderr_text += "\n...[truncated]"

    return BoundedResult(
        returncode=returncode,
        stdout=stdout_text,
        stderr=stderr_text,
        timed_out=timed_out,
        stdout_truncated=out_trunc[0],
        stderr_truncated=err_trunc[0],
    )

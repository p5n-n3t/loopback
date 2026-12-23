"""Bounded resource admission and disk pressure assessment.

Pre-dispatch contract
---------------------
Every code path that is about to allocate a job, terminal, or comparable
long-lived resource **must** call :func:`admit` before creating any OS
resource.  The call is read-only and synchronous; it never starts, stops, or
modifies any resource.  It returns an :class:`AdmissionResult` whose
``allowed`` field is ``True`` only when all checks pass.

Disk assessment
---------------
:func:`assess_disk` returns a :class:`DiskPressure` snapshot for a given
path.  It measures free bytes, inode availability, and optionally SQLite WAL
lag so callers can distinguish *warn*, *refuse*, and *recovery-only* bands.

Capability report
-----------------
:func:`capabilities` returns a read-only dict describing effective limits
drawn from the supplied config data.  It makes no system calls and has no
side effects; the caller may forward it to a dashboard or audit record.

Design rules
------------
* No side effects.  None of these functions start processes, write files, or
  alter any shared state.
* Fail safe.  Every OS call is wrapped; an :class:`OSError` turns into
  ``state="unknown"`` with an ``error`` field rather than a raised exception.
* No imports from the wider Loopback runtime at module load time.  All
  runtime objects (config data dict, jobs manager, terminals manager) are
  passed as explicit arguments so the module is importable in isolation.
* Thresholds come from the ``maintenance`` section of the config dict
  following the same defaults as :mod:`config`.
"""
from __future__ import annotations

import os
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Default thresholds (mirror config.py ``default_config`` maintenance block)
# ---------------------------------------------------------------------------

DISK_WARN_PERCENT_DEFAULT: int = 90
"""Disk-used percentage above which the state transitions to ``warn``."""

DISK_REFUSE_PERCENT_DEFAULT: int = 95
"""Disk-used percentage above which new writes are refused."""

DISK_RECOVERY_PERCENT_DEFAULT: int = 98
"""Disk-used percentage above which only the owner recovery path is served."""

INODE_WARN_PERCENT_DEFAULT: int = 85
INODE_REFUSE_PERCENT_DEFAULT: int = 95

RESERVE_FREE_BYTES_DEFAULT: int = 50 * 1024 * 1024  # 50 MiB hard floor

MAX_RUNNING_JOBS_PER_PRINCIPAL_DEFAULT: int = 16
MAX_RUNNING_JOBS_TOTAL_DEFAULT: int = 64
MAX_TERMINALS_PER_PRINCIPAL_DEFAULT: int = 8
MAX_TERMINALS_TOTAL_DEFAULT: int = 32

# ---------------------------------------------------------------------------
# Public data types
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DiskPressure:
    """Point-in-time snapshot of disk and inode availability.

    Fields
    ------
    path : str
        Filesystem path that was assessed.
    state : str
        One of ``"ok"``, ``"warn"``, ``"refuse"``, ``"recovery_only"``, or
        ``"unknown"`` (OS error or unsupported platform).
    free_bytes : int | None
        Bytes available to unprivileged users, or ``None`` when unavailable.
    total_bytes : int | None
        Total filesystem capacity in bytes, or ``None`` when unavailable.
    used_percent : float | None
        ``(used / total) * 100`` rounded to one decimal place, or ``None``.
    free_inodes : int | None
        Inodes available, or ``None`` when the filesystem does not report them.
    total_inodes : int | None
        Total inodes reported by the filesystem, or ``None``.
    inode_used_percent : float | None
        ``(inodes_used / inodes_total) * 100`` rounded to one decimal, or
        ``None`` when the filesystem does not report inodes (e.g. macOS APFS).
    wal_bytes : int | None
        Size in bytes of the WAL file at the path supplied via
        ``wal_path``, or ``None`` when not supplied or not present.
    error : str | None
        Short error description when ``state == "unknown"``.
    """

    path: str
    state: str  # ok | warn | refuse | recovery_only | unknown
    free_bytes: int | None = None
    total_bytes: int | None = None
    used_percent: float | None = None
    free_inodes: int | None = None
    total_inodes: int | None = None
    inode_used_percent: float | None = None
    wal_bytes: int | None = None
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {k: v for k, v in self.__dict__.items() if not k.startswith("_")}


@dataclass(frozen=True)
class AdmissionResult:
    """Outcome of a pre-dispatch admission check.

    Fields
    ------
    allowed : bool
        ``True`` only when every checked limit passes.
    reason : str
        Human-readable explanation, always set even when allowed.
    checks : list[dict]
        Individual check outcomes in the order they were evaluated.
        Each item contains ``name``, ``passed`` (bool), and ``detail`` (str).
    disk : DiskPressure | None
        Disk snapshot included when a disk check was requested.
    """

    allowed: bool
    reason: str
    checks: list[dict[str, Any]] = field(default_factory=list)
    disk: DiskPressure | None = None

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "allowed": self.allowed,
            "reason": self.reason,
            "checks": self.checks,
        }
        if self.disk is not None:
            out["disk"] = self.disk.as_dict()
        return out


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _maintenance_int(maintenance: dict[str, Any], key: str, default: int) -> int:
    """Read an integer from the maintenance config section with a fallback."""
    val = maintenance.get(key, default)
    try:
        result = int(val)
        return result if result >= 0 else default
    except (TypeError, ValueError):
        return default


def _statvfs(path: Path) -> os.statvfs_result | None:
    """Call ``os.statvfs`` and return ``None`` on any OS error."""
    try:
        return os.statvfs(path)
    except (OSError, AttributeError):
        return None


def _disk_state(
    used_pct: float | None,
    inode_pct: float | None,
    free_bytes: int | None,
    warn_pct: int,
    refuse_pct: int,
    recovery_pct: int,
    reserve_bytes: int,
    inode_warn_pct: int,
    inode_refuse_pct: int,
) -> str:
    """Map measurements to a state string without side effects."""
    # Hard floor on free bytes overrides percentage bands.
    if free_bytes is not None and free_bytes < reserve_bytes:
        return "recovery_only"
    if used_pct is not None:
        if used_pct >= recovery_pct:
            return "recovery_only"
        if used_pct >= refuse_pct:
            return "refuse"
        if used_pct >= warn_pct:
            return "warn"
    if inode_pct is not None:
        if inode_pct >= inode_refuse_pct:
            return "refuse"
        if inode_pct >= inode_warn_pct:
            return "warn"
    return "ok"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def assess_disk(
    path: str | Path,
    *,
    wal_path: str | Path | None = None,
    warn_percent: int = DISK_WARN_PERCENT_DEFAULT,
    refuse_percent: int = DISK_REFUSE_PERCENT_DEFAULT,
    recovery_percent: int = DISK_RECOVERY_PERCENT_DEFAULT,
    reserve_bytes: int = RESERVE_FREE_BYTES_DEFAULT,
    inode_warn_percent: int = INODE_WARN_PERCENT_DEFAULT,
    inode_refuse_percent: int = INODE_REFUSE_PERCENT_DEFAULT,
) -> DiskPressure:
    """Return a :class:`DiskPressure` snapshot for *path*.

    Parameters
    ----------
    path:
        Any path on the filesystem of interest; the containing directory is
        used automatically.
    wal_path:
        Optional path to a SQLite WAL file; its size is included in the
        snapshot when present.
    warn_percent, refuse_percent, recovery_percent:
        Thresholds for disk-used percentage transitions.
    reserve_bytes:
        Minimum free bytes required; triggers ``recovery_only`` before the
        percentage bands when violated.
    inode_warn_percent, inode_refuse_percent:
        Thresholds for inode-used percentage transitions.

    Returns
    -------
    DiskPressure
        Always returns a value; never raises.
    """
    path = Path(path)
    path_str = str(path)

    # --- WAL size -----------------------------------------------------------
    wal_bytes: int | None = None
    if wal_path is not None:
        try:
            wal_bytes = Path(wal_path).stat().st_size
        except OSError:
            wal_bytes = None

    # --- statvfs ------------------------------------------------------------
    sv = _statvfs(path)
    if sv is None:
        # Try shutil.disk_usage as a cross-platform fallback (no inode data).
        try:
            du = shutil.disk_usage(path)
            used_pct: float | None = round((du.used / du.total) * 100, 1) if du.total > 0 else None
            free_b: int | None = du.free
            total_b: int | None = du.total
        except OSError as exc:
            return DiskPressure(
                path=path_str,
                state="unknown",
                wal_bytes=wal_bytes,
                error=f"{type(exc).__name__}: {exc}"[:200],
            )
        state = _disk_state(
            used_pct, None, free_b,
            warn_percent, refuse_percent, recovery_percent, reserve_bytes,
            inode_warn_percent, inode_refuse_percent,
        )
        return DiskPressure(
            path=path_str,
            state=state,
            free_bytes=free_b,
            total_bytes=total_b,
            used_percent=used_pct,
            wal_bytes=wal_bytes,
        )

    # --- full statvfs path --------------------------------------------------
    block_size = sv.f_frsize or sv.f_bsize or 512
    total_b = sv.f_blocks * block_size
    free_b = sv.f_bavail * block_size   # available to unprivileged users
    used_b = (sv.f_blocks - sv.f_bfree) * block_size

    used_pct = round((used_b / total_b) * 100, 1) if total_b > 0 else None

    # Inodes: some filesystems report 0 for both total and free (e.g. tmpfs
    # variants, APFS).  Treat 0/0 as unknown rather than 100% full.
    total_inodes: int | None = sv.f_files if sv.f_files > 0 else None
    free_inodes: int | None = sv.f_favail if sv.f_files > 0 else None
    inode_pct: float | None = None
    if total_inodes is not None and total_inodes > 0:
        used_inodes = total_inodes - (sv.f_ffree or 0)
        inode_pct = round((used_inodes / total_inodes) * 100, 1)

    state = _disk_state(
        used_pct, inode_pct, free_b,
        warn_percent, refuse_percent, recovery_percent, reserve_bytes,
        inode_warn_percent, inode_refuse_percent,
    )

    return DiskPressure(
        path=path_str,
        state=state,
        free_bytes=free_b,
        total_bytes=total_b,
        used_percent=used_pct,
        free_inodes=free_inodes,
        total_inodes=total_inodes,
        inode_used_percent=inode_pct,
        wal_bytes=wal_bytes,
    )


def assess_disk_from_config(
    path: str | Path,
    maintenance: dict[str, Any],
    *,
    wal_path: str | Path | None = None,
) -> DiskPressure:
    """Convenience wrapper that reads thresholds from a *maintenance* config dict.

    ``maintenance`` is the ``config.data["maintenance"]`` dict or any subset
    thereof; missing keys fall back to module-level defaults.
    """
    return assess_disk(
        path,
        wal_path=wal_path,
        warn_percent=_maintenance_int(maintenance, "disk_warn_percent", DISK_WARN_PERCENT_DEFAULT),
        refuse_percent=_maintenance_int(maintenance, "disk_refuse_percent", DISK_REFUSE_PERCENT_DEFAULT),
        recovery_percent=_maintenance_int(maintenance, "disk_recovery_percent", DISK_RECOVERY_PERCENT_DEFAULT),
        reserve_bytes=_maintenance_int(maintenance, "disk_reserve_bytes", RESERVE_FREE_BYTES_DEFAULT),
        inode_warn_percent=_maintenance_int(maintenance, "inode_warn_percent", INODE_WARN_PERCENT_DEFAULT),
        inode_refuse_percent=_maintenance_int(maintenance, "inode_refuse_percent", INODE_REFUSE_PERCENT_DEFAULT),
    )


def capabilities(config_data: dict[str, Any]) -> dict[str, Any]:
    """Return the effective resource limits drawn from *config_data*.

    Read-only: makes no system calls and has no side effects.  The returned
    dict is suitable for forwarding to the dashboard or an audit record.

    Parameters
    ----------
    config_data:
        The full ``config.data`` dict (or any subset thereof).  Missing keys
        fall back to module-level defaults.
    """
    mt: dict[str, Any] = config_data.get("maintenance") or {}
    return {
        "max_running_jobs_per_principal": _maintenance_int(
            mt, "max_running_jobs_per_principal", MAX_RUNNING_JOBS_PER_PRINCIPAL_DEFAULT
        ),
        "max_running_jobs_total": _maintenance_int(
            mt, "max_running_jobs_total", MAX_RUNNING_JOBS_TOTAL_DEFAULT
        ),
        "max_terminals_per_principal": _maintenance_int(
            mt, "max_terminals_per_principal", MAX_TERMINALS_PER_PRINCIPAL_DEFAULT
        ),
        "max_terminals_total": _maintenance_int(
            mt, "max_terminals_total", MAX_TERMINALS_TOTAL_DEFAULT
        ),
        "max_completed_jobs": _maintenance_int(mt, "max_completed_jobs", 200),
        "disk_warn_percent": _maintenance_int(
            mt, "disk_warn_percent", DISK_WARN_PERCENT_DEFAULT
        ),
        "disk_refuse_percent": _maintenance_int(
            mt, "disk_refuse_percent", DISK_REFUSE_PERCENT_DEFAULT
        ),
        "disk_recovery_percent": _maintenance_int(
            mt, "disk_recovery_percent", DISK_RECOVERY_PERCENT_DEFAULT
        ),
        "disk_reserve_bytes": _maintenance_int(
            mt, "disk_reserve_bytes", RESERVE_FREE_BYTES_DEFAULT
        ),
    }


def admit(
    resource_kind: str,
    principal: str | None,
    *,
    config_data: dict[str, Any] | None = None,
    jobs: Any | None = None,
    terminals: Any | None = None,
    disk_path: str | Path | None = None,
    disk_pressure: DiskPressure | None = None,
) -> AdmissionResult:
    """Pre-dispatch admission check.

    Returns an :class:`AdmissionResult` whose ``allowed`` field is ``True``
    only when every applicable limit passes.  Call this **before** allocating
    any OS resource; do not call it after the allocation has already occurred.

    This function is read-only: it inspects existing state but never modifies
    it.

    Parameters
    ----------
    resource_kind:
        ``"job"`` or ``"terminal"``.  Any other value is passed through to
        the checks with the job limits applied by default.
    principal:
        Stable principal key (e.g. ``"grant-4"``), or ``None`` for the
        administrator/internal view.  ``None`` bypasses per-principal quota
        checks while still enforcing aggregate and disk checks.
    config_data:
        ``config.data`` dict or a subset; ``None`` means use all defaults.
    jobs:
        A ``JobManager``-compatible object with a ``list()`` method returning
        a sequence of job dicts with at least ``"running"`` and ``"owner"``
        fields.  ``None`` skips job concurrency checks.
    terminals:
        A ``TerminalManager``-compatible object with a ``list()`` method
        returning a sequence of terminal dicts with at least ``"owner"``
        fields.  ``None`` skips terminal concurrency checks.
    disk_path:
        Filesystem path to assess before admission.  ``None`` skips the disk
        check unless *disk_pressure* is supplied.
    disk_pressure:
        Pre-computed :class:`DiskPressure`; used directly when supplied,
        taking precedence over *disk_path*.  Useful in tests or when the
        caller already has a fresh snapshot.

    Returns
    -------
    AdmissionResult
        Always returns a value; never raises.
    """
    checks: list[dict[str, Any]] = []
    is_job = resource_kind in ("job",)
    is_terminal = resource_kind in ("terminal",)
    cfg: dict[str, Any] = config_data or {}
    mt: dict[str, Any] = cfg.get("maintenance") or {}

    # ------------------------------------------------------------------ disk
    pressure: DiskPressure | None = disk_pressure
    if pressure is None and disk_path is not None:
        pressure = assess_disk_from_config(disk_path, mt)

    if pressure is not None:
        disk_ok = pressure.state in ("ok", "warn")
        checks.append({
            "name": "disk_pressure",
            "passed": disk_ok,
            "detail": f"disk state={pressure.state}"
            + (f", used={pressure.used_percent}%" if pressure.used_percent is not None else "")
            + (f", free={pressure.free_bytes}B" if pressure.free_bytes is not None else ""),
        })
        if not disk_ok:
            return AdmissionResult(
                allowed=False,
                reason=f"disk_pressure: state={pressure.state}; new work refused",
                checks=checks,
                disk=pressure,
            )

    # ------------------------------------------------------------------ job concurrency
    if is_job or (not is_terminal and jobs is not None):
        max_per_principal = _maintenance_int(
            mt, "max_running_jobs_per_principal", MAX_RUNNING_JOBS_PER_PRINCIPAL_DEFAULT
        )
        max_total = _maintenance_int(
            mt, "max_running_jobs_total", MAX_RUNNING_JOBS_TOTAL_DEFAULT
        )
        try:
            job_list = list(jobs.list()) if jobs is not None else []
        except Exception as exc:  # noqa: BLE001
            checks.append({
                "name": "job_list",
                "passed": False,
                "detail": f"could not read job list: {type(exc).__name__}: {exc}"[:200],
            })
            return AdmissionResult(
                allowed=False,
                reason="could not read job list; refusing as a precaution",
                checks=checks,
                disk=pressure,
            )

        running_jobs = [j for j in job_list if j.get("running")]
        total_running = len(running_jobs)
        principal_running = (
            sum(1 for j in running_jobs if j.get("owner") == principal)
            if principal is not None
            else 0
        )

        if max_total > 0 and total_running >= max_total:
            checks.append({
                "name": "job_total",
                "passed": False,
                "detail": f"running={total_running} >= max={max_total}",
            })
            return AdmissionResult(
                allowed=False,
                reason=f"aggregate job limit reached ({total_running}/{max_total})",
                checks=checks,
                disk=pressure,
            )
        checks.append({
            "name": "job_total",
            "passed": True,
            "detail": f"running={total_running}, max={max_total}",
        })

        if principal is not None and max_per_principal > 0 and principal_running >= max_per_principal:
            checks.append({
                "name": "job_per_principal",
                "passed": False,
                "detail": f"principal={principal!r} running={principal_running} >= max={max_per_principal}",
            })
            return AdmissionResult(
                allowed=False,
                reason=f"per-principal job limit reached ({principal_running}/{max_per_principal})",
                checks=checks,
                disk=pressure,
            )
        checks.append({
            "name": "job_per_principal",
            "passed": True,
            "detail": f"principal={principal!r} running={principal_running}, max={max_per_principal}",
        })

    # ------------------------------------------------------------------ terminal concurrency
    if is_terminal or (not is_job and terminals is not None):
        max_per_principal = _maintenance_int(
            mt, "max_terminals_per_principal", MAX_TERMINALS_PER_PRINCIPAL_DEFAULT
        )
        max_total = _maintenance_int(
            mt, "max_terminals_total", MAX_TERMINALS_TOTAL_DEFAULT
        )
        try:
            terminal_list = list(terminals.list()) if terminals is not None else []
        except Exception as exc:  # noqa: BLE001
            checks.append({
                "name": "terminal_list",
                "passed": False,
                "detail": f"could not read terminal list: {type(exc).__name__}: {exc}"[:200],
            })
            return AdmissionResult(
                allowed=False,
                reason="could not read terminal list; refusing as a precaution",
                checks=checks,
                disk=pressure,
            )

        terminal_list = [terminal for terminal in terminal_list if terminal.get("alive", True)]
        total_terminals = len(terminal_list)
        principal_terminals = (
            sum(1 for t in terminal_list if t.get("owner") == principal)
            if principal is not None
            else 0
        )

        if max_total > 0 and total_terminals >= max_total:
            checks.append({
                "name": "terminal_total",
                "passed": False,
                "detail": f"open={total_terminals} >= max={max_total}",
            })
            return AdmissionResult(
                allowed=False,
                reason=f"aggregate terminal limit reached ({total_terminals}/{max_total})",
                checks=checks,
                disk=pressure,
            )
        checks.append({
            "name": "terminal_total",
            "passed": True,
            "detail": f"open={total_terminals}, max={max_total}",
        })

        if principal is not None and max_per_principal > 0 and principal_terminals >= max_per_principal:
            checks.append({
                "name": "terminal_per_principal",
                "passed": False,
                "detail": f"principal={principal!r} open={principal_terminals} >= max={max_per_principal}",
            })
            return AdmissionResult(
                allowed=False,
                reason=f"per-principal terminal limit reached ({principal_terminals}/{max_per_principal})",
                checks=checks,
                disk=pressure,
            )
        checks.append({
            "name": "terminal_per_principal",
            "passed": True,
            "detail": f"principal={principal!r} open={principal_terminals}, max={max_per_principal}",
        })

    # ------------------------------------------------------------------ all clear
    return AdmissionResult(
        allowed=True,
        reason="all checks passed",
        checks=checks,
        disk=pressure,
    )

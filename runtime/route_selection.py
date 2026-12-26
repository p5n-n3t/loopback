"""Rank currently registered execution routes using existing probe and policy evidence."""
from __future__ import annotations

import math
import re
import time
from typing import Any
from urllib.parse import urlsplit

from fleet import is_self_route
from machine_identity import normalize_address, route_binding
from policy import PROFILES, PolicyError, canonical_profile
from scan import identity_tokens, is_excluded
from target_exclusions import ssh_exclusion


def node_exclusion(ctx: Any, name: str, info: dict[str, Any]) -> str | None:
    excluded = (ctx.config.data.get("discovery") or {}).get("excluded_targets") or []
    try:
        hostname = urlsplit(str(info.get("url") or "")).hostname
    except ValueError:
        hostname = None
    return is_excluded(identity_tokens({"name": name, "dns_name": hostname,
                                        "addresses": [hostname] if hostname else []}), excluded)


def _health(probe: dict, now: float, ttl: float) -> tuple[str, float | None]:
    if any(type(probe.get(k)) not in (int, float) for k in ("checked_at", "latency_ms")):
        return "unknown", None
    try:
        age = now - float(probe["checked_at"])
        latency = float(probe["latency_ms"])
    except (KeyError, TypeError, ValueError, OverflowError):
        return "unknown", None
    if not math.isfinite(age) or age < 0 or age > ttl:
        return "stale", None
    if not isinstance(probe.get("status"), str):
        return "unknown", None
    if probe.get("status") not in {"healthy", "ok"}:
        return str(probe.get("status") or "unknown"), None
    if not math.isfinite(latency) or latency < 0:
        return "unknown", None
    return "healthy", latency


def _path(record: dict, sources: list, traffic: dict) -> str:
    """Use current local path evidence only for an exact, unambiguous VPN endpoint."""
    if record.get("use_ssh_config"):
        return "unknown"
    try:
        host = normalize_address(record.get("host") or urlsplit(str(record.get("url") or "")).hostname)
    except ValueError:
        return "unknown"
    peers = [(s.get("account"), s.get("record_id")) for s in sources
             if s.get("provider") == "tailscale" and host and host in {
                 normalize_address(a) for a in [*(s.get("addresses") or []), s.get("dns_name")]}]
    sample = traffic.get(peers[0], {}) if len(peers) == 1 else {}
    path = sample.get("path")
    return path if sample.get("state") != "stale" and path in {"direct", "peer-relay", "derp"} else "unknown"


def _rank(route: dict) -> tuple:
    # Only measurements enter the primary score. Prefer direct, more recent
    # observations on ties and give unmeasured routes no numerical advantage.
    delay = route["latency_ms"]
    loss = route["failure_rate"]
    return (not route["eligible"], delay * (1 + loss) if delay is not None else math.inf,
            loss, {"direct": 0, "unknown": 1, "peer-relay": 2, "derp": 2}[route["path"]],
            route["age_seconds"] if route["age_seconds"] is not None else math.inf, route["id"])


def _policy_reason(ctx: Any, target: str, tool: str, command: str, cwd: str | None) -> tuple[str | None, bool]:
    try:
        ctx.policy.check_tool(tool)
        enabled, reason = ctx.policy.shell_enabled(target)
        if not enabled:
            return reason or "shell disabled", False
        if cwd is not None:
            ctx.policy.check_path(cwd, target=target)
        config = ctx.policy.target_policy(target)
        if any(re.search(pattern, command, re.I | re.M) for pattern in config.get("deny_command_patterns") or []):
            return "command denied by gateway policy", False
        profile = canonical_profile(config.get("profile"))
        approval = PROFILES[profile]["approvals"] != "hard-only" and any(
            re.search(pattern, command, re.I | re.M) for pattern in config.get("require_approval_patterns") or []
        )
        return None, approval
    except PolicyError as exc:
        return str(exc), False


def recommend_routes(ctx: Any, machine_id: str, command: str, cwd: str | None = None,
                     route_id: str | None = None, *, now: float | None = None) -> dict[str, Any]:
    """Read-only selection for one machine or an explicit registered route.

    Distinct transports may compete only if the scanner has an owner-verified
    mapping. The caller must dispatch the exact selected route through its
    existing tool, which rechecks policy and approval and executes once.
    """
    ctx.policy.check_fleet()
    if not command or not command.strip():
        raise ValueError("command must not be empty")
    if not machine_id:
        raise ValueError("machine_id is required")
    ssh = {row["name"]: row for row in ctx.ssh.list()} if ctx.ssh is not None else {}
    nodes = {row["name"]: row for row in ctx.fleet.list()} if ctx.fleet is not None else {}
    topology = ctx.topology
    probe_state = topology.state() if topology is not None else {}
    ttl = topology.stale_after_seconds if topology is not None else 120
    timestamp = time.time() if now is None else now

    allowed = set()
    sources = []
    if machine_id.startswith("ssh:") and machine_id[4:] in ssh:
        allowed.add(machine_id)
    elif machine_id.startswith("node:") and machine_id[5:] in nodes:
        allowed.add(machine_id)
    else:
        scanner = ctx.scanner
        snapshot = scanner.snapshot(include_sources=True) if scanner is not None else {"hosts": []}
        selected_host = next((item for item in snapshot.get("hosts", []) if item["id"] == machine_id), None)
        if selected_host is None or selected_host.get("excluded") or selected_host.get("state") == "stale":
            return {"machine_id": machine_id, "selected": None, "routes": [], "reason": "identity unavailable, stale or excluded"}
        sources = selected_host.get("sources") or []
        for source in sources:
            provider, name = source.get("provider"), source.get("record_id")
            if provider == "ssh_target" and name in ssh and source.get("route_binding") == route_binding("ssh", ssh[name]):
                allowed.add("ssh:" + name)
            elif provider == "mcp_node" and name in nodes and source.get("route_binding") == route_binding("node", nodes[name]):
                allowed.add("node:" + name)
        if len(allowed) > 1 and selected_host.get("identity_status") != "linked":
            return {"machine_id": machine_id, "selected": None, "routes": [], "reason": "ambiguous machine identity"}
    if route_id is not None and route_id not in allowed:
        return {"machine_id": machine_id, "selected": None, "routes": [], "reason": "override is outside the verified machine"}

    results = []
    sampler = getattr(topology, "traffic", None)
    traffic = sampler.cached() if sources and sampler else {}
    for rid in sorted(allowed):
        kind, name = rid.split(":", 1)
        record = ssh[name] if kind == "ssh" else nodes[name]
        tool = "ssh_execute" if kind == "ssh" else "node_execute"
        excluded = ssh_exclusion(ctx, name, record) if kind == "ssh" else node_exclusion(ctx, name, record)
        binding = route_binding(kind, record)
        probe = record.get("last_probe") if kind == "ssh" else None
        if not isinstance(probe, dict) or probe.get("route_binding") != binding:
            probe = {}
        stored = probe_state.get("gateway->" + rid) or {}
        if isinstance(stored, dict) and stored.get("route_binding") == binding:
            try:
                if float(stored.get("checked_at") or 0) >= float(probe.get("checked_at") or 0):
                    probe = stored
            except (TypeError, ValueError, OverflowError):
                probe = {}
        health, latency = _health(probe, timestamp, ttl)
        reason, approval = _policy_reason(ctx, name, tool, command, cwd)
        if excluded:
            reason = "excluded by current discovery policy"
        elif kind == "node" and not record.get("enabled", True):
            reason = "node disabled"
        elif kind == "node":
            try:
                ctx.policy.check_tool("node_call")
                if is_self_route(ctx.config.data, record["url"]):
                    reason = "node endpoint points back to this gateway"
                if hasattr(ctx.fleet, "get"):
                    current, _ = ctx.fleet.get(name)
                    if route_binding("node", current) != binding:
                        reason = "node changed during route selection"
            except PolicyError as exc:
                reason = str(exc)
            except (ValueError, KeyError, OSError):
                reason = "node credentials or registration unavailable"
        if not reason and health != "healthy":
            reason = "route health is " + health
        if not reason and kind == "node" and probe.get("can_execute") is not True:
            reason = "node execution capability unverified for this credential"
        if not reason and approval:
            reason = "exact command needs approval on this route"
        samples = probe.get("recent_success")
        window = [v for v in samples[-8:] if type(v) is bool] if isinstance(samples, list) else []
        failures = window.count(False) / len(window) if window else 0
        results.append({"id": rid, "target": name, "tool": tool, "health": health, "latency_ms": latency,
                        "eligible": reason is None, "approval_required": approval, "reason": reason,
                        "transport": kind, "path": _path(record, sources, traffic),
                        "age_seconds": timestamp - probe["checked_at"] if health == "healthy" else None,
                        "failure_rate": failures, "samples": len(window),
                        "evidence": "registered target and bound probe" if probe else "no current bound probe"})
    results.sort(key=_rank)
    selected = next((r for r in results if r["eligible"] and (route_id is None or r["id"] == route_id)), None)
    if route_id is not None:
        reason = "explicit eligible override" if selected else next(r["reason"] for r in results if r["id"] == route_id)
    else:
        reason = "lowest failure-adjusted latency, then path and age" if selected else "no eligible route"
    return {"machine_id": machine_id, "selected": selected, "routes": results, "reason": reason}

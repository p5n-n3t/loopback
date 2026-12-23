"""Real gateway with synthetic local peer inventory and in-memory counter input."""
from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path

import uvicorn

if os.getenv("HOST_NET_NS") in (None, os.readlink("/proc/self/ns/net")):
    raise SystemExit("The browser fixture requires the isolated network namespace.")
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "runtime"))

import server  # noqa: E402
from scan import StaticProvider, candidate  # noqa: E402
from traffic import TrafficSampler  # noqa: E402

ctx = server.CTX


def records(env):
    return [candidate("tailscale", name, account="demo.test", name=name, env=env, online=True,
                      addresses=[f"100.81.0.{i}"], dns_name=f"{name}.demo.test", kind="virtual-machine",
                      evidence="Disposable browser fixture")
            for i, name in enumerate(("atlas", "birch", "cedar"), 10)]


def status():
    status.sample += 1
    return {"BackendState": "Running", "CurrentTailnet": {"Name": "demo.test"}, "Self": {"ID": "fixture"},
            "Peer": {name: {"ID": name, "Active": True, "CurAddr": "192.0.2.1:6789",
                            "TxBytes": tx * status.sample, "RxBytes": rx * status.sample}
                     for name, tx, rx in (("atlas", 8192, 4096), ("birch", 0, 2048), ("cedar", 0, 0))}}


status.sample = 0
ctx.scanner.providers = [p for p in ctx.scanner.providers if p.name != "tailscale"]
ctx.scanner.providers.append(StaticProvider("tailscale", records, "running"))
ctx.scanner.list_hosts()
ctx.topology.traffic = TrafficSampler(reader=status, interval_seconds=0, stale_seconds=60)
ctx.topology.traffic.sample()

loopback_test_routes = os.getenv("LOOPBACK_TEST_ROUTES", "").split(",") if os.getenv("LOOPBACK_TEST_ROUTES") else []
should_run_fixtures = not loopback_test_routes or any(r.strip() in ("jobs", "full") for r in loopback_test_routes)

if should_run_fixtures:
    if ctx.jobs:
        ctx.jobs.start("sleep 600", cwd=os.getcwd(), principal="fixture", owner="fixture")

    if ctx.terminals:
        ctx.terminals.start(cwd=os.getcwd(), principal="fixture", owner="fixture")

if not loopback_test_routes or "traces" in loopback_test_routes:
    if ctx.traces:
        trace_id_1 = uuid.uuid4().hex
        receipt_id_1 = uuid.uuid4().hex
        attached_1 = ctx.traces.attach_gateway("fixture", "ssh_execute", "atlas", receipt_id_1, trace_id_1)
        if attached_1:
            ctx.traces.stage(receipt_id_1, "completed", {"duration_ms": 1500})

        trace_id_2 = uuid.uuid4().hex
        receipt_id_2 = uuid.uuid4().hex
        attached_2 = ctx.traces.attach_gateway("fixture", "ssh_execute", "atlas", receipt_id_2, trace_id_2)
        if attached_2:
            ctx.traces.stage(receipt_id_2, "policy_denied", {"error_type": "policy_blocked"})

if not loopback_test_routes or "logs" in loopback_test_routes:
    log_path = Path(ctx.cfg_dir) / "server.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "a") as f:
        f.write("[fixture] Authorization: Bearer lbs_disposable_canary_12345\n")

uvicorn.run(server.app, host="127.0.0.1", port=ctx.config.port, log_level="warning")

from __future__ import annotations
import json, os, socket, subprocess, sys, tempfile, time
from pathlib import Path
from playwright.sync_api import sync_playwright
import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "runtime"))
from bootstrap import build_context  # noqa: E402

SIZES, WARMUPS, SAMPLES = [16, 100, 500], 2, 9


def make_topo(size: int, epoch: int) -> str:
    """Synthetic topology: gateway node id embeds epoch so each refresh has a unique DOM marker."""
    gid = f"gw-{epoch}"
    nodes = [{"id": gid, "type": "gateway", "label": "gateway", "status": "healthy"}]
    edges: list = []
    for i in range(size):
        nid = f"peer-{i}"
        nodes.append({"id": nid, "type": "remote-vm", "group": "tailnet",
                      "label": f"peer-{i:04d}", "status": "healthy"})
        edges.append({"id": f"e{i}", "from": gid, "to": nid,
                      "status": "healthy", "transport": "tailscale"})
    return json.dumps({"nodes": nodes, "edges": edges, "generated_at": time.time()})


def pct(data: list, p: float) -> float:
    s = sorted(data)
    i = (len(s) - 1) * p / 100
    lo = int(i)
    return s[lo] + (s[min(lo + 1, len(s) - 1)] - s[lo]) * (i - lo)


def main() -> None:
    if os.getenv("HOST_NET_NS") in (None, os.readlink("/proc/self/ns/net")):
        raise SystemExit("Run through the isolated runner")

    with tempfile.TemporaryDirectory(prefix="topo-bench-", dir=Path.home()) as tmp:
        config_dir = Path(tmp) / "config"
        os.environ["LOOPBACK_CONFIG_DIR"] = str(config_dir)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        ctx = build_context(config_dir, start_managers=False)
        ctx.config.save({
            "port": port,
            "maintenance": {"update_channel": "off", "probe_interval_seconds": 0},
            "shield": {"enabled": False},
        })
        with (Path(tmp) / "gw.log").open("w") as log:
            proc = subprocess.Popen(
                [sys.executable, str(Path(__file__).with_name("fixture_gateway.py"))],
                stdout=log, stderr=log,
            )
            base = f"http://127.0.0.1:{port}"
            try:
                for _ in range(120):
                    if proc.poll() is not None:
                        raise RuntimeError("gateway exited")
                    try:
                        if httpx.get(base + "/healthz", timeout=0.3).status_code == 200:
                            break
                    except httpx.HTTPError:
                        time.sleep(0.1)
                else:
                    raise RuntimeError("gateway not ready after 12 s")

                state: dict = {"topo": None, "pending": None, "posts": 0}
                results: dict = {}
                epoch = 0

                with sync_playwright() as pw:
                    browser = pw.chromium.launch()
                    page = browser.new_page(viewport={"width": 1440, "height": 960})
                    page.set_default_timeout(30_000)

                    # Block external traffic; topology API intercepted with synthetic data.
                    def route_handler(route):
                        req = route.request
                        if not req.url.startswith(base + "/"):
                            return route.abort()
                        if req.url == base + "/api/admin/topology/refresh":
                            assert req.method == "POST"
                            assert state["pending"] is not None
                            state["topo"] = state.pop("pending")
                            state["pending"] = None
                            state["posts"] += 1
                            return route.fulfill(status=200, content_type="application/json", body=state["topo"])
                        if req.url.split("?")[0] == base + "/api/admin/topology" and state["topo"]:
                            return route.fulfill(status=200, content_type="application/json", body=state["topo"])
                        return route.continue_()
                    page.route("**/*", route_handler)

                    # Chromium login
                    page.goto(base + "/admin")
                    page.locator('input[name="credential"]').fill(ctx.auth.machine_token)
                    page.get_by_role("button", name="Open dashboard").click()
                    page.wait_for_url(base + "/admin")

                    # Navigate to topology; seed initial synthetic data so the page has nodes.
                    epoch += 1
                    state["topo"] = make_topo(1, epoch)
                    page.goto(base + "/admin#/topology")
                    page.wait_for_selector('[data-act="topo-refresh"]')
                    page.locator("#topoSvg g[data-nid]").first.wait_for()

                    for size in SIZES:
                        timings: list[float] = []
                        for run in range(WARMUPS + SAMPLES):
                            epoch += 1
                            state["pending"] = make_topo(size, epoch)
                            before_posts = state["posts"]
                            e = epoch

                            # Scope performance.now() from button click → draw complete + 2 rAF frames.
                            ms: float = page.evaluate("""(e) => new Promise((res, rej) => {
                                const btn = document.querySelector('[data-act="topo-refresh"]');
                                if (!btn) { rej(new Error('no topo-refresh button')); return; }
                                const t0 = performance.now();
                                const deadline = t0 + 20000;
                                btn.click();
                                const poll = () => {
                                    if (performance.now() > deadline) {
                                        rej(new Error('timeout waiting for epoch ' + e)); return;
                                    }
                                    if (document.querySelector('#topoSvg g[data-nid="gw-' + e + '"]'))
                                        requestAnimationFrame(() =>
                                            requestAnimationFrame(() => res(performance.now() - t0)));
                                    else
                                        requestAnimationFrame(poll);
                                };
                                requestAnimationFrame(poll);
                            })""", e)

                            assert state["posts"] == before_posts + 1
                            assert state["pending"] is None
                            nc = page.locator("#topoSvg g[data-nid]").count()
                            ec = page.locator("#topoSvg g[data-eid]").count()
                            vb = page.eval_on_selector("#topoSvg", "s => s.getAttribute('viewBox')")
                            assert nc == size + 1, f"size={size} run={run}: nodes={nc} want={size + 1}"
                            assert ec == size,     f"size={size} run={run}: edges={ec} want={size}"
                            assert vb and len(vb.split()) == 4, f"size={size}: bad viewBox {vb!r}"

                            if run >= WARMUPS:
                                timings.append(ms)

                        results[str(size)] = {
                            "p50_ms": round(pct(timings, 50), 1),
                            "p95_ms": round(pct(timings, 95), 1),
                            "n": SAMPLES,
                        }

                    browser.close()
            finally:
                proc.terminate()
                proc.wait()

    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()

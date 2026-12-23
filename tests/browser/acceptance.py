"""Browser acceptance for an isolated, disposable Loopback gateway.

Run through scripts/isolated-tests.sh with --browser-deps and --evidence.
The report records each observed view/control, actual checks and unknowns.
"""
from __future__ import annotations

import importlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from playwright.sync_api import sync_playwright
import httpx

ROOT = Path(__file__).resolve().parents[2]
_BROWSER_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "runtime"))
sys.path.insert(0, str(_BROWSER_DIR))
from bootstrap import build_context  # noqa: E402

from controls import ready, run_checks  # noqa: E402

ROUTE_MODULE_MAP: dict[str, str] = {
    "security": "security_checks", "backup": "security_checks", "updates": "security_checks",
    "auth": "accounts_checks",
    "fleet": "lifecycle_checks", "ssh": "lifecycle_checks",
    "filesystem": "lifecycle_checks", "jobs": "lifecycle_checks",
    "services": "services_checks",
    "cloudflare": "providers_checks", "tailscale": "providers_checks", "welcome": "providers_checks",
    "logs": "observability_checks", "traces": "observability_checks",
}


def _load_external(route: str):
    mod_name = ROUTE_MODULE_MAP.get(route)
    if not mod_name:
        return None
    return getattr(importlib.import_module(mod_name), "check_" + route)


def main():
    evidence = Path("/evidence")
    if not evidence.is_dir() or os.getenv("HOST_NET_NS") in (None, os.readlink("/proc/self/ns/net")):
        raise SystemExit("Run through the isolated runner with an empty evidence directory")

    (Path.home() / "projects").mkdir(exist_ok=True)
    scoped = [r.strip() for r in os.getenv("LOOPBACK_TEST_ROUTES", "").split(",") if r.strip()]

    report = {"views": [], "controls": [], "checks": [], "console_error_count": 0}
    with tempfile.TemporaryDirectory(prefix="browser-fixture-", dir=Path.home()) as temp:
        config_dir = Path(temp) / "config"
        os.environ["LOOPBACK_CONFIG_DIR"] = str(config_dir)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        ctx = build_context(config_dir, start_managers=False)
        ctx.config.save({"port": port, "maintenance": {"update_channel": "off", "probe_interval_seconds": 0},
                         "shield": {"enabled": False}})
        with (Path(temp) / "gateway.log").open("w") as log:
            proc = subprocess.Popen([sys.executable, str(Path(__file__).with_name("fixture_gateway.py"))],
                                    stdout=log, stderr=log)
            base = f"http://127.0.0.1:{port}"
            try:
                for _ in range(100):
                    if proc.poll() is not None:
                        raise RuntimeError("fixture gateway exited: " + (Path(temp) / "gateway.log").read_text()[-500:])
                    try:
                        if httpx.get(base + "/healthz", timeout=.25).status_code == 200:
                            break
                    except httpx.HTTPError:
                        time.sleep(.1)
                else:
                    raise RuntimeError("fixture gateway not ready")
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch()
                    page = browser.new_page(viewport={"width": 1440, "height": 960})
                    page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(base + "/") else route.abort())
                    page.on("pageerror", lambda error: report.__setitem__("console_error_count", report["console_error_count"] + 1))
                    page.set_default_timeout(10000)
                    page.goto(base + "/admin")
                    assert page.get_by_test_id("endpoint-provider").inner_text() == "Local"
                    assert page.locator(".small code").last.inner_text() == f"127.0.0.1:{port}"
                    assert page.locator(".brand img").evaluate_all("a=>a.length===2 && a.every(x=>x.complete && x.naturalWidth>0)")
                    page.evaluate("window.scrollTo(0,0)")
                    page.screenshot(path=str(evidence / "login.png"))
                    page.locator('input[name="credential"]').fill(ctx.auth.machine_token)
                    page.get_by_role("button", name="Open dashboard").click()
                    page.wait_for_url(base + "/admin")
                    page.locator("#nav a[data-route]").first.wait_for()
                    nav = page.locator("#nav a[data-route]")
                    routes = [nav.nth(i).get_attribute("data-route") for i in range(nav.count())]
                    ready(page, "")
                    assert page.locator(".endpoint").inner_text().split() == ["Local", f"127.0.0.1:{port}"]
                    page.keyboard.press("Tab")
                    assert page.locator(".skip").evaluate("e=>e===document.activeElement")
                    page.keyboard.press("Enter")
                    assert page.evaluate("document.activeElement.id") == "main" and "#main" not in page.url
                    start = page.locator("html").get_attribute("data-theme")
                    page.locator("#themeToggle").click()
                    assert page.locator("html").get_attribute("data-theme") != start
                    page.reload()
                    ready(page, "")
                    assert page.locator("html").get_attribute("data-theme") != start
                    page.locator("#themeToggle").click()
                    assert page.locator("html").get_attribute("data-theme") == start
                    page.locator('#nav [data-route="settings"]').click()
                    ready(page, "settings")
                    page.get_by_test_id("brand").click()
                    ready(page, "")
                    if not scoped:
                        report["checks"].append({"route": "shared", "case": "skip link, theme, provider and brand", "verdict": "PASS"})
                    if scoped:
                        assert set(scoped) <= {r or "overview" for r in routes}, scoped
                    test_routes = [r for r in routes if not scoped or (r or "overview") in scoped]
                    for route in test_routes:
                        nav_item = page.locator(f'#nav a[data-route="{route}"]')
                        nav_item.click()
                        page.locator(f'#nav a[data-route="{route}"][aria-current="page"]').wait_for()
                        page.locator("#main .skeleton").wait_for(state="detached", timeout=20000)
                        bad = page.locator("#main").get_by_text("Something went wrong", exact=True).count()
                        report["views"].append({"route": route or "overview", "verdict": "FAIL" if bad else "PASS"})
                        if bad:
                            continue
                        items = page.locator("#main [data-act], #main [data-change], #main [data-input], #main form, #main a[href]").evaluate_all(
                            """els => els.filter(e=>e.getBoundingClientRect().width && e.getBoundingClientRect().height).map(e=>({
                            action:e.dataset.act||e.dataset.change||e.dataset.input||e.dataset.form||e.tagName.toLowerCase(),
                            key:e.dataset.group ? e.dataset.group+'/'+e.dataset.on : e.dataset.name||e.dataset.key||e.dataset.on||e.dataset.f||e.dataset.sort||e.dataset.what||e.dataset.id||e.getAttribute('href')||(e.dataset.input==="regex"?e.id:''),disabled:!!e.disabled}))""")
                        for index, item in enumerate(items):
                            report["controls"].append({"route": route or "overview", "index": index, "action": item["action"],
                                                       "key": item["key"], "disabled": item["disabled"], "verdict": "UNKNOWN", "reason": "behavior not asserted"})
                        print(f"Testing {route or 'overview'} ({len(items)} controls)", flush=True)
                        external_fn = _load_external(route or "overview")
                        run_checks(page, route or "overview", report, external=external_fn)
                        if route in {"topology", "services", "", "shell"} and not scoped:
                            page.evaluate("window.scrollTo(0,0)")
                            page.screenshot(path=str(evidence / ((route or "overview") + "-desktop.png")), full_page=True)
                    if not scoped:
                        for width in (390, 768):
                            page.set_viewport_size({"width": width, "height": 844})
                            toggle = page.locator("#navToggle")
                            for close in ("escape", "scrim"):
                                toggle.click()
                                assert toggle.get_attribute("aria-expanded") == "true"
                                if close == "escape":
                                    page.keyboard.press("Escape")
                                else:
                                    page.locator("#scrim").click(position={"x": width - 20, "y": 200})
                                assert toggle.get_attribute("aria-expanded") == "false"
                            for route in routes:
                                toggle.click()
                                page.locator(f'#nav [data-route="{route}"]').click()
                                ready(page, route)
                                assert toggle.get_attribute("aria-expanded") == "false"
                                overflow = page.evaluate("document.documentElement.scrollWidth > innerWidth + 2")
                                report["checks"].append({"route": route or "overview", "case": f"{width}px document overflow",
                                                         "verdict": "FAIL" if overflow else "PASS"})
                                if route in {"", "topology", "services", "shell"}:
                                    page.evaluate("window.scrollTo(0,0)")
                                    page.screenshot(path=str(evidence / f"{route or 'overview'}-{width}.png"), full_page=True)
                    page.locator('a[href="/admin/logout"]').click()
                    page.wait_for_url(base + "/admin/login")
                    assert page.request.get(base + "/api/admin/config").status == 401
                    assert page.get_by_role("button", name="Open dashboard").is_visible()
                    if not scoped:
                        report["checks"].append({"route": "shared", "case": "logout destroys session", "verdict": "PASS"})
                    browser.close()
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                (evidence / "browser-report.json").write_text(json.dumps(report, indent=2))
    print(json.dumps({"views": len(report["views"]), "view_failures": sum(v["verdict"] == "FAIL" for v in report["views"]),
                      "controls_observed": len(report["controls"]), "behavior_checks": len(report["checks"]),
                      "console_errors": report["console_error_count"]}))
    return int(bool(report["console_error_count"]) or any(item["verdict"] == "FAIL" for item in report["views"] + report["checks"]))


if __name__ == "__main__":
    raise SystemExit(main())

"""Behavior checks for Chromium on disposable gateway state only."""
from __future__ import annotations
import re
from controls import api, change, cancel, ready


def _restart_confirm(page, name):
    btn = page.locator(f'[data-act="ing-restart"][data-name="{name}"]')
    with page.expect_response(
        lambda r: f"/ingress/{name}/restart" in r.url and r.request.method == "POST"
    ) as ri:
        btn.click()
        page.locator("#dlg[open]").wait_for()
        page.locator("#dlg[open] form [type=submit]").click()
    return ri.value


def _wait_diag(page, name):
    diag_box = page.locator("#diag")
    diag_box.locator(".spin").wait_for(state="hidden", timeout=10000)
    with page.expect_response(
        lambda r: f"/ingress/{name}/diagnostics" in r.url and r.request.method == "GET"
    ) as ri:
        page.locator(f'[data-act="ing-diag"][data-name="{name}"]').click()
    ri.value
    return diag_box


def check_cloudflare(page, passed):
    ready(page, "cloudflare")

    # cancel restart: config must be unchanged
    cfg_before = api(page, "config")
    page.locator('[data-act="ing-restart"][data-name="cloudflare"]').click()
    cancel(page, "Restart")
    assert api(page, "config") == cfg_before

    # confirm restart: POST fires (guard env may return error; readback verifies stability)
    _restart_confirm(page, "cloudflare")
    ready(page, "cloudflare")
    assert isinstance(api(page, "ingress"), dict)
    passed("ing-restart", "cloudflare")

    # diagnostics re-run: GET fires, #diag repopulates
    diag_box = _wait_diag(page, "cloudflare")
    assert diag_box.inner_text().strip() != ""
    passed("ing-diag", "cloudflare")

    # cloudflare form: save disabled — no confirm dialog, PUT succeeds, readback config
    cf_form = page.locator('[data-form="cloudflare"]')
    enabled_check = cf_form.locator('input[name="enabled"]')
    if enabled_check.is_checked():
        enabled_check.click()
    cf_form.locator('input[name="hostname"]').fill("loopback.example.com")
    change(page, "ingress/cloudflare", lambda: cf_form.locator("[type=submit]").click(), method="PUT")
    saved = api(page, "config")
    assert not saved["ingress"]["cloudflare"]["enabled"]
    assert saved["ingress"]["cloudflare"]["hostname"] == cfg_before["ingress"]["cloudflare"]["hostname"]
    passed("cloudflare")

    ready(page, "cloudflare")

    # cloudflare enabled + cancel expose confirm → hostname unchanged
    if not enabled_check.is_checked():
        enabled_check.click()
    cf_form.locator('input[name="hostname"]').fill("other.example.com")
    cf_form.locator("[type=submit]").click()
    cancel(page, "Apply public hostname?")
    still = api(page, "config")
    assert still["ingress"]["cloudflare"] == saved["ingress"]["cloudflare"]

    # ngrok: enabled without confirm_public → client-side ApiError, no PUT, form stays visible
    ngrok_form = page.locator('[data-form="ngrok"]')
    ngrok_enabled = ngrok_form.locator('input[name="enabled"]')
    confirm_pub = ngrok_form.locator('input[name="confirm_public"]')
    if not ngrok_enabled.is_checked():
        ngrok_enabled.click()
    ngrok_form.locator('input[name="hostname"]').fill("my-name.ngrok-free.app")
    if confirm_pub.is_checked():
        confirm_pub.click()
    ngrok_form.locator("[type=submit]").click()
    page.wait_for_timeout(400)
    assert ngrok_form.is_visible()

    # ngrok: save disabled — PUT fires, ingress dict returned
    if ngrok_enabled.is_checked():
        ngrok_enabled.click()
    change(page, "ingress/ngrok", lambda: ngrok_form.locator("[type=submit]").click(), method="PUT")
    assert isinstance(api(page, "ingress").get("ngrok"), dict)
    passed("ngrok")


def check_tailscale(page, passed):
    ready(page, "tailscale")

    # cancel restart: config unchanged
    cfg_before = api(page, "config")
    page.locator('[data-act="ing-restart"][data-name="tailscale"]').click()
    cancel(page, "Restart")
    assert api(page, "config") == cfg_before

    # confirm restart
    _restart_confirm(page, "tailscale")
    ready(page, "tailscale")
    assert isinstance(api(page, "ingress"), dict)
    passed("ing-restart", "tailscale")

    # diagnostics re-run
    diag_box = _wait_diag(page, "tailscale")
    assert diag_box.inner_text().strip() != ""
    passed("ing-diag", "tailscale")

    # tailscale form: funnel without confirm_public → client-side error, no PUT
    ts_form = page.locator('[data-form="tailscale"]')
    enabled_check = ts_form.locator('input[name="enabled"]')
    confirm_pub = ts_form.locator('input[name="confirm_public"]')
    if not enabled_check.is_checked():
        enabled_check.click()
    ts_form.locator('input[name="mode"][value="funnel"]').click()
    if confirm_pub.is_checked():
        confirm_pub.click()
    ts_form.locator("[type=submit]").click()
    page.wait_for_timeout(400)
    assert ts_form.is_visible()

    # tailscale: save disabled serve mode — PUT succeeds, readback config
    if enabled_check.is_checked():
        enabled_check.click()
    ts_form.locator('input[name="mode"][value="serve"]').click()
    change(page, "ingress/tailscale", lambda: ts_form.locator("[type=submit]").click(), method="PUT")
    saved = api(page, "config")
    ts_cfg = saved.get("ingress", {}).get("tailscale", {})
    assert ts_cfg.get("mode", "serve") in ("serve", None, "")
    passed("tailscale")


def check_welcome(page, passed):
    ready(page, "welcome")

    # step 0: wiz-identity — save display name, PUT /api/admin/config, readback
    wiz_form = page.locator('[data-form="wiz-identity"]')
    wiz_form.wait_for()
    wiz_form.locator('input[name="display_name"]').fill("Test Gateway")
    wiz_form.locator('select[name="node_kind"]').select_option(index=0)
    change(page, "config", lambda: wiz_form.locator("[type=submit]").click(), method="PUT")
    assert api(page, "config").get("display_name") == "Test Gateway"
    passed("wiz-identity")

    # wizard advances to step 1 via hash navigation
    page.wait_for_url(re.compile(r"welcome.*step=1"), timeout=5000)
    ready(page, "welcome")

    # step 1: public option without confirm_public → client-side error, stays on step 1
    wiz_ingress = page.locator('[data-form="wiz-ingress"]')
    wiz_ingress.locator('input[name="ingress"][value="funnel"]').click()
    confirm_pub = wiz_ingress.locator('input[name="confirm_public"]')
    if confirm_pub.is_checked():
        confirm_pub.click()
    wiz_ingress.locator("[type=submit]").click()
    page.wait_for_timeout(400)
    assert wiz_ingress.is_visible()

    # step 1: cloudflare (public) without confirm → error, still on step 1
    wiz_ingress.locator('input[name="ingress"][value="cloudflare"]').click()
    if confirm_pub.is_checked():
        confirm_pub.click()
    wiz_ingress.locator("[type=submit]").click()
    page.wait_for_timeout(400)
    assert wiz_ingress.is_visible()

    # step 1: local ingress — no API call, no confirm, navigates to step 2
    wiz_ingress.locator('input[name="ingress"][value="local"]').click()
    wiz_ingress.locator("[type=submit]").click()
    page.wait_for_url(re.compile(r"welcome.*step=2"), timeout=5000)
    ready(page, "welcome")

    # step 2: filesystem review — verify permissions content present, advance
    assert page.locator("#main").inner_text().strip() != ""
    page.locator('a[href="#/welcome?step=3"]').click()
    page.wait_for_url(re.compile(r"welcome.*step=3"), timeout=5000)
    ready(page, "welcome")

    # Hash changes can arrive before the previous render is replaced.
    page.locator('a[href="#/welcome?step=4"]').wait_for()
    main_text = page.locator("#main").inner_text()
    assert any(tok in main_text for tok in ("OAuth", "API token", "MCP", "ingress"))
    page.locator('a[href="#/welcome?step=4"]').click()
    page.wait_for_url(re.compile(r"welcome.*step=4"), timeout=5000)
    ready(page, "welcome")

    page.get_by_text("Setup complete", exact=True).wait_for()
    assert "Setup complete" in page.locator("#main").inner_text()

"""Behavior checks for Chromium on disposable gateway state only."""
from __future__ import annotations
from controls import api, change, cancel, ready

def check_bindings(page, passed):
    ready(page, "services")

    # --- binding-transport toggle ---
    form = page.locator('[data-form="binding"]')
    transport = form.locator('[name="transport"]')
    transport.select_option("stdio")
    page.locator("#http-fields").wait_for(state="hidden")
    page.locator("#stdio-fields").wait_for(state="visible")
    transport.select_option("http")
    page.locator("#http-fields").wait_for(state="visible")
    page.locator("#stdio-fields").wait_for(state="hidden")
    passed("binding-transport")

    # --- binding-exposure toggle ---
    exposure = form.locator('[name="exposure"]')
    exposure.select_option("cloudflare")
    page.locator("#cloudflare-fields").wait_for(state="visible")
    exposure.select_option("private")
    page.locator("#cloudflare-fields").wait_for(state="hidden")
    exposure.select_option("tailscale-funnel")
    page.locator("#cloudflare-fields").wait_for(state="hidden")
    exposure.select_option("private")
    passed("binding-exposure")

    # --- submit private loopback binding ---
    form.locator('[name="name"]').fill("test-svc-loopback")
    form.locator('[name="port"]').fill("13777")
    form.locator('[name="upstream"]').fill("http://127.0.0.1:32552/mcp")
    exposure.select_option("private")

    result = change(page, "bindings", lambda: form.locator('[type="submit"]').click())
    ready(page, "services")

    workers = api(page, "workers")
    bindings = workers.get("bindings") or []
    b = next((x for x in bindings if x["name"] == "test-svc-loopback"), None)
    assert b is not None, "binding not found after save"
    assert b["port"] == 13777 or str(b["port"]) == "13777"
    assert b["exposure"] == "private"
    assert b["transport"] == "http"

    # --- edit: change port to 13778 ---
    page.locator('[data-act="binding-action"][data-name="test-svc-loopback"][data-action="delete"]').wait_for(state="visible", timeout=5000)
    page.locator('a.btn[href*="edit=test-svc-loopback"]').click()
    ready(page, "services")
    form2 = page.locator('[data-form="binding"]')
    form2.locator("[name=name][readonly]").wait_for()
    port_field = form2.locator('[name="port"]')
    port_field.fill("13778")
    change(page, "bindings", lambda: form2.locator('[type="submit"]').click())
    ready(page, "services")

    workers2 = api(page, "workers")
    b2 = next((x for x in (workers2.get("bindings") or []) if x["name"] == "test-svc-loopback"), None)
    assert b2 is not None
    assert b2["port"] == 13778 or str(b2["port"]) == "13778"

    # Start the actual isolated bridge, inspect health and its enrollment panel.
    name = "test-svc-loopback"
    start = page.locator(f'[data-act="binding-action"][data-name="{name}"][data-action="start"]').first
    with page.expect_response(lambda r: r.url.endswith(f"/api/admin/bindings/{name}/start") and r.request.method == "POST", timeout=45000) as started:
        start.click()
    assert started.value.ok, ("worker startup", started.value.status, started.value.json().get("detail", "")[:160])
    result = started.value.json()
    assert result["running"]
    assert page.request.get("http://127.0.0.1:13778/healthz").ok
    connect = page.locator(f'[data-act="binding-action"][data-name="{name}"][data-action="credential"]')
    result = change(page, f"bindings/{name}/credential", connect.click)
    panel = page.locator("#panel.open")
    panel.wait_for()
    assert panel.locator(".secret-once").inner_text() == result["code"]
    assert panel.locator("a").first.get_attribute("href") == result["url"]
    page.locator('[data-act="panel-close"]').click()
    panel.wait_for(state="detached")

    stop = page.locator(f'[data-act="binding-action"][data-name="{name}"][data-action="stop"]')
    stop.click()
    cancel(page, "Stop service?")
    assert page.request.get("http://127.0.0.1:13778/healthz").ok
    stop.click()
    change(page, f"bindings/{name}/stop", page.locator("#dlg[open] button[type=submit]").click)
    assert next(b for b in api(page, "workers")["bindings"] if b["name"] == name)["desired"] == "stopped"

    # --- delete with confirmation ---
    del_btn = page.locator('[data-act="binding-action"][data-name="test-svc-loopback"][data-action="delete"]')
    del_btn.wait_for(state="visible", timeout=8000)
    del_btn.click()
    cancel(page, "Delete")
    del_btn.click()
    dlg2 = page.locator("#dlg[open]")
    dlg2.wait_for()
    change(page, f"bindings/{name}/delete", dlg2.locator("button[type=submit]").click)
    page.wait_for_timeout(1500)

    workers3 = api(page, "workers")
    gone = next((x for x in (workers3.get("bindings") or []) if x["name"] == "test-svc-loopback"), None)
    assert gone is None, "binding should be deleted"

    passed("binding")

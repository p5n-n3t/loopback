"""Behavior checks for Chromium on disposable gateway state only."""
from __future__ import annotations
import re
from controls import api, change, cancel, ready


def check_scan_actions(page, passed):
    probe_btn = page.locator("#scan-probe")
    plan_btn  = page.locator("#scan-plan-btn")
    link_btn  = page.locator("#scan-link-btn")

    # Initial state: all disabled (nothing selected)
    probe_btn.wait_for()
    assert probe_btn.is_disabled() and plan_btn.is_disabled() and link_btn.is_disabled()

    # Select atlas only → probe+plan enabled, link still disabled (<2)
    atlas_row = page.locator("#scan-table tbody tr[data-id]").filter(has_text="atlas").first
    atlas_row.locator("input[data-change='scan-select']").check()
    page.wait_for_function("!document.querySelector('#scan-probe').disabled")
    assert not plan_btn.is_disabled() and link_btn.is_disabled()

    # --- scan-plan: preview only, assert rendered, never click apply ---
    change(page, "discovery/enroll/plan", plan_btn.click)
    plan_div = page.locator("#scan-plan")
    plan_div.locator("[data-act='scan-apply']").wait_for()
    assert plan_div.inner_text().strip()
    passed("scan-plan")

    # --- scan-probe: start run (ssh blocked on atlas), poll to terminal ---
    run_data = change(page, "discovery/probe", probe_btn.click)
    run_id   = run_data.get("id", "")
    stages   = page.locator("#scan-stages")
    stages.wait_for()
    assert run_id
    for _ in range(30):
        r = api(page, f"discovery/runs/{run_id}")
        if r.get("status") != "running":
            break
        page.wait_for_timeout(1000)
    assert r.get("status") == "done"
    assert r.get("stages") and stages.inner_text().strip()
    passed("scan-probe")

    # --- scan-link: add manual 192.0.2.77:2207, link with atlas, unlink, cleanup ---
    mf = page.locator("form[data-form='scan-manual']")
    mf.locator("#sm_host").fill("192.0.2.77")
    mf.locator("#sm_port").fill("2207")
    change(page, "discovery/manual", lambda: mf.locator("button[type=submit]").click())

    del_entry = page.locator("#scan-manual-list [data-act='scan-manual-del']").last
    del_entry.wait_for()
    manual_id = del_entry.get_attribute("data-id")
    change(page, "discovery/hosts/list", page.locator("[data-act=scan-list]").click)

    # Ensure atlas + manual both selected (sel preserved across probe loadHosts)
    manual_row = page.locator("#scan-table tbody tr[data-id]").filter(has_text="192.0.2.77").first
    manual_row.wait_for()
    for row in (page.locator("#scan-table tbody tr[data-id]").filter(has_text="atlas").first, manual_row):
        cb = row.locator("input[data-change='scan-select']")
        if not cb.is_checked():
            cb.check()
    page.wait_for_function("!document.querySelector('#scan-link-btn').disabled")

    # Cancel path
    link_btn.click()
    cancel(page, "Link selected records?")

    # Restore selections after cancel and re-verify
    for row in (page.locator("#scan-table tbody tr[data-id]").filter(has_text="atlas").first, manual_row):
        cb = row.locator("input[data-change='scan-select']")
        if not cb.is_checked():
            cb.check()
    page.wait_for_function("!document.querySelector('#scan-link-btn').disabled")

    # Actual link: open confirm dialog inside change callback
    def do_link():
        link_btn.click()
        page.locator("#dlg[open]").wait_for()
        page.locator("#dlg[open] button[type=submit]").click()

    change(page, "discovery/identity/link", do_link)

    # Verify linking: expand atlas detail row, find scan-unlink (proves records merged)
    page.locator("#scan-table tbody tr[data-id]").filter(has_text="atlas").first \
        .locator("[data-act='scan-toggle']").click()
    unlink_btn = page.locator("[data-act='scan-unlink']").first
    unlink_btn.wait_for()
    mapping_id = unlink_btn.get_attribute("data-id")
    assert mapping_id

    # Unlink
    def do_unlink():
        unlink_btn.click()
        page.locator("#dlg[open]").wait_for()
        page.locator("#dlg[open] button[type=submit]").click()

    change(page, "discovery/identity/unlink", do_unlink)
    page.wait_for_timeout(500)
    assert page.locator(f"[data-act='scan-unlink'][data-id='{mapping_id}']").count() == 0

    passed("scan-link")

    # Remove manual host
    page.locator(f"[data-act='scan-manual-del'][data-id='{manual_id}']").wait_for()
    change(page, f"discovery/manual/{manual_id}",
           lambda: page.locator(f"[data-act='scan-manual-del'][data-id='{manual_id}']").click(),
           method="DELETE")

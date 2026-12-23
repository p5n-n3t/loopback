"""Behavior checks for Chromium on disposable gateway state only."""
from __future__ import annotations
import re
from controls import api, change, cancel, ready


def check_services(page, passed):
    ready(page, "services")

    # --- discovery-refresh ---
    refresh_btn = page.locator("[data-act='discovery-refresh']")
    refresh_btn.wait_for(state="visible", timeout=8000)
    result = change(page, "discovery/refresh", refresh_btn.click)
    assert result.get("summary") is not None
    page.locator("#main .skeleton").wait_for(state="detached", timeout=15000)
    assert page.locator("#scan-root").count(), "scan-root should be present after discovery-refresh"
    passed("discovery-refresh")

    # --- scan-list (POST discovery/hosts/list) ---
    list_btn = page.locator("[data-act='scan-list']")
    list_btn.wait_for(state="visible", timeout=8000)
    change(page, "discovery/hosts/list", list_btn.click)
    page.locator("#scan-table tbody tr[data-id]").first.wait_for(state="visible", timeout=10000)
    passed("scan-list")

    # Collect initial host IDs for per-row checks
    rows_loc = page.locator("#scan-table tbody tr[data-id]")
    host_ids = [rows_loc.nth(i).get_attribute("data-id") for i in range(rows_loc.count())]
    assert host_ids, "Expected at least one host row in scan table"

    # --- scan-sort x4: click each column, assert aria-sort on its <th> ---
    for sort_key in ("name", "source", "state", "seen"):
        btn = page.locator(f"[data-act='scan-sort'][data-sort='{sort_key}']").first
        btn.wait_for(state="visible", timeout=6000)
        btn.click()
        page.wait_for_timeout(300)
        th = page.locator(f"thead th:has([data-act='scan-sort'][data-sort='{sort_key}'])")
        asc = th.get_attribute("aria-sort")
        assert asc in ("ascending", "descending"), \
            f"scan-sort[{sort_key}]: expected ascending/descending, got {asc!r}"
        passed("scan-sort", sort_key)

    # Reset to name ascending for a stable baseline
    page.locator("[data-act='scan-sort'][data-sort='name']").first.click()
    page.wait_for_timeout(300)
    th_name = page.locator("thead th:has([data-act='scan-sort'][data-sort='name'])")
    if th_name.get_attribute("aria-sort") != "ascending":
        page.locator("[data-act='scan-sort'][data-sort='name']").first.click()
        page.wait_for_timeout(300)

    # Re-collect host IDs after sort (order may differ)
    rows_loc = page.locator("#scan-table tbody tr[data-id]")
    host_ids = [rows_loc.nth(i).get_attribute("data-id") for i in range(rows_loc.count())]

    # --- scan-filter ---
    filter_input = page.locator("[data-input='scan-filter']")
    filter_input.wait_for(state="visible", timeout=4000)
    filter_input.fill("atlas")
    page.wait_for_timeout(400)
    assert page.locator("#scan-table tbody tr[data-id]").count() >= 1, \
        "scan-filter: atlas row should remain visible"
    assert page.locator("#scan-table").get_by_text("atlas", exact=False).count(), \
        "scan-filter: atlas text should appear in table"
    filter_input.fill("")
    page.wait_for_timeout(300)
    passed("scan-filter")

    # --- scan-state ---
    state_sel = page.locator("[data-change='scan-state']")
    state_sel.wait_for(state="visible", timeout=4000)
    state_sel.select_option(index=1)
    page.wait_for_timeout(300)
    # Table content updates (may show empty message — that's valid)
    assert page.locator("#scan-table").inner_text().strip(), \
        "scan-state: scan-table area should have content after state filter"
    state_sel.select_option(value="")
    page.wait_for_timeout(300)
    passed("scan-state")

    # --- scan-probe / scan-plan / scan-link: verify present and disabled with no selection ---
    probe_btn = page.locator("#scan-probe")
    plan_btn = page.locator("#scan-plan-btn")
    link_btn = page.locator("#scan-link-btn")
    probe_btn.wait_for(state="visible", timeout=4000)
    assert probe_btn.is_disabled(), "scan-probe should be disabled with no selection"
    assert plan_btn.is_disabled(), "scan-plan should be disabled with no selection"
    assert link_btn.is_disabled(), "scan-link should be disabled with no selection"
    # scan-probe, scan-plan, scan-link: binding actions — stay UNKNOWN for this subset

    # --- scan-select x4: check each host row by data-id, assert checked state ---
    for h_id in host_ids[:4]:
        cb = page.locator(f"[data-change='scan-select'][data-id='{h_id}']:not([disabled])").first
        if not cb.count():
            continue  # excluded host — skip
        cb.check()
        page.wait_for_timeout(200)
        assert cb.is_checked(), f"scan-select[{h_id}]: checkbox should be checked"
        passed("scan-select", h_id)

    # With selections, probe and plan should now be enabled
    n_sel = sum(
        1 for i in range(page.locator("[data-change='scan-select']").count())
        if page.locator("[data-change='scan-select']").nth(i).is_checked()
    )
    if n_sel:
        assert not probe_btn.is_disabled(), "scan-probe should be enabled after selecting hosts"
        assert not plan_btn.is_disabled(), "scan-plan should be enabled after selecting hosts"
    if n_sel >= 2:
        assert not link_btn.is_disabled(), "scan-link should be enabled with >=2 selected"

    # --- scan-select-all: uncheck all, then check all, verify every enabled row is checked ---
    sel_all = page.locator("[data-change='scan-select-all']")
    sel_all.wait_for(state="visible", timeout=4000)
    sel_all.uncheck()
    page.wait_for_timeout(200)
    sel_all.check()
    page.wait_for_timeout(300)
    # Re-query after table rerender
    all_cbs = page.locator("[data-change='scan-select']:not([disabled])")
    n_enabled = all_cbs.count()
    n_checked = sum(1 for i in range(n_enabled) if all_cbs.nth(i).is_checked())
    assert n_checked == n_enabled, \
        f"scan-select-all: expected {n_enabled} checked, got {n_checked}"
    passed("scan-select-all")

    # Deselect all for clean state
    sel_all.uncheck()
    page.wait_for_timeout(200)

    # --- scan-toggle x4: expand each host row, assert detail visible; then collapse ---
    for h_id in host_ids[:4]:
        open_btn = page.locator(f"[data-act='scan-toggle'][data-id='{h_id}']").first
        open_btn.wait_for(state="visible", timeout=4000)
        open_btn.click()
        page.wait_for_timeout(400)
        detail = page.locator(f"#scan-d-{h_id}")
        detail.wait_for(state="visible", timeout=4000)
        assert detail.is_visible(), f"scan-toggle[{h_id}]: detail row should be visible after open"
        passed("scan-toggle", h_id)
        # Close — the Close button is inside the expanded detail
        close_btn = page.locator(f"[data-act='scan-toggle'][data-id='{h_id}']").last
        close_btn.click()
        page.wait_for_timeout(300)
        detail.wait_for(state="hidden", timeout=4000)


    # The mesh setup snippet is local. Compare the copy with the actual source.
    page.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=page.url.split("/admin")[0])
    copy_btn = page.locator("[data-act='copy-text']").first
    expected = copy_btn.evaluate("""button => button.dataset.copy ??
        button.closest('[data-copy-root]').querySelector('pre,code').textContent""")
    assert expected
    copy_btn.click()
    page.wait_for_function("async text => (await navigator.clipboard.readText()) === text", arg=expected)
    passed("copy-text")

    # --- scan-manual: fill and submit the manual host form ---
    sm_host = page.locator("#sm_host")
    sm_host.wait_for(state="visible", timeout=6000)
    sm_host.fill("loopback-test-manual.local")
    page.locator("#sm_port").fill("2222")
    page.locator("#sm_user").fill("testuser")
    page.locator("#sm_label").fill("fixture-manual")
    manual_form = page.locator("[data-form='scan-manual']")
    submit = manual_form.locator("button[type='submit']")
    change(page, "discovery/manual", submit.click)
    page.wait_for_timeout(500)
    manual_list = page.locator("#scan-manual-list")
    manual_list.wait_for(state="visible", timeout=4000)
    assert "loopback-test-manual.local" in manual_list.inner_text(), \
        "scan-manual: added host should appear in manual list"
    passed("scan-manual")

    # --- scan-manual-del: remove the entry (dynamic — tested but not marked passed) ---
    del_btn = manual_list.locator("[data-act='scan-manual-del']").last
    del_btn.wait_for(state="visible", timeout=4000)
    entry_id = del_btn.get_attribute("data-id")
    change(page, f"discovery/manual/{entry_id}", del_btn.click, method="DELETE")
    page.wait_for_timeout(400)
    if manual_list.is_visible():
        assert "loopback-test-manual.local" not in manual_list.inner_text(), \
            "scan-manual-del: host should be gone from manual list"
    # scan-manual-del is dynamic — not marked passed

    # --- scan-unlink: test if present after re-list (dynamic — not marked passed) ---
    change(page, "discovery/hosts/list", list_btn.click)
    page.wait_for_timeout(600)
    unlink_btn = page.locator("[data-act='scan-unlink']").first
    if unlink_btn.count() and unlink_btn.is_visible():
        unlink_btn.click()
        cancel(page, "Separate")
    # scan-unlink is dynamic — not marked passed

    from scan_actions import check_scan_actions
    from binding_checks import check_bindings
    check_scan_actions(page, passed)
    check_bindings(page, passed)

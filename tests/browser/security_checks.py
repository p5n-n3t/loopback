"""Behavior checks for Chromium on disposable gateway state only."""
from __future__ import annotations
import json
from controls import api, change, cancel, ready


def check_security(page, passed):
    ready(page, "security")

    # Verify the original event controls before adding new fixture events.
    event_buttons = page.locator("[data-act='sec-event']")
    keys = event_buttons.evaluate_all("els => els.map(e => e.dataset.key)")
    for key in keys:
        page.locator(f'[data-act="sec-event"][data-key="{key}"]').click()
        page.locator("#panel.open").wait_for()
        assert "Event" in page.locator("#panel").inner_text()
        page.locator('[data-act="panel-close"]').click()
        page.locator("#panel.open").wait_for(state="detached")
        passed("sec-event", key)
    query = page.locator("[data-input='sec-ev-q']")
    query.fill("fixture-no-match-987654")
    assert not event_buttons.count()
    query.fill("")
    assert event_buttons.count() == len(keys)
    passed("sec-ev-q")
    decision = page.locator("[data-change='sec-ev-dec']")
    decision.select_option("deny")
    assert event_buttons.count() <= len(keys)
    decision.select_option("all")
    assert event_buttons.count() == len(keys)
    passed("sec-ev-dec")

    page.locator("#sec_scope").select_option("gateway")
    page.locator("#sec_reason").fill("disposable browser fixture")
    submit = page.locator("form[data-form='sec-pause'] button[type='submit']")
    submit.click()
    cancel(page, "Pause admission")
    assert not api(page, "security/controls")["controls"]
    submit.click()
    created = change(page, "security/pause", lambda: page.locator("#dlg[open] button[type='submit']").click())
    cid = created["control_id"]
    page.locator(f'button[data-act="sec-resume"][data-id="{cid}"]').wait_for()
    assert any(c["control_id"] == cid and c["active"] for c in api(page, "security/controls")["controls"])
    page.locator(f'button[data-act="sec-resume"][data-id="{cid}"]').click()
    cancel(page, "Resume admission")
    assert any(c["control_id"] == cid for c in api(page, "security/controls")["controls"])
    page.locator(f'button[data-act="sec-resume"][data-id="{cid}"]').click()
    change(page, "security/resume", lambda: page.locator("#dlg[open] button[type='submit']").click())
    page.locator(f'button[data-act="sec-resume"][data-id="{cid}"]').wait_for(state="hidden")
    assert not api(page, "security/controls")["controls"]
    passed("sec-pause")
    passed("sec-resume", cid, dynamic=True)

    guard = page.locator("button[data-act='resource-toggle']")
    prior = api(page, "security/resources")["admission_enabled"]
    change(page, "config", guard.click, method="PUT")
    assert api(page, "security/resources")["admission_enabled"] is not prior
    page.locator(f'button[data-act="resource-toggle"][data-enabled="{int(prior)}"]').wait_for()
    change(page, "config", guard.click, method="PUT")
    assert api(page, "security/resources")["admission_enabled"] is prior
    passed("resource-toggle")

    for action, enabled in (("enable", True), ("freeze", True), ("unfreeze", True), ("reset", True), ("disable", False)):
        control = page.locator(f'[data-act="learn-action"][data-key="{action}"]')
        control.wait_for()
        change(page, "security/learning", control.click)
        assert api(page, "security/learning")["enabled"] is enabled
        passed("learn-action", action, dynamic=action != "enable")

    records = [
        {"type":"attempt","attempt_id":"browser-a","receipt_id":"browser-r","task_id":"browser-t",
         "arm":"cli","task_type":"reconcile","billing":"known_incremental","charge":"2","currency":"USD","provenance":"receipt"},
        {"type":"job","task_id":"browser-t","arm":"cli","accepted":True,"inclusion_reason":"verified","task_type":"reconcile"},
    ]
    upload = {"name":"fixture.json","mimeType":"application/json","buffer":json.dumps({"records":records}).encode()}
    file_input = page.locator('[data-change="usage-import"]')
    file_input.set_input_files(upload)
    cancel(page, "Import usage records")
    assert api(page, "security/value")["display_arms"][0]["direct_cost"] is None
    file_input.set_input_files(upload)
    result = change(page, "security/value/import", lambda: page.locator("#dlg[open] button[type='submit']").click())
    assert result["inserted"] == 2
    page.get_by_text("USD 2.00", exact=True).first.wait_for()
    assert api(page, "security/value")["display_arms"][0]["direct_cost"] == 2
    assert not api(page, "security/value")["comparison_ready"]
    passed("usage-import")

    osv = page.locator("form[data-form='osv']")
    osv.locator("#osvpkg").fill("fixture-package")
    osv.locator("input[name='consent']").check()
    def mock_osv(route):
        payload = route.request.post_data_json
        assert payload == {"consent": True, "packages": [{"name": "fixture-package", "ecosystem": "PyPI"}]}
        route.fulfill(status=200, content_type="application/json", body=json.dumps({
            "coverage":"full","advisories":[{"osv_id":"FIXTURE-1","package_name":"fixture-package","severity":None}],"errors":0}))
    page.route("**/api/admin/security/advisories/refresh", mock_osv)
    osv.locator("button[type='submit'],button:not([type])").click()
    page.get_by_text("FIXTURE-1", exact=True).wait_for()
    page.unroute("**/api/admin/security/advisories/refresh", mock_osv)
    passed("osv")

    policy0 = api(page, "policy")
    deny_orig = list(policy0.get("deny_command_patterns") or [])
    approval_orig = list(policy0.get("require_approval_patterns") or [])

    deny_ta = page.locator("#deny_command_patterns")
    deny_ta.wait_for(state="visible")
    deny_ta.fill("rm -rf /\nshutdown -h")
    deny_ta.dispatch_event("input")

    approval_ta = page.locator("#require_approval_patterns")
    approval_ta.wait_for(state="visible")
    approval_ta.fill("sudo .*\napt-get install")
    approval_ta.dispatch_event("input")
    page.wait_for_timeout(300)

    # Valid patterns → no invalid-regex badge
    assert page.locator("[data-regex-out='deny_command_patterns'] .badge").count() == 0
    assert page.locator("[data-regex-out='require_approval_patterns'] .badge").count() == 0

    result = change(page, "policy", lambda: page.locator("form[data-form='security'] button[type='submit']").click(), method="PUT")
    assert "rm -rf /" in result["policy"].get("deny_command_patterns", [])
    assert "sudo .*" in result["policy"].get("require_approval_patterns", [])

    passed("regex", "deny_command_patterns")
    passed("regex", "require_approval_patterns")

    # Round-trip via settings to verify persistence
    page.locator("#nav [data-route='settings']").click()
    ready(page, "settings")
    page.locator("#nav [data-route='security']").click()
    ready(page, "security")
    assert "rm -rf /" in page.locator("#deny_command_patterns").input_value()
    assert "sudo .*" in page.locator("#require_approval_patterns").input_value()

    # Restore original patterns
    page.locator("#deny_command_patterns").fill("\n".join(deny_orig))
    page.locator("#require_approval_patterns").fill("\n".join(approval_orig))
    r2 = change(page, "policy", lambda: page.locator("form[data-form='security'] button[type='submit']").click(), method="PUT")
    assert r2["policy"].get("deny_command_patterns") == deny_orig
    assert r2["policy"].get("require_approval_patterns") == approval_orig

    # Verify restoration via settings readback
    page.locator("#nav [data-route='settings']").click()
    ready(page, "settings")
    page.locator("#nav [data-route='security']").click()
    ready(page, "security")
    assert page.locator("#deny_command_patterns").input_value() == "\n".join(deny_orig)

    passed("security")

    # Discard test: edit then click refresh, verify not persisted
    page.locator("#deny_command_patterns").fill("shouldbediscarded_xyz")
    page.locator("button[data-act='refresh']").click()
    page.wait_for_timeout(1200)
    assert "shouldbediscarded_xyz" not in page.locator("#deny_command_patterns").input_value()

    passed("refresh")

    # Rollback dialog cancel path
    page.locator("button[data-act='rollback']").click()
    cancel(page, "Roll back configuration")

    passed("rollback")


def check_backup(page, passed):
    ready(page, "backup")

    # Set canary display_name via settings so restore is detectable
    page.locator("#nav [data-route='settings']").click()
    ready(page, "settings")
    name_field = page.locator("#f_display_name")
    name_field.wait_for(state="visible")
    pre_name = name_field.input_value()
    name_field.fill("BackupCanary")
    change(page, "config", lambda: page.locator("form[data-form='settings'] button[type='submit']").click(), method="PUT")

    # Create backup (captures canary state)
    page.locator("#nav [data-route='backup']").click()
    ready(page, "backup")
    r = change(page, "backups", lambda: page.locator("button[data-act='backup-create']").click())
    created_name = r["name"]
    page.wait_for_timeout(800)

    row = page.locator(f"tr:has(code:text-is('{created_name}'))")
    row.wait_for(state="visible")

    passed("backup-create")

    # Mutate display_name so restore is detectable
    page.locator("#nav [data-route='settings']").click()
    ready(page, "settings")
    page.locator("#f_display_name").fill("PostBackupName")
    change(page, "config", lambda: page.locator("form[data-form='settings'] button[type='submit']").click(), method="PUT")

    page.locator("#nav [data-route='backup']").click()
    ready(page, "backup")

    restore_btn = page.locator(f"tr:has(code:text-is('{created_name}'))").locator("button[data-act='backup-restore']")
    restore_btn.wait_for(state="visible")

    # Cancel path: wrong typed text must keep dialog open
    restore_btn.click()
    dlg = page.locator("#dlg[open]")
    dlg.wait_for(state="visible")
    assert "Restore backup" in dlg.locator("#dlgTitle").inner_text()
    dlg.locator("#dlgTyped").fill("wrongname")
    dlg.locator("button[type='submit']").click()
    page.wait_for_timeout(300)
    assert dlg.is_visible(), "dialog must stay open on wrong typed text"
    dlg.locator("[data-close]").click()
    dlg.wait_for(state="hidden")

    # Actually restore with correct typed name
    restore_btn.click()
    dlg.wait_for(state="visible")
    dlg.locator("#dlgTyped").fill(created_name)
    change(page, f"backups/{created_name}/restore", lambda: dlg.locator("button[type='submit']").click())
    page.wait_for_timeout(1500)

    # Verify restoration via settings readback: display_name must be canary
    page.locator("#nav [data-route='settings']").click()
    ready(page, "settings")
    name_after = page.locator("#f_display_name").input_value()
    assert name_after == "BackupCanary", f"backup restore failed: got {name_after!r}"

    # Restore pre-test display_name
    page.locator("#f_display_name").fill(pre_name)
    change(page, "config", lambda: page.locator("form[data-form='settings'] button[type='submit']").click(), method="PUT")

    # Rollback dialog cancel
    page.locator("#nav [data-route='backup']").click()
    ready(page, "backup")
    page.locator("button[data-act='rollback']").click()
    cancel(page, "Roll back configuration")

    passed("rollback")


def check_updates(page, passed):
    ready(page, "updates")

    cfg0 = api(page, "config")
    maint0 = cfg0.get("maintenance") or {}
    channel_orig = maint0.get("update_channel", "stable")
    interval_orig = maint0.get("update_check_interval_hours", 24)

    # Set canary display_name for readback verification
    page.locator("#nav [data-route='settings']").click()
    ready(page, "settings")
    name_field = page.locator("#f_display_name")
    name_field.wait_for(state="visible")
    orig_display = name_field.input_value()
    name_field.fill("UpdateTestNode")
    change(page, "config", lambda: page.locator("form[data-form='settings'] button[type='submit']").click(), method="PUT")

    page.locator("#nav [data-route='updates']").click()
    ready(page, "updates")

    # Set channel to off, interval to 0
    channel_sel = page.locator("#f_update_channel")
    channel_sel.wait_for(state="visible")
    channel_sel.select_option("off")
    page.locator("#f_update_check_interval_hours").fill("0")
    r = change(page, "config", lambda: page.locator("form[data-form='updates'] button[type='submit']").click(), method="PUT")
    assert (r["config"].get("maintenance") or {}).get("update_channel") == "off"

    # Round-trip: settings shows canary, updates shows channel=off
    page.locator("#nav [data-route='settings']").click()
    ready(page, "settings")
    assert page.locator("#f_display_name").input_value() == "UpdateTestNode"
    page.locator("#nav [data-route='updates']").click()
    ready(page, "updates")
    assert page.locator("#f_update_channel").input_value() == "off"

    # Trigger update-check; no network → update must not be available
    check_btn = page.locator("button[data-act='update-check']")
    check_btn.wait_for(state="visible")
    change(page, "updates/check", lambda: check_btn.click())
    page.wait_for_timeout(500)

    u = api(page, "updates")
    assert not u.get("available"), "no network: update must not be available"
    assert u.get("channel") == "off"

    passed("update-check")

    # Restore original channel and interval
    page.locator("#f_update_channel").select_option(channel_orig)
    page.locator("#f_update_check_interval_hours").fill(str(interval_orig if interval_orig is not None else 24))
    r2 = change(page, "config", lambda: page.locator("form[data-form='updates'] button[type='submit']").click(), method="PUT")
    assert (r2["config"].get("maintenance") or {}).get("update_channel") == channel_orig

    passed("updates")

    # Restore display_name
    page.locator("#nav [data-route='settings']").click()
    ready(page, "settings")
    page.locator("#f_display_name").fill(orig_display)
    change(page, "config", lambda: page.locator("form[data-form='settings'] button[type='submit']").click(), method="PUT")

    # Final verification
    page.locator("#nav [data-route='updates']").click()
    ready(page, "updates")
    assert page.locator("#f_update_channel").input_value() == channel_orig

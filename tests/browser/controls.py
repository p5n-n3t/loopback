"""Behavior checks for Chromium on disposable gateway state only."""
from __future__ import annotations
import re


def api(page, path):
    response = page.request.get(page.url.split("/admin", 1)[0] + "/api/admin/" + path)
    assert response.ok, (path, response.status)
    return response.json()


def change(page, path, action, method="POST"):
    with page.expect_response(lambda r: r.url.endswith("/api/admin/" + path) and r.request.method == method) as answer:
        action()
    response = answer.value
    assert response.ok, (path, response.status)
    return response.json()


def cancel(page, title):
    dialog = page.locator("#dlg[open]")
    dialog.wait_for()
    assert title in dialog.locator("#dlgTitle").inner_text()
    dialog.locator("[data-close]").click()
    dialog.wait_for(state="hidden")


def check_tools(page, passed):
    boxes = 'input[data-change="tool-toggle"]'
    names = page.locator(boxes).evaluate_all("els=>els.map(e=>e.dataset.name)")
    assert names and len(set(names)) == len(names)

    def catalog():
        return {t["name"]: t["configured"] for t in api(page, "tools")}

    def verify(action, requested):
        before = catalog()
        answer = change(page, "policy/tools", action)
        after = catalog()
        assert after == {t["name"]: t["configured"] for t in answer["tools"]}
        assert all(after[n] == before[n] for n in names if n not in requested)
        for name, configured in requested.items():
            assert after[name] == configured, name
        page.wait_for_function("""state=>Array.from(document.querySelectorAll('input[data-change=tool-toggle]'))
            .every(e=>e.checked===state[e.dataset.name])""", arg=after)
        advertised = sum(t["advertised"] for t in answer["tools"])
        summary = page.locator("[data-tools-summary]").inner_text()
        assert f"{sum(after.values())} allowed by tool policy" in summary
        assert f"{advertised} advertised in tools/list" in summary

    original = catalog()
    for name in names:
        box = page.locator(f'{boxes}[data-name="{name}"]')
        before = box.is_checked()
        verify(box.click, {name: not before})
        if box.is_checked() != before:
            verify(box.click, {name: before})
        passed("tool-toggle", name)
    assert catalog() == original

    rows = page.locator("tr[data-tool-name]").evaluate_all("els=>els.map(e=>[e.dataset.toolGroup,e.dataset.toolName])")
    for group in sorted(set(g for g, _ in rows)):
        for state in (0, 1):
            button = page.locator(f'button[data-act="tools-group"][data-group="{group}"][data-on="{state}"]')
            verify(button.click, {name: bool(state) for g, name in rows if g == group})
            passed("tools-group", group + "/" + str(state))
    search = page.get_by_label("Filter tools")
    search.fill("read_file")
    shown = page.locator("tr[data-tool-name]:visible").evaluate_all("els=>els.map(e=>e.dataset.toolName)")
    assert "read_file" in shown and len(shown) < len(names)
    off, on = page.get_by_test_id("tools-deselect-all"), page.get_by_test_id("tools-select-all")
    verify(off.click, dict.fromkeys(shown, False))
    verify(on.click, dict.fromkeys(shown, True))
    search.fill("")
    assert page.locator("tr[data-tool-name]:visible").count() == len(names)
    passed("tool-filter")
    off.click()
    cancel(page, "Disable every tool?")
    assert catalog() == original
    off.click()
    verify(page.locator("#dlg [type=submit]").click, dict.fromkeys(names, False))
    assert "*" in api(page, "policy")["denied_tools"]
    passed("tools-bulk", "0")
    verify(on.click, dict.fromkeys(names, True))
    assert catalog() == original
    passed("tools-bulk", "1")


def check_shell(page, passed):
    current = api(page, "policy")
    names = page.locator('[data-act="set-profile"]').evaluate_all("els=>els.map(e=>e.dataset.name)")
    for name in names:
        page.locator(f'[data-act="set-profile"][data-name="{name}"]').click()
        cancel(page, "Switch profile?")
        assert api(page, "policy")["profile"] == current["profile"]
    for name in [*names, current["profile"]]:
        page.locator(f'[data-act="set-profile"][data-name="{name}"]').click()
        change(page, "policy", page.locator("#dlg [type=submit]").click, "PUT")
        page.locator(f'[data-act="set-profile"][data-name="{name}"]').wait_for(state="detached")
        assert api(page, "policy")["profile"] == name
        if name in names:
            passed("set-profile", name)
    page.locator('[data-change="policy-flag"]').first.wait_for()
    assert page.locator('[data-change="policy-flag"]').count() == 4
    for item in page.locator('[data-change="policy-flag"]').all():
        key = item.get_attribute("data-key")
        before = item.is_checked()
        for enabled in (not before, before):
            change(page, "policy", item.click, "PUT")
            assert api(page, "policy")[key] == enabled
            assert item.is_checked() == enabled
        passed("policy-flag", key)
    sandbox = page.locator('[data-change="sandbox-enforcement"]')
    prior = api(page, "config")["sandbox"]
    assert sandbox.is_checked()
    sandbox.click()
    cancel(page, "Disable OS sandbox?")
    page.wait_for_function("()=>document.querySelector('[data-change=sandbox-enforcement]').checked")
    assert api(page, "config")["sandbox"] == prior
    sandbox.click()
    page.locator("#dlgTyped").fill("incorrect")
    page.locator("#dlg [type=submit]").click()
    assert page.locator("#dlgTyped.invalid").is_visible()
    assert api(page, "config")["sandbox"] == prior
    page.locator("#dlgTyped").fill("DISABLE SANDBOX")
    change(page, "config", page.locator("#dlg [type=submit]").click, "PUT")
    page.locator('[data-change="sandbox-enforcement"]:not(:checked):enabled').wait_for()
    disabled = api(page, "config")["sandbox"]
    assert disabled["backend"] == "none" and not disabled["require_enforcement"]
    change(page, "config", sandbox.click, "PUT")
    page.locator('[data-change="sandbox-enforcement"]:checked:enabled').wait_for()
    assert api(page, "config")["sandbox"] == prior
    passed("sandbox-enforcement")
    ack = page.locator('[data-change="ack"]')
    ack.click()
    cancel(page, "Allow unconfined shell?")
    assert api(page, "config")["sandbox"] == prior
    ack.click()
    change(page, "config", page.locator("#dlg [type=submit]").click, "PUT")
    page.locator('[data-change="ack"]:checked:enabled').wait_for()
    assert api(page, "config")["sandbox"]["acknowledge_unenforced"]
    change(page, "config", ack.click, "PUT")
    assert api(page, "config")["sandbox"] == prior
    passed("ack")
    with page.expect_response(lambda r: r.url.endswith("/api/admin/approvals")) as response:
        page.locator('[data-act="appr-reload"]').click()
    assert response.value.ok
    page.locator("#appr-queue").wait_for()
    passed("appr-reload")
    history = page.locator("#appr-filter")
    for state in ("approved", "denied", "expired", "consumed", "all"):
        path = "approvals/history?limit=100" + ("" if state == "all" else "&status=" + state)
        answer = change(page, path, lambda: history.select_option(state), "GET")
        assert history.input_value() == state
        rows = answer if isinstance(answer, list) else answer.get("approvals", answer.get("history", []))
        assert all(item["status"] == state or state == "all" for item in rows)
        assert page.locator("#appr-history-table").inner_text()
    passed("appr-filter")


def check_backup(page, passed):
    create = page.locator('[data-act="backup-create"]')
    result = change(page, "backups", create.click)
    name = result["name"]
    restore = page.locator(f'[data-act="backup-restore"][data-name="{name}"]')
    restore.wait_for()
    assert any(row["name"] == name for row in api(page, "backups"))
    passed("backup-create")
    restore.click()
    cancel(page, "Restore backup?")
    assert api(page, "backups")[0]["size"] == result["size"] > 0
    page.locator('[data-act="rollback"]').click()
    cancel(page, "Roll back configuration?")


def check_local(page, passed):
    answer = change(page, "sandbox/self-test", page.locator('[data-act="selftest"]').click)
    page.locator("#selftest .alert").wait_for()
    assert ("passed" if answer["ok"] else "failed") in page.locator("#selftest .alert b").inner_text()
    passed("selftest")
    form = page.locator('form[data-form="shellcwd"]')
    before = api(page, "config")
    for command, cwd in (("/bin/sh", api(page, "identity")["home"]),
                         (before.get("shell"), before.get("initial_cwd"))):
        form.locator('[name="shell"]').fill(command or "")
        form.locator('[name="initial_cwd"]').fill(cwd or "")
        change(page, "config", form.locator("button[type=submit]").click, "PUT")
        ready(page, "local")
        actual = api(page, "config")
        assert actual.get("shell") == command and actual.get("initial_cwd") == cwd
    passed("shellcwd")


def ready(page, route):
    name = "" if route == "overview" else route
    page.locator(f'#nav [data-route="{name}"][aria-current="page"]').wait_for(state="attached")
    page.locator("#main .skeleton").wait_for(state="detached", timeout=20000)
    assert not page.locator("#main").get_by_text("Something went wrong", exact=True).count()
    assert page.locator("#main").inner_text().strip()


def check_links(page, route, report):
    for item in report["controls"]:
        if item["route"] != route or item["action"] != "a" or not item["key"].startswith("#/"):
            continue
        href = item["key"]
        target = href[2:].split("?")[0]
        page.locator(f'#main a[href="{href}"]').first.click()
        ready(page, target)
        assert page.url.endswith(href)
        if "new=1" in href:
            assert page.locator('[data-form="binding"] [name="name"]').evaluate("e=>document.activeElement===e")
        if "target=local" in href:
            assert page.locator("#f_target").input_value() == "local"
        original = "" if route == "overview" else route
        page.locator(f'#nav [data-route="{original}"]').click()
        ready(page, route)
        item.update(verdict="PASS", reason="clicked, inspected destination and returned")


def check_settings(page, passed):
    theme = page.locator("#f_theme")
    for value in ("dark", "light", "auto"):
        theme.select_option(value)
        if value == "auto":
            for color in ("dark", "light"):
                page.emulate_media(color_scheme=color)
                page.wait_for_function("c=>document.documentElement.dataset.theme===c", arg=color)
        else:
            assert page.locator("html").get_attribute("data-theme") == value
        page.reload()
        ready(page, "settings")
        assert theme.input_value() == value
    passed("theme")
    name = page.locator("#f_display_name")
    before = name.input_value()
    name.fill("discarded")
    page.locator('[data-act="refresh"]').click()
    ready(page, "settings")
    assert name.input_value() == before
    passed("refresh")
    for value in ("Fixture workstation", before):
        name.fill(value)
        change(page, "config", page.locator('[data-form=settings] [type=submit]').click, "PUT")
        page.reload()
        ready(page, "settings")
        assert name.input_value() == value and (api(page, "config").get("display_name") or "") == value
    passed("settings")


def run_checks(page, route, report, external=None):
    verified = []

    def passed(action, key="", *, dynamic=False):
        items = [c for c in report["controls"] if c["route"] == route and c["action"] == action and c["key"] == key]
        if dynamic and not items:
            item = {"route": route, "index": len(report["controls"]), "action": action,
                    "key": key, "disabled": False, "verdict": "UNKNOWN", "reason": "created during fixture"}
            report["controls"].append(item)
            items = [item]
        assert len(items) == 1, (route, action, key, len(items))
        verified.append(items[0])
    try:
        check_links(page, route, report)
    except Exception as exc:
        import traceback
        traceback.print_exc()
        report["checks"].append({"route": route, "case": "links", "verdict": "FAIL", "error": type(exc).__name__})
        page.locator(f'#nav [data-route="{"" if route == "overview" else route}"]').click()
        ready(page, route)
    fn = external or {"topology": check_topology, "tools": check_tools, "shell": check_shell, "backup": check_backup,
          "local": check_local, "settings": check_settings}.get(route)
    if fn:
        try:
            fn(page, passed)
            for item in verified:
                item.update(verdict="PASS", reason="clicked and verified")
        except Exception as exc:
            import traceback
            traceback.print_exc()
            report["checks"].append({"route": route, "case": fn.__name__, "verdict": "FAIL", "error": type(exc).__name__})
            page.keyboard.press("Escape")


def check_topology(page, passed):
    legend = page.locator('[data-act="topo-legend"]')
    legend.click()
    assert page.locator("#topoLegend").is_visible()
    legend.click()
    assert not page.locator("#topoLegend").is_visible()
    passed("topo-legend")
    table = page.locator('[data-act="topo-table"]')
    table.click()
    assert page.locator("#topoTbl").is_visible()
    assert page.locator("#topoTbl table tbody tr").count()
    table.click()
    assert not page.locator("#topoTbl").is_visible()
    passed("topo-table")
    svg = page.locator("#topoSvg")
    svg.locator("[data-nid]").first.wait_for()
    mark = svg.locator(".shield-mark")
    assert mark.count() == 1
    assert mark.evaluate("g => g.querySelector('text').getComputedTextLength() <= +g.querySelector('rect').getAttribute('width') - 4")
    before = svg.get_attribute("viewBox")
    for factor in ("0.8", "1.25"):
        previous = svg.get_attribute("viewBox")
        page.locator(f'[data-act="topo-zoom"][data-f="{factor}"]').click()
        assert svg.get_attribute("viewBox") != previous
        passed("topo-zoom", factor)
    page.locator('[data-act="topo-zoom"]').first.click()
    page.locator('[data-act="topo-fit"]').click()
    assert svg.get_attribute("viewBox") == before
    passed("topo-fit")
    page.locator("#topoFilter").select_option("unreachable")
    assert svg.locator(".dim").count() > 0
    page.locator("#topoFilter").select_option("all")
    assert not svg.locator(".dim").count()
    passed("topo-filter")
    data = change(page, "topology/refresh", page.locator('[data-act="topo-refresh"]').click)
    assert data["nodes"] and data["edges"]
    svg.locator('[data-traffic-state="measured"]').first.wait_for()
    assert svg.locator(".flow-tx").count() == 1
    assert svg.locator(".flow-rx").count() == 2
    assert svg.locator('[data-traffic-state="measured"]:not(:has(.flow))').count() == 1
    page.emulate_media(reduced_motion="reduce")
    assert svg.locator(".flow").first.evaluate("e=>getComputedStyle(e).animationName") == "none"
    page.emulate_media(reduced_motion="no-preference")
    passed("topo-refresh")
    svg.locator("[data-nid]").first.click()
    assert page.locator("#panel.open").is_visible()
    page.locator('[data-act="panel-close"]').click()
    page.locator("#panel.open").wait_for(state="detached")
    bidirectional = svg.locator(".te:has(.flow-tx):has(.flow-rx)")
    bidirectional.focus()
    page.keyboard.press("Enter")
    page.locator("#panel .traffic-detail").wait_for()
    assert "TX gateway" in page.locator("#panel").inner_text()
    page.locator('[data-act="panel-close"]').click()

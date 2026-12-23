"""Behavior checks for Chromium on disposable gateway state only."""
from __future__ import annotations
from controls import api, change, cancel, ready


def _nodes(page):
    data = api(page, "nodes")
    return data if isinstance(data, list) else data.get("nodes", [])


def _ssh_list(page):
    data = api(page, "ssh")
    return data if isinstance(data, list) else data.get("targets", [])


def _base(page):
    return page.url.split("/admin", 1)[0] + "/admin"


def check_fleet(page, passed):
    ready(page, "fleet")
    page.locator('[data-form="node"]').wait_for(timeout=5000)

    # Add fixture-a node
    page.locator('#f_name').fill("fixture-a")
    page.locator('#f_url').fill("http://127.0.0.1:32123/mcp")
    change(page, "nodes",
           lambda: page.locator('[data-form="node"] button[type="submit"]').click())
    page.locator("text=Node saved").last.wait_for(timeout=5000)
    nodes = _nodes(page)
    fa = next((n for n in nodes if n["name"] == "fixture-a"), None)
    assert fa is not None and fa.get("enabled") is not False
    passed("node")

    # Probe fixture-a (dynamic control, no passed)
    probe = page.locator('[data-act="probe"][data-kind="nodes"][data-name="fixture-a"]')
    probe.wait_for(timeout=5000)
    result = change(page, "nodes/fixture-a/probe", probe.click)
    page.locator("#panel.open").wait_for()
    assert result.get("status") and page.locator("#panelBody h3").first.text_content() == "Result"
    page.locator('[data-act="panel-close"]').click()
    page.locator("#panel.open").wait_for(state="detached")
    ready(page, "fleet")

    # Edit fixture-a via link
    page.locator('[href="#/fleet?edit=fixture-a"]').first.click()
    ready(page, "fleet")
    page.locator("#f_name[readonly]").wait_for()
    display = page.locator('#f_display_name')
    display.wait_for(timeout=5000)
    display.fill("Fixture A Updated")
    change(page, "nodes",
           lambda: page.locator('[data-form="node"] button[type="submit"]').click())
    page.locator("text=Node saved").last.wait_for(timeout=5000)
    ready(page, "fleet")
    nodes = _nodes(page)
    fa = next((n for n in nodes if n["name"] == "fixture-a"), None)
    assert fa is not None and fa.get("display_name") == "Fixture A Updated"

    # Cancel remove
    remove = page.locator('[data-act="remove-machine"][data-kind="nodes"][data-name="fixture-a"]')
    remove.wait_for(timeout=5000)
    remove.click()
    cancel(page, "Remove")
    assert any(n["name"] == "fixture-a" for n in _nodes(page))

    # Confirm remove
    remove.click()
    dlg = page.locator("#dlg[open]")
    dlg.wait_for()
    dlg.locator("button.danger").click()
    dlg.wait_for(state="hidden", timeout=5000)
    remove.wait_for(state="detached", timeout=5000)
    assert not any(n["name"] == "fixture-a" for n in _nodes(page))


def check_ssh(page, passed):
    ready(page, "ssh")
    page.locator('[data-form="ssh"]').wait_for(timeout=5000)

    # Add SSH target (loopback only, no real host needed for form submission)
    page.locator('#f_name').fill("loopback-ssh-test")
    page.locator('#f_host').fill("127.0.0.1")
    page.locator('#f_port').fill("22")
    page.locator('#f_user').fill("loopback-test")
    change(page, "ssh",
           lambda: page.locator('[data-form="ssh"] button[type="submit"]').click())
    page.locator("text=SSH target saved").last.wait_for(timeout=5000)
    targets = _ssh_list(page)
    t = next((s for s in targets if s["name"] == "loopback-ssh-test"), None)
    assert t is not None and t["host"] == "127.0.0.1"
    passed("ssh")

    # Probe (dynamic control, no passed)
    probe = page.locator('[data-act="probe"][data-kind="ssh"][data-name="loopback-ssh-test"]')
    probe.wait_for(timeout=5000)
    result = change(page, "ssh/loopback-ssh-test/probe", probe.click)
    page.locator("#panel.open").wait_for()
    assert result.get("status") and page.locator("#panelBody h3").first.text_content() == "Result"
    page.locator('[data-act="panel-close"]').click()
    page.locator("#panel.open").wait_for(state="detached")
    ready(page, "ssh")

    # Edit SSH target
    page.locator('[href="#/ssh?edit=loopback-ssh-test"]').first.click()
    ready(page, "ssh")
    page.locator("#f_name[readonly]").wait_for()
    page.locator('#f_host').fill("127.0.0.2")
    change(page, "ssh",
           lambda: page.locator('[data-form="ssh"] button[type="submit"]').click())
    page.locator("text=SSH target saved").last.wait_for(timeout=5000)
    page.wait_for_url(lambda url: url.endswith("#/ssh"))
    ready(page, "ssh")
    targets = _ssh_list(page)
    t = next((s for s in targets if s["name"] == "loopback-ssh-test"), None)
    assert t is not None and t["host"] == "127.0.0.2"

    # Cancel remove
    remove = page.locator('[data-act="remove-machine"][data-kind="ssh"][data-name="loopback-ssh-test"]')
    remove.wait_for(timeout=5000)
    remove.click()
    cancel(page, "Remove")
    assert any(s["name"] == "loopback-ssh-test" for s in _ssh_list(page))

    # Confirm remove
    remove.click()
    dlg = page.locator("#dlg[open]")
    dlg.wait_for()
    dlg.locator("button.danger").click()
    dlg.wait_for(state="hidden", timeout=5000)
    remove.wait_for(state="detached", timeout=5000)
    assert not any(s["name"] == "loopback-ssh-test" for s in _ssh_list(page))


def check_filesystem(page, passed):
    ready(page, "filesystem")

    # Independent setup: add fixture-a node for remote override test
    base = _base(page)
    page.goto(base + "/#/fleet")
    ready(page, "fleet")
    page.locator('[data-form="node"]').wait_for(timeout=5000)
    page.locator('#f_name').fill("fixture-a")
    page.locator('#f_url').fill("http://127.0.0.1:32123/mcp")
    change(page, "nodes",
           lambda: page.locator('[data-form="node"] button[type="submit"]').click())
    page.locator("text=Node saved").last.wait_for(timeout=5000)
    assert any(n["name"] == "fixture-a" for n in _nodes(page))

    page.goto(base + "/#/filesystem")
    ready(page, "filesystem")

    # fs-target: change selector to fixture-a and verify view reloads
    target_sel = page.locator('[data-change="fs-target"]')
    target_sel.wait_for(timeout=5000)
    target_sel.select_option("fixture-a")
    ready(page, "filesystem")
    assert page.locator('[data-change="fs-target"]').input_value() == "fixture-a"
    passed("fs-target")

    # Switch back to local for local path tests
    page.locator('[data-change="fs-target"]').select_option("local")
    ready(page, "filesystem")

    # fs-validate: type a local path and wait for validation feedback
    path_input = page.locator('#fsPath')
    path_input.wait_for(timeout=5000)
    path_input.fill("/home/loopback-test/projects")
    page.wait_for_function(
        "() => (document.querySelector('#fsVal')?.textContent || '').trim().length > 0",
        timeout=5000,
    )
    val_text = page.locator('#fsVal').inner_text()
    assert val_text.strip()
    passed("fs-validate")

    # fs-add: submit and verify row appears in allowed roots table
    page.locator('[name="mode"]').select_option("rw")
    page.locator('[data-form="fs-add"] button[type="submit"]').click()
    page.locator('#fsRoots').get_by_text("/home/loopback-test/projects").wait_for(timeout=5000)
    passed("fs-add")

    # fs-mode: toggle mode on row 0 and verify label flips
    mode_btn = page.locator('[data-act="fs-mode"][data-i="0"]')
    mode_btn.wait_for(timeout=5000)
    before_mode = mode_btn.inner_text().strip()
    mode_btn.click()
    expected = "read-only" if "read/write" in before_mode else "read/write"
    page.locator(f'[data-act="fs-mode"][data-i="0"]:has-text("{expected}")').wait_for(timeout=3000)
    passed("fs-mode")

    # fs-revoke: revoke row 0 and verify it disappears
    revoke_btn = page.locator('[data-act="fs-revoke"][data-i="0"]')
    revoke_btn.wait_for(timeout=5000)
    first_root = page.locator("#fsRoots tr[data-i], #fsRoots tbody tr").first.locator("code").inner_text()
    revoke_btn.click()
    assert first_root not in page.locator("#fsRoots code").all_text_contents()
    passed("fs-revoke")

    # Add /home/loopback-test to test fs-save
    path_input = page.locator('#fsPath')
    path_input.fill("/home/loopback-test")
    page.locator('[name="mode"]').select_option("rw")
    page.locator('[data-form="fs-add"] button[type="submit"]').click()
    page.locator('#fsRoots').get_by_text("/home/loopback-test", exact=True).wait_for(timeout=5000)

    # fs-save: save and verify via API readback
    page.locator('[data-act="fs-save"]').click()
    page.locator("text=Permissions saved").last.wait_for(timeout=5000)
    perms = api(page, "permissions?target=local")
    roots = perms.get("allowed_roots", [])
    root_paths = [r["path"] if isinstance(r, dict) else r for r in roots]
    assert "/home/loopback-test" in root_paths
    passed("fs-save")

    # refresh (discard): add unsaved path, discard, verify gone
    path_input = page.locator('#fsPath')
    path_input.fill("/tmp/loopback-discard-check")
    page.locator('[data-form="fs-add"] button[type="submit"]').click()
    page.locator('#fsRoots').get_by_text("/tmp/loopback-discard-check").wait_for(timeout=5000)
    page.locator('[data-act="refresh"]').click()
    ready(page, "filesystem")
    assert not page.locator('#fsRoots').get_by_text("/tmp/loopback-discard-check").count()
    passed("refresh")

    # Test remote override with fixture-a
    page.locator('[data-change="fs-target"]').select_option("fixture-a")
    ready(page, "filesystem")
    page.locator(".alert:has-text('No override yet')").wait_for(timeout=5000)

    # Add remote path and save to create override
    path_input = page.locator('#fsPath')
    path_input.fill("/home/loopback-test/projects")
    page.locator('[name="mode"]').select_option("rw")
    page.locator('[data-form="fs-add"] button[type="submit"]').click()
    page.locator('#fsRoots').get_by_text("/home/loopback-test/projects").wait_for(timeout=5000)
    page.locator('[data-act="fs-save"]').click()
    page.locator("text=Permissions saved").last.wait_for(timeout=5000)
    perms = api(page, "permissions?target=fixture-a")
    roots = perms.get("allowed_roots", [])
    root_paths = [r["path"] if isinstance(r, dict) else r for r in roots]
    assert "/home/loopback-test/projects" in root_paths

    # fs-drop: remove override (dynamic control after override created, no passed)
    drop_btn = page.locator('[data-act="fs-drop"]')
    drop_btn.wait_for(timeout=5000)
    drop_btn.click()
    dlg = page.locator("#dlg[open]")
    dlg.wait_for()
    dlg.locator("button:has-text('Remove override')").click()
    dlg.wait_for(state="hidden", timeout=5000)
    page.locator("text=Override removed").wait_for(timeout=5000)
    policy_resp = api(page, "policy")
    policy_data = policy_resp.get("policy", policy_resp)
    assert "fixture-a" not in (policy_data.get("targets") or {})

    # Cleanup: remove fixture-a node
    page.goto(base + "/#/fleet")
    ready(page, "fleet")
    remove = page.locator('[data-act="remove-machine"][data-kind="nodes"][data-name="fixture-a"]')
    remove.wait_for(timeout=5000)
    remove.click()
    dlg = page.locator("#dlg[open]")
    dlg.wait_for()
    dlg.locator("button.danger").click()
    dlg.wait_for(state="hidden", timeout=5000)
    remove.wait_for(state="detached", timeout=5000)
    assert not any(n["name"] == "fixture-a" for n in _nodes(page))


def check_jobs(page, passed):
    ready(page, "jobs")

    refresh_btn = page.locator('[data-act="refresh"]')
    refresh_btn.wait_for(timeout=5000)

    # Read fixture state before interacting
    jobs_data = api(page, "jobs")
    jobs = jobs_data.get("jobs", [])
    terminals = jobs_data.get("terminals", [])
    fixture_job = next((j for j in jobs if j.get("running")), None)
    assert fixture_job is not None, "Seeded running job required in fixture"
    fixture_term = next((t for t in terminals if t.get("alive")), None)
    assert fixture_term is not None, "Seeded alive terminal required in fixture"

    job_id = fixture_job["id"]
    term_id = fixture_term["id"]

    # refresh: click and verify tables still present, data unchanged
    refresh_btn.click()
    page.locator("table").first.wait_for(timeout=5000)
    jobs_data2 = api(page, "jobs")
    assert any(j["id"] == job_id for j in jobs_data2.get("jobs", []))
    passed("refresh")

    # Cancel stop job (dynamic control, no passed)
    stop_btn = page.locator(f'[data-act="stop-job"][data-id="{job_id}"]')
    stop_btn.wait_for(timeout=5000)
    stop_btn.click()
    cancel(page, "Stop job")
    jobs_data = api(page, "jobs")
    job = next((j for j in jobs_data.get("jobs", []) if j["id"] == job_id), None)
    assert job is not None and job.get("running"), "Job must still be running after cancel"

    # Confirm stop job
    stop_btn.click()
    dlg = page.locator("#dlg[open]")
    dlg.wait_for()
    dlg.locator("button.danger").click()
    dlg.wait_for(state="hidden", timeout=5000)
    stop_btn.wait_for(state="detached", timeout=5000)
    jobs_data = api(page, "jobs")
    job = next((j for j in jobs_data.get("jobs", []) if j["id"] == job_id), None)
    assert job is not None and not job.get("running"), "Job must be stopped"
    passed("stop-job", job_id)

    # Cancel close terminal (dynamic control, no passed)
    close_btn = page.locator(f'[data-act="close-term"][data-id="{term_id}"]')
    close_btn.wait_for(timeout=5000)
    close_btn.click()
    cancel(page, "Close terminal")
    jobs_data = api(page, "jobs")
    term = next((t for t in jobs_data.get("terminals", []) if t["id"] == term_id), None)
    assert term is not None and term.get("alive"), "Terminal must still be alive after cancel"

    # Confirm close terminal
    close_btn.click()
    dlg = page.locator("#dlg[open]")
    dlg.wait_for()
    dlg.locator("button.danger").click()
    dlg.wait_for(state="hidden", timeout=5000)
    close_btn.wait_for(state="detached", timeout=5000)
    jobs_data = api(page, "jobs")
    term = next((t for t in jobs_data.get("terminals", []) if t["id"] == term_id), None)
    assert term is not None and not term.get("alive"), "Terminal must be closed"
    passed("close-term", term_id)

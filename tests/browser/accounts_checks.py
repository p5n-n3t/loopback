"""Behavior checks for Chromium on disposable gateway state only."""
from __future__ import annotations

import hashlib
from contextlib import contextmanager

from controls import navigate, api, change, cancel, ready

_TOKEN_NAME = "acct-browser-token"
_REJECTED = "acct-noscope"
_NOTE = "browser acceptance"
_USER = "acct-operator"
_PASS_A = "acct-passphrase-a1"
_PASS_B = "acct-passphrase-b2"
_PASS_C = "acct-passphrase-c3"
_DUMMY = "unset-current"
_WRONG = "wrong-current-value"
_SCOPES = ("loopback:read", "loopback:write", "loopback:exec", "loopback:fleet")


def _digest(value):
    return hashlib.sha256(value.encode()).digest()


def _same(left, right):
    assert _digest(left) == _digest(right)


def _origin(page):
    return page.url.split("/admin", 1)[0]


def _allow_clipboard(page):
    origin = _origin(page)
    for kwargs in ({"origin": origin}, {}):
        try:
            page.context.grant_permissions(["clipboard-read", "clipboard-write"], **kwargs)
            return
        except Exception:
            continue


@contextmanager
def _posts(page, suffix, method="POST"):
    hit = []

    def watch(request):
        if request.method == method and suffix in request.url:
            hit.append(method)

    page.on("request", watch)
    try:
        yield hit
    finally:
        page.remove_listener("request", watch)


def _show_auth(page):
    nav = page.locator('#nav [data-route="auth"]')
    nav.wait_for(state="attached")
    if nav.get_attribute("aria-current") != "page":
        navigate(page, "auth")
    ready(page, "auth")


def _at_login(url):
    return "/login" in url.split("#", 1)[0].split("?", 1)[0]


def _at_admin(url):
    path = url.split("#", 1)[0].split("?", 1)[0].rstrip("/")
    return path.endswith("/admin")


def _sign_in(page, username, password):
    page.wait_for_url(_at_login, timeout=20000)
    form = page.locator("form").first
    form.wait_for()
    user = form.locator('input[name="username"]')
    if username and user.count():
        user.fill(username)
    secret = form.locator('input[name="credential"]')
    if not secret.count():
        secret = form.locator('input[name="token"]')
    assert secret.count()
    secret.first.fill(password)
    form.get_by_role("button", name="Open dashboard").click()
    page.wait_for_url(_at_admin, timeout=20000)
    _show_auth(page)


def _on_auth(page, username, password):
    if _at_login(page.url):
        _sign_in(page, username, password)
        return
    probe = page.request.get(_origin(page) + "/api/admin/auth")
    if probe.status in (401, 403):
        page.goto(_origin(page) + "/admin/login", wait_until="domcontentloaded")
        _sign_in(page, username, password)
        return
    assert probe.ok
    _show_auth(page)


def _dialog(page):
    dialog = page.locator("#dlg[open]")
    dialog.wait_for()
    return dialog


def _open(page, selector):
    page.locator(selector).click()
    return _dialog(page)


def _copy_secret(page):
    dialog = _dialog(page)
    shown = dialog.locator("#secretOnce").inner_text().strip()
    assert len(shown) >= 16
    button = dialog.locator('[data-act="copy-secret"]')
    assert button.count() == 1
    button.click()
    page.wait_for_function(
        """() => {
          const node = document.querySelector('#dlg[open] [data-act="copy-secret"]');
          const text = document.body.innerText || '';
          return (node && node.textContent.includes('Copied')) || text.includes('Press Ctrl/Cmd+C');
        }""",
        timeout=5000,
    )
    if "Copied" in button.inner_text():
        _same(page.evaluate("() => navigator.clipboard.readText()"), shown)
    return shown


def _close_secret(page, title):
    dialog = _dialog(page)
    assert title in dialog.locator("#dlgTitle").inner_text()
    assert dialog.locator("[data-close]").count() == 0
    dialog.locator('button[type="submit"]').click()
    page.locator("#dlg[open]").wait_for(state="hidden")


def _wait_cleared(page, selector):
    page.wait_for_function(
        """(selector) => {
          const el = document.querySelector(selector);
          return !!el && el.value === '';
        }""",
        arg=selector,
        timeout=10000,
    )


def _fill_password(page, current, new, repeat):
    form = page.locator('form[data-form="password"]')
    form.locator('input[name="current"]').fill(current)
    form.locator('input[name="new"]').fill(new)
    form.locator('input[name="new2"]').fill(repeat)
    return form


def _fill_account(page, current, username, password, repeat):
    form = page.locator('form[data-form="dashboard-account"]')
    form.locator("#ac_current").fill(current)
    form.locator("#ac_username").fill(username)
    form.locator("#ac_password").fill(password)
    form.locator("#ac_repeat").fill(repeat)
    return form


def _rows(state):
    rows = state.get("api_tokens") or []
    assert isinstance(rows, list)
    return rows


def _marks(state):
    return [
        (item.get("created_at"), item.get("expires_at"), item.get("ip"), item.get("user_agent"))
        for item in (state.get("sessions") or [])
    ]


def _scope_text(record):
    scope = record.get("scope") if record.get("scope") is not None else record.get("scopes")
    if isinstance(scope, (list, tuple)):
        return " ".join(scope)
    return str(scope or "")


def _legacy_title(enabled):
    return "Disable legacy token?" if enabled else "Re-enable legacy token?"


def _wait_legacy(page, enabled):
    marker = "0" if enabled else "1"
    page.locator(f'#legacy [data-act="legacy"][data-on="{marker}"]').wait_for(timeout=20000)
    ready(page, "auth")
    body = page.locator("#main").inner_text()
    assert ("Legacy shared machine token is enabled for MCP" in body) is enabled
    state = api(page, "auth")
    assert bool(state.get("legacy_machine_token_mcp")) is enabled
    return [item.get("event") for item in state.get("events") or []]


def check_auth(page, passed):
    ready(page, "auth")
    _allow_clipboard(page)
    main = page.locator("#main")
    create = '#main [data-act="create-token"]'
    connector = '#main [data-act="connector-key"]'
    legacy = '#main [data-act="legacy"]'
    machine = '#main [data-act="rotate"][data-what="machine-token"]'
    signing = '#main [data-act="rotate"][data-what="signing-key"]'
    sessions = '#main [data-act="revoke-sessions"]'

    assert page.locator(create).count() == 1
    assert "Create API token" in page.locator(create).inner_text()
    assert page.locator('form[data-form="dashboard-account"]').count() == 1
    assert page.locator('form[data-form="dashboard-account"] button[type="submit"]').count() == 1
    assert page.locator(connector).count() == 1
    assert page.locator('form[data-form="password"]').count() == 1
    assert page.locator('form[data-form="password"] button[type="submit"]').inner_text() == "Change password"
    legacy_on = page.locator(legacy).get_attribute("data-on")
    assert page.locator(legacy).count() == 1
    assert legacy_on in {"0", "1"}
    assert page.locator(machine).count() == 1
    assert page.locator(signing).count() == 1
    assert page.locator(sessions).count() == 1
    assert "Sign out all sessions" in page.locator(sessions).inner_text()

    state = api(page, "auth")
    assert state.get("password_set") is False
    assert state.get("sessions")
    legacy_enabled = bool(state.get("legacy_machine_token_mcp"))
    assert legacy_on == ("0" if legacy_enabled else "1")
    assert ("Disable" if legacy_enabled else "Re-enable") in page.locator(legacy).inner_text()
    assert ("Rotate" if state.get("connector_key_set") else "Create") in page.locator(connector).inner_text()
    before_ids = [str(item.get("id")) for item in _rows(state)]
    names = {item.get("name") for item in _rows(state)}
    assert _TOKEN_NAME not in names
    assert _REJECTED not in names
    if not state.get("dashboard_username"):
        assert "Not set" in main.inner_text()

    _open(page, create)
    cancel(page, "Create API token")
    assert [str(item.get("id")) for item in _rows(api(page, "auth"))] == before_ids

    dialog = _open(page, create)
    dialog.locator("#tk_name").fill("")
    with _posts(page, "/api/admin/auth/tokens") as hit:
        dialog.locator('button[type="submit"]').click()
        assert dialog.locator("#tk_name").evaluate("node => node.checkValidity()") is False
        assert page.locator("#dlg[open]").count() == 1
    assert not hit
    cancel(page, "Create API token")

    dialog = _open(page, create)
    dialog.locator("#tk_name").fill(_REJECTED)
    for name in _SCOPES:
        dialog.locator(f'input[name="scope:{name}"]').uncheck()
    with _posts(page, "/api/admin/auth/tokens") as hit:
        dialog.locator('button[type="submit"]').click()
        page.get_by_text("Pick at least one scope").wait_for(timeout=5000)
        page.locator("#dlg[open]").wait_for(state="hidden")
    assert not hit
    untouched = _rows(api(page, "auth"))
    assert _REJECTED not in {item.get("name") for item in untouched}
    assert [str(item.get("id")) for item in untouched] == before_ids

    dialog = _open(page, create)
    dialog.locator("#tk_name").fill(_TOKEN_NAME)
    dialog.locator('input[name="scope:loopback:read"]').check()
    for name in _SCOPES[1:]:
        dialog.locator(f'input[name="scope:{name}"]').uncheck()
    dialog.locator("#tk_ttl").select_option("604800")
    dialog.locator("#tk_note").fill(_NOTE)
    created = change(page, "auth/tokens", lambda: page.locator('#dlg[open] button[type="submit"]').click())
    record = created["record"]
    token_id = str(record["id"])
    secret_digest = _digest(str(created["token"]))
    created["token"] = ""
    assert record.get("name") == _TOKEN_NAME
    assert "loopback:read" in _scope_text(record)
    assert "loopback:write" not in _scope_text(record)
    assert record.get("expires_at")
    assert str(created.get("usage", {}).get("header", "")).startswith("Authorization")
    page.locator("#secretOnce").wait_for()
    assert _digest(page.locator("#secretOnce").inner_text().strip()) == secret_digest
    stored = next(item for item in _rows(api(page, "auth")) if str(item.get("id")) == token_id)
    assert stored.get("name") == _TOKEN_NAME
    assert not stored.get("revoked_at")
    assert stored.get("expires_at")
    assert "loopback:read" in _scope_text(stored)
    if "note" in stored:
        assert stored["note"] == _NOTE
    _copy_secret(page)
    _close_secret(page, "Copy your API token now")
    row = page.locator("#main tr").filter(has=page.locator(f'[data-id="{token_id}"]'))
    row.wait_for(timeout=20000)
    assert "active" in row.inner_text()
    assert "loopback:read" in row.inner_text()
    assert _NOTE in row.inner_text()
    assert "never" not in row.inner_text()
    revoke = page.locator(f'#main [data-act="revoke"][data-kind="tokens"][data-id="{token_id}"]')
    assert revoke.count() == 1
    passed("create-token", "")

    revoke.click()
    cancel(page, "Revoke?")
    assert not next(item for item in _rows(api(page, "auth")) if str(item.get("id")) == token_id).get("revoked_at")
    revoke.click()
    assert "Revoke?" in _dialog(page).locator("#dlgTitle").inner_text()
    change(
        page,
        f"auth/tokens/{token_id}",
        lambda: page.locator('#dlg[open] button[type="submit"]').click(),
        method="DELETE",
    )
    gone = page.locator("#main tr").filter(has_text=_TOKEN_NAME).filter(has_text="revoked")
    gone.first.wait_for(timeout=20000)
    assert page.locator(f'#main [data-act="revoke"][data-kind="tokens"][data-id="{token_id}"]').count() == 0
    revoked = next(item for item in _rows(api(page, "auth")) if str(item.get("id")) == token_id)
    assert revoked.get("revoked_at")

    form = page.locator('form[data-form="password"]')
    _fill_password(page, _DUMMY, _PASS_A, _PASS_A + "x")
    with _posts(page, "/api/admin/auth/password") as hit:
        form.locator('button[type="submit"]').click()
        form.get_by_text("The new passwords do not match.").wait_for(timeout=5000)
    assert not hit
    assert api(page, "auth").get("password_set") is False

    _fill_password(page, _DUMMY, "short", "short")
    with _posts(page, "/api/admin/auth/password") as hit:
        form.locator('button[type="submit"]').click()
        assert form.locator('input[name="new"]').evaluate("node => node.checkValidity()") is False
    assert not hit
    assert api(page, "auth").get("password_set") is False

    _fill_password(page, _DUMMY, _PASS_A, _PASS_A)
    saved = change(page, "auth/password", lambda: form.locator('button[type="submit"]').click())
    assert saved.get("password_set") is True
    _wait_cleared(page, 'form[data-form="password"] input[name="new"]')
    assert api(page, "auth").get("password_set") is True

    _fill_password(page, _WRONG, _PASS_B, _PASS_B)
    with page.expect_response(
        lambda response: response.url.endswith("/api/admin/auth/password") and response.request.method == "POST",
        timeout=15000,
    ) as rejected_password:
        form.locator('button[type="submit"]').click()
    assert rejected_password.value.status >= 400
    if _at_login(page.url):
        _sign_in(page, "", _PASS_A)
        form = page.locator('form[data-form="password"]')
    assert api(page, "auth").get("password_set") is True

    _fill_password(page, _PASS_A, _PASS_B, _PASS_B)
    changed = change(page, "auth/password", lambda: form.locator('button[type="submit"]').click())
    assert changed.get("password_set") is True
    _wait_cleared(page, 'form[data-form="password"] input[name="new"]')

    _fill_password(page, _PASS_B, _PASS_A, _PASS_A)
    restored = change(page, "auth/password", lambda: form.locator('button[type="submit"]').click())
    assert restored.get("password_set") is True
    _wait_cleared(page, 'form[data-form="password"] input[name="new"]')
    assert form.locator('button[type="submit"]').inner_text() == "Change password"
    page.reload()
    _show_auth(page)
    assert api(page, "auth").get("password_set") is True
    passed("password", "")

    fresh = api(page, "auth")
    key_was_set = bool(fresh.get("connector_key_set"))
    grants_before = len(fresh.get("grants") or [])
    _open(page, connector)
    cancel(page, "Create or rotate connector setup key")
    assert bool(api(page, "auth").get("connector_key_set")) is key_was_set

    dialog = _open(page, connector)
    dialog.locator("#ck_current").fill("")
    with _posts(page, "/api/admin/auth/connector-key") as hit:
        dialog.locator('button[type="submit"]').click()
        assert dialog.locator("#ck_current").evaluate("node => node.checkValidity()") is False
        assert page.locator("#dlg[open]").count() == 1
    assert not hit
    cancel(page, "Create or rotate connector setup key")

    _open(page, connector)
    page.locator("#dlg[open] #ck_current").fill(_PASS_A)
    first = change(page, "auth/connector-key", lambda: page.locator('#dlg[open] button[type="submit"]').click())
    assert first.get("grants_revoked") is False
    first_digest = _digest(str(first["key"]))
    first["key"] = ""
    page.locator("#secretOnce").wait_for()
    assert _digest(page.locator("#secretOnce").inner_text().strip()) == first_digest
    _copy_secret(page)
    _close_secret(page, "Copy your connector setup key now")
    page.locator('#main [data-act="connector-key"]', has_text="Rotate").wait_for(timeout=20000)
    card = page.locator("#main .card", has_text="Connector setup key")
    assert "authorization key: set" in card.inner_text()
    issued = api(page, "auth")
    assert issued.get("connector_key_set") is True
    assert len(issued.get("grants") or []) == grants_before

    _open(page, connector)
    page.locator("#dlg[open] #ck_current").fill(_PASS_A)
    second = change(page, "auth/connector-key", lambda: page.locator('#dlg[open] button[type="submit"]').click())
    assert second.get("grants_revoked") is False
    assert _digest(str(second["key"])) != first_digest
    second["key"] = ""
    _copy_secret(page)
    _close_secret(page, "Copy your connector setup key now")
    page.locator('#main [data-act="connector-key"]', has_text="Rotate").wait_for(timeout=20000)
    assert api(page, "auth").get("connector_key_set") is True
    assert len(api(page, "auth").get("grants") or []) == grants_before
    passed("connector-key", "")

    _open(page, legacy)
    cancel(page, _legacy_title(legacy_enabled))
    assert bool(api(page, "auth").get("legacy_machine_token_mcp")) is legacy_enabled
    _open(page, legacy)
    flipped = change(page, "auth/legacy-token", lambda: page.locator('#dlg[open] button[type="submit"]').click())
    assert flipped.get("legacy_machine_token_mcp") is (not legacy_enabled)
    events = _wait_legacy(page, not legacy_enabled)
    assert ("legacy_token_mcp_disabled" if legacy_enabled else "legacy_token_mcp_enabled") in events
    _open(page, legacy)
    back = change(page, "auth/legacy-token", lambda: page.locator('#dlg[open] button[type="submit"]').click())
    assert back.get("legacy_machine_token_mcp") is legacy_enabled
    events = _wait_legacy(page, legacy_enabled)
    assert ("legacy_token_mcp_enabled" if legacy_enabled else "legacy_token_mcp_disabled") in events
    assert page.locator(legacy).get_attribute("data-on") == legacy_on
    passed("legacy", legacy_on)

    def rotate(selector, what, title, note, key):
        with _posts(page, f"/api/admin/auth/rotate-{what}") as hit:
            _open(page, selector)
            cancel(page, title)
        assert not hit
        _open(page, selector)
        assert title in page.locator("#dlgTitle").inner_text()
        body = change(page, f"auth/rotate-{what}", lambda: page.locator('#dlg[open] button[type="submit"]').click())
        assert body.get("rotated") is True
        assert note in str(body.get("note") or "")
        _on_auth(page, "", _PASS_A)
        assert page.locator(selector).count() == 1
        assert api(page, "auth").get("password_set") is True
        passed("rotate", key)

    rotate(machine, "machine-token", "Rotate machine token?", "loopback token", "machine-token")
    rotate(signing, "signing-key", "Rotate signing key?", "refresh", "signing-key")

    account = page.locator('form[data-form="dashboard-account"]')
    _fill_account(page, _PASS_A, _USER, _PASS_C, _PASS_C + "x")
    with _posts(page, "/api/admin/auth/account") as hit:
        account.locator('button[type="submit"]').click()
        account.get_by_text("The passwords do not match.").wait_for(timeout=5000)
    assert not hit
    assert (api(page, "auth").get("dashboard_username") or "") != _USER

    _fill_account(page, _PASS_A, "", "short", "short")
    with _posts(page, "/api/admin/auth/account") as hit:
        account.locator('button[type="submit"]').click()
        assert account.locator("#ac_username").evaluate("node => node.checkValidity()") is False
        assert account.locator("#ac_password").evaluate("node => node.checkValidity()") is False
    assert not hit

    _fill_account(page, _PASS_A, _USER, _PASS_C, _PASS_C)
    # Both actions navigate to login. Chromium can discard the POST body
    # during navigation, so inspect status and prove state with a fresh login.
    with page.expect_response(lambda r: r.url.endswith("/api/admin/auth/account")
                              and r.request.method == "POST") as changed:
        account.locator('button[type="submit"]').click()
    assert changed.value.ok
    _sign_in(page, _USER, _PASS_C)
    confirmed = api(page, "auth")
    assert confirmed.get("dashboard_username") == _USER
    assert confirmed.get("password_set") is True
    assert confirmed.get("connector_key_set") is True
    assert _USER in page.locator("#main").inner_text()
    passed("dashboard-account", "")

    marks = _marks(api(page, "auth"))
    assert marks
    with _posts(page, "/api/admin/auth/sessions/revoke-all") as hit:
        _open(page, sessions)
        cancel(page, "Sign out everywhere?")
    assert not hit
    assert _marks(api(page, "auth")) == marks
    _open(page, sessions)
    assert "Sign out everywhere?" in page.locator("#dlgTitle").inner_text()
    with page.expect_response(lambda r: r.url.endswith("/api/admin/auth/sessions/revoke-all")
                              and r.request.method == "POST") as revoked:
        page.locator('#dlg[open] button[type="submit"]').click()
    assert revoked.value.ok
    _sign_in(page, _USER, _PASS_C)
    renewed = _marks(api(page, "auth"))
    assert renewed
    assert set(marks).isdisjoint(renewed)
    assert page.locator(sessions).count() == 1
    passed("revoke-sessions", "")
    ready(page, "auth")

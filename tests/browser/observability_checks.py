"""Exercise the disposable log and trace views."""
import json
from urllib.parse import urlparse

from controls import ready


def check_traces(page, passed):
    """Verify execution traces: filters, refresh, details expansion, export downloads."""
    ready(page, "traces")

    trace_rows = page.locator("tr[data-testid='trace-row']")
    trace_rows.first.wait_for(timeout=5000)

    with page.expect_response(lambda r: "/api/admin/traces" in r.url and r.request.method == "GET") as resp:
        page.locator("[data-act='traces-refresh']").click()
    assert resp.value.ok
    page.locator("#main .skeleton").wait_for(state="detached", timeout=5000)
    passed('traces-refresh')

    status_select = page.locator("[data-change='trace-status']")
    status_select.wait_for()
    with page.expect_response(lambda r: "/api/admin/traces" in r.url and "status" in r.url) as resp:
        status_select.select_option("blocked")
    assert resp.value.ok
    page.wait_for_timeout(300)
    passed('trace-status')
    with page.expect_response(lambda r: "/api/admin/traces" in r.url):
        status_select.select_option("all")
    page.wait_for_timeout(300)

    search_input = page.locator("[data-input='trace-search']")
    search_input.wait_for()
    with page.expect_response(lambda r: "/api/admin/traces" in r.url and "search" in r.url) as resp:
        search_input.fill("atlas")
        page.wait_for_timeout(450)
    assert resp.value.ok
    passed('trace-search')
    with page.expect_response(lambda r: "/api/admin/traces" in r.url):
        search_input.fill("")
        page.wait_for_timeout(450)

    since_input = page.locator("[data-change='trace-since']")
    since_input.wait_for()
    with page.expect_response(lambda r: "/api/admin/traces" in r.url and "since" in r.url) as resp:
        since_input.fill("2026-12-01T00:00")
    assert resp.value.ok
    page.wait_for_timeout(300)
    passed('trace-since')
    with page.expect_response(lambda r: "/api/admin/traces" in r.url):
        since_input.fill("")
    page.wait_for_timeout(300)

    until_input = page.locator("[data-change='trace-until']")
    until_input.wait_for()
    with page.expect_response(lambda r: "/api/admin/traces" in r.url and "until" in r.url) as resp:
        until_input.fill("2026-12-31T23:59")
    assert resp.value.ok
    page.wait_for_timeout(300)
    passed('trace-until')
    with page.expect_response(lambda r: "/api/admin/traces" in r.url):
        until_input.fill("")
    page.wait_for_timeout(300)

    details_elements = page.locator('tr.trace-detail-row details').all()

    assert len(details_elements) >= 2

    for details in details_elements:
        details.locator("summary").click()

        json_link = details.locator('a[href*="format=json"]')
        md_link = details.locator('a[href*="format=markdown"]')


        json_href = json_link.get_attribute('href')
        md_href = md_link.get_attribute('href')

        trace_id = urlparse(json_href).path.split('/')[-2]

        with page.expect_download() as download_info:
            json_link.click()

        json_file = download_info.value
        with open(json_file.path(), 'r') as f:
            json_data = json.load(f)

        assert json_data.get('trace', {}).get('trace_id') == trace_id, \
            "Trace ID mismatch in JSON export"

        json_str = json.dumps(json_data)
        assert 'password' not in json_str.lower(), "Secret (password) found in JSON"

        passed('a', json_href)

        with page.expect_download() as download_info:
            md_link.click()

        md_file = download_info.value
        with open(md_file.path(), 'r') as f:
            md_content = f.read()

        assert trace_id in md_content, "Trace ID not found in Markdown export"

        assert 'password' not in md_content.lower(), "Secret (password) found in Markdown"

        passed('a', md_href)


def check_logs(page, passed):
    """Verify logs view: file selection, line counts, auto-refresh, manual load."""
    ready(page, "logs")

    bundle_btn = page.locator("[data-act='bundle']").first
    bundle_btn.wait_for()
    with page.expect_response(lambda r: "/api/admin/diagnostics/bundle" in r.url) as resp:
        bundle_btn.click()
    assert resp.value.ok
    bundle_data = resp.value.json()
    assert bundle_data.get("path"), "Missing bundle path"
    assert bundle_data.get("size", 0) > 0, "Bundle size invalid"
    page.wait_for_timeout(600)
    bundle_out = page.locator("#bundleOut")
    assert bundle_out.inner_text().strip(), "Bundle output empty"
    passed('bundle')

    refresh_btn = page.locator("[data-act='refresh']").first
    refresh_btn.wait_for()
    with page.expect_response(lambda r: "/api/admin/doctor" in r.url) as resp:
        refresh_btn.click()
    assert resp.value.ok
    page.wait_for_timeout(300)
    passed('refresh')

    log_out = page.locator("#logOut")
    log_out.wait_for()

    file_select = page.locator("[data-change='log-file']")
    file_select.wait_for()
    assert file_select.input_value() == "server", "Default should be server"

    with page.expect_response(lambda r: "/api/admin/logs" in r.url and "cloudflared" in r.url):
        file_select.select_option("cloudflared")
    page.wait_for_timeout(300)
    with page.expect_response(lambda r: "/api/admin/logs" in r.url and "tailscale" in r.url):
        file_select.select_option("tailscale")
    page.wait_for_timeout(300)
    with page.expect_response(lambda r: "/api/admin/logs" in r.url and "file=server" in r.url):
        file_select.select_option("server")
    page.wait_for_timeout(300)
    passed('log-file')

    lines_select = page.locator("[data-change='log-lines']")
    lines_select.wait_for()
    assert lines_select.input_value() == "200", "Default should be 200"

    with page.expect_response(lambda r: "/api/admin/logs" in r.url and "lines=500" in r.url):
        lines_select.select_option("500")
    page.wait_for_timeout(300)
    with page.expect_response(lambda r: "/api/admin/logs" in r.url and "lines=100" in r.url):
        lines_select.select_option("100")
    page.wait_for_timeout(300)
    with page.expect_response(lambda r: "/api/admin/logs" in r.url and "lines=200" in r.url):
        lines_select.select_option("200")
    page.wait_for_timeout(300)
    passed('log-lines')

    auto_check = page.locator("[data-change='log-auto']")
    auto_check.wait_for()
    assert not auto_check.is_checked(), "Auto-refresh off by default"

    with page.expect_response(lambda r: "/api/admin/logs" in r.url):
        auto_check.check()
    page.wait_for_timeout(300)
    page.wait_for_timeout(5600)
    auto_check.uncheck()
    page.wait_for_timeout(200)
    passed('log-auto')

    load_btn = page.locator("[data-act='log-load']")
    load_btn.wait_for()
    with page.expect_response(lambda r: "/api/admin/logs" in r.url):
        load_btn.click()
    page.wait_for_timeout(300)
    log_text = log_out.inner_text().strip()
    assert log_text in ["(empty)"] or len(log_text) > 8, "Log content invalid"
    passed('log-load')

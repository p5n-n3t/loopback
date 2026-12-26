"""Responsive checks against the isolated acceptance gateway."""
from playwright.sync_api import sync_playwright

ROUTES = "overview topology local services fleet filesystem shell tools auth cloudflare tailscale ssh jobs traces logs security backup updates settings welcome".split()


def capture(base, token, evidence, report):
    with sync_playwright() as pw:
        for engine, widths in [(pw.chromium, [390, 1440, 320, 360, 375, 414, 430, 768, 1280]), (pw.webkit, [390])]:
            browser = engine.launch()
            page = browser.new_page(viewport={"width": widths[0], "height": 844}, is_mobile=engine.name == "webkit",
                                    has_touch=engine.name == "webkit")
            page.on("pageerror", lambda _: report.update(console_error_count=report["console_error_count"] + 1))
            page.set_default_timeout(8000)
            page.goto(base + "/admin")
            page.locator('[name="credential"]').fill(token)
            page.get_by_role("button", name="Open dashboard").click()
            page.wait_for_url(base + "/admin")
            for width in widths:
                page.set_viewport_size({"width": width, "height": 844 if width < 768 else 960})
                for route in ROUTES:
                    slug = "" if route == "overview" else route
                    page.goto(base + "/admin#/" + slug)
                    page.wait_for_function("""slug => document.querySelector('#nav [aria-current=page]')?.dataset.route===slug &&
                        document.querySelector('#main h1') && !document.querySelector('#main .skeleton')""", arg=slug)
                    page.evaluate("window.scrollTo(0,0)")
                    delta = page.evaluate("document.documentElement.scrollWidth - innerWidth")
                    ok = delta <= 1 and "Something went wrong" not in page.locator("#main").inner_text()
                    name = f"{engine.name}-{width}-{route}"
                    report["views"].append({"name": name, "overflow": delta, "verdict": "PASS" if ok else "FAIL"})
                    page.screenshot(path=evidence / (name + ".png"), animations="disabled")
                print(engine.name, width, flush=True)
            browser.close()

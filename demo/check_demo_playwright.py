"""Open demo/bx_vault_demo.html in a real headless Chromium (Playwright) and
check what a browser sees: zero console errors / page errors / failed requests,
the self-test badge, the 0x81 ladder table, the corrected f* line, the footer
counts against docs/, and the UI interactions (scene/spacing radios, height
slider, note size, the three bx1 buttons).

    python3 demo/check_demo_playwright.py

Needs the `playwright` package and its Chromium browser
(`python3 -m playwright install chromium`, or `--with-deps` on Linux). When
Playwright is not installed the script prints SKIPPED and exits 0, so the
offline test runner and make_summary.py do not fail on a machine that only
has quickjs.
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HTML = os.path.join(HERE, "bx_vault_demo.html")
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)


def main() -> int:
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:                                  # pragma: no cover
        print("SKIPPED: playwright is not installed (%s)" % exc)
        return 0
    import gen_expect

    failures = []

    def check(name, ok, detail=""):
        print("  %s %-56s %s" % ("ok  " if ok else "FAIL", name, str(detail)[:78]))
        if not ok:
            failures.append(name)

    url = "file://" + HTML
    with sync_playwright() as pw:
        try:
            browser = pw.chromium.launch(headless=True)
        except Exception as exc:                              # pragma: no cover
            print("SKIPPED: Chromium could not be launched (%s)" % str(exc)[:160])
            return 0
        page = browser.new_page(viewport={"width": 1100, "height": 900})
        console_errors, page_errors, failed_requests = [], [], []
        page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: page_errors.append(str(e)))
        page.on("requestfailed", lambda r: failed_requests.append(r.url))
        page.goto(url, wait_until="load")
        page.wait_for_function("window.__bxCheck !== undefined", timeout=15000)

        check("page title", "BX-Vault" in page.title(), page.title())
        check("headless Chromium: console errors 0", len(console_errors) == 0,
              str(console_errors[:2]))
        check("headless Chromium: page errors 0", len(page_errors) == 0, str(page_errors[:2]))
        check("headless Chromium: failed requests 0", len(failed_requests) == 0,
              str(failed_requests[:2]))

        bx = page.evaluate("window.__bxCheck")
        total = bx["total"]
        check("self-test: %d/%d passed" % (bx["passed"], total),
              bx["passed"] == total and total >= 31 and not bx["failed"], str(bx["failed"]))
        badge = page.inner_text("#st-text")
        check("self-test badge shows %d/%d" % (total, total),
              ("자체 검증 %d/%d" % (total, total)) in badge, badge[:60])

        check("timetable renders (#out, 3 bars, timeline, events)",
              "결론" in page.inner_text("#out")
              and page.locator("#bars .bar").count() == 3
              and page.locator("#tl .track").count() == 1
              and page.locator("#ev li").count() >= 1,
              page.inner_text("#out")[:60])
        check("eight signed transactions in the table",
              page.locator("#txlist tr").count() == 8,
              "%d rows" % page.locator("#txlist tr").count())

        lad = page.inner_text("#ladder-body")
        check("ladder table: 6 rows, 0x81, 152..69,014 sat",
              page.locator("#ladder-body tr").count() == 6 and lad.count("0x81") == 6
              and all(x in lad for x in ("152", "704", "2,084", "6,914", "20,714", "69,014")),
              "%d rows, 0x81 x%d" % (page.locator("#ladder-body tr").count(), lad.count("0x81")))
        fs = page.inner_text("#fstar-body")
        check("f* correction visible: 4,754/1.722 and 6,051/2.192",
              all(x in fs for x in ("4,754", "1.722", "6,051", "2.192")), fs[:70])

        counts = gen_expect._counts()
        vc = page.inner_text("#verified-counts")
        check("footer counts equal docs results",
              all(counts[k] in vc for k in ("offline", "vectors", "conformance",
                                            "regtest", "fixcheck", "signet"))
              and ("자체 검증 %d/%d" % (total, total)) in vc,
              vc[:78])

        # --- UI interactions --------------------------------------------------
        out0 = page.inner_text("#out")
        page.locator("#sc-normal").check()
        out1 = page.inner_text("#out")
        check("scene radio changes the verdict", out1 != out0 and "결론" in out1, out1[:50])
        page.locator("#sp144").check()
        check("spacing 144 refuses with a message",
              "거부" in page.inner_text("#out") and "만들지 않는다" in page.inner_text("#amt-sum"),
              page.inner_text("#out")[:50])
        page.locator("#sp36").check()
        page.locator("#sc-tower").check()

        page.eval_on_selector("#h", "el => { el.value='10'; el.dispatchEvent(new Event('input', {bubbles:true})); }")
        check("slider at 10: hot leaf locked", "잠김" in page.inner_text("#now"),
              page.inner_text("#now")[:60])
        page.eval_on_selector("#h", "el => { el.value='36'; el.dispatchEvent(new Event('input', {bubbles:true})); }")
        check("slider at 36: tower alarm", "알람" in page.inner_text("#now"),
              page.inner_text("#now")[:60])
        page.eval_on_selector("#h", "el => { el.value='38'; el.dispatchEvent(new Event('input', {bubbles:true})); }")
        check("slider at 38: cancel landed in cold", "콜드" in page.inner_text("#now"),
              page.inner_text("#now")[:60])

        rows0 = page.inner_html("#txlist")
        page.fill("#btc", "0.5")
        check("0.5 BTC re-prices the note",
              "50,000,000" in page.inner_text("#amt-sum")
              and page.inner_html("#txlist") != rows0,
              page.inner_text("#amt-sum")[:60])
        lad05 = page.inner_text("#ladder-body")
        check("ladder table re-prices cold returns for 0.5 BTC",
              "49,999,848" in lad05 or "49,999,296" in lad05, lad05[:60])
        page.fill("#btc", "0.1")

        check("bx1 starts as valid", "통과" in page.inner_text("#bx-verdict"),
              page.inner_text("#bx-verdict")[:50])
        page.click("#bx-amt")
        check("bx1: amount +1 sat fails", "실패" in page.inner_text("#bx-verdict"),
              page.inner_text("#bx-verdict")[:50])
        page.click("#bx-sig")
        check("bx1: flipped bit fails", "실패" in page.inner_text("#bx-verdict"),
              page.inner_text("#bx-verdict")[:50])
        page.click("#bx-reset")
        check("bx1: reset restores valid", "통과" in page.inner_text("#bx-verdict"),
              page.inner_text("#bx-verdict")[:50])

        # mobile viewport: no horizontal overflow
        mob = browser.new_page(viewport={"width": 390, "height": 844})
        mob.goto(url, wait_until="load")
        mob.wait_for_function("window.__bxCheck !== undefined", timeout=15000)
        overflow = mob.evaluate("document.documentElement.scrollWidth - window.innerWidth")
        check("mobile 390px: no horizontal overflow", overflow <= 1, "overflow=%spx" % overflow)
        mob.close()
        browser.close()

    print("\n%d failed" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

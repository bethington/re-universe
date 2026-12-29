"""Uses the page in a real browser, with the made-up data in db/sample.

Setup: pip install playwright && playwright install chromium
"""
import os
import sys

from playwright.sync_api import expect, sync_playwright

URL = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8083"
SHOT = os.environ.get("SCREENSHOT", "page.png")

with sync_playwright() as p:
    page = p.chromium.launch().new_page(viewport={"width": 1600, "height": 900})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("requestfailed", lambda r: errors.append(f"{r.url} failed"))
    try:
        page.goto(URL)
        expect(page.locator("#statVersions")).to_have_text("4")
        page.locator("[onclick*=\"selectVersion('LoD/1.13c')\"]").first.click()
        page.locator("[onclick*=\"selectFile('Sample.dll\"]").first.click()

        table = page.locator("#funcTableBody")
        expect(table).to_contain_text("OpenChest")
        expect(table).to_contain_text("scalar_deleting_destructor")

        # Search, clear the search, and try each switch
        search = page.locator("#funcSearchInput")
        search.fill("openchest")
        expect(table.locator("tr")).to_have_count(1)
        search.fill("0x10002500")
        expect(table).to_contain_text("scalar_deleting_destructor")
        search.fill("")
        expect(table.locator("tr")).to_have_count(4)
        for switch in page.locator(".exports-toggle").all():
            switch.click()
            switch.click()
        expect(table.locator("tr")).to_have_count(4)

        page.locator("#namedOnlyToggle").click()
        expect(table.locator("tr")).to_have_count(4)
        page.locator("#namedOnlyToggle").click()

        # Compare OpenChest in 1.13c with 1.00
        row = table.locator("tr", has_text="OpenChest")
        row.locator("td.addr-cell", has_text="0x10001000").first.click()
        panel = page.locator("#comparePanel")
        expect(panel).to_contain_text("Instructions")
        expect(panel).to_contain_text("chest is locked")
        expect(panel).to_contain_text("0x10008000")
        header = page.locator("#compareHeaderInfo")
        expect(header).to_contain_text("95%")
        expect(header.locator(".source")).to_contain_text("1.13c")
        expect(header.locator(".target")).to_contain_text("1.00")
        row_text = panel.locator(".compare-row", has_text="Instructions").inner_text().split()
        assert "44" in row_text and "40" in row_text, row_text

        # A name with quotes in it must still open
        table.locator("tr", has_text="scalar_deleting_destructor").locator("td.addr-cell[onclick]").first.click()
        expect(page.locator("#compareHeaderInfo")).to_contain_text("scalar_deleting_destructor")
        assert not errors, errors
    finally:
        page.screenshot(path=SHOT)
        if errors:
            print("Browser errors:", errors)
print("All page checks passed")

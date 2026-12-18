"""Ishlayotgan tizim sahifalarining skrinshotlarini olish (hujjatlashtirish uchun).

Avval serverni ishga tushiring: python run.py
So'ng:                         python scripts/screenshots.py [sahifa_nomi ...]

Tahlil va insident sahifalari uchun ID'lar qattiq yozilmaydi: "Trafik tahlili" ro'yxatidagi
eng so'nggi tahlil va undagi birinchi insident avtomatik tanlanadi.
"""
import os
import sys

from playwright.sync_api import sync_playwright

BASE = os.environ.get("BASE_URL", "http://127.0.0.1:5000")
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "screenshots")
USER, PASSWORD = os.environ.get("SENTINEL_USER", "admin"), os.environ.get("SENTINEL_PASS", "Admin@2026")


def snap(page, path):
    """To'liq sahifa: oyna balandligi kontentga moslanadi (yon panel ham to'liq chiqishi uchun)."""
    page.wait_for_load_state("networkidle")
    h = page.evaluate("document.documentElement.scrollHeight")
    page.set_viewport_size({"width": 1440, "height": max(900, min(h, 4000))})
    page.wait_for_timeout(800)  # Chart.js animatsiyasi tugashi uchun
    page.screenshot(path=path)
    page.set_viewport_size({"width": 1440, "height": 900})


def main():
    os.makedirs(OUT, exist_ok=True)
    only = set(sys.argv[1:])
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=1.5)
        page.goto(BASE + "/login")
        page.screenshot(path=os.path.join(OUT, "01_login.png"))
        page.fill("#u", USER)
        page.fill("#p", PASSWORD)
        page.click("form button")
        page.wait_for_load_state("networkidle")
        if "/login" in page.url:
            sys.exit("Tizimga kirib bo'lmadi: SENTINEL_USER / SENTINEL_PASS muhit o'zgaruvchilarini tekshiring.")

        page.goto(BASE + "/analyses")
        links = page.locator("a[href*='/analysis/']").evaluate_all("els => els.map(e => e.getAttribute('href'))")
        analysis = next((h for h in links if h.rstrip("/").split("/")[-1].isdigit()), None)
        pages = [("02_dashboard", "/"), ("03_analyses", "/analyses"), ("06_alerts", "/alerts"), ("07_model", "/model"),
                 ("08_iocs", "/iocs"), ("09_settings", "/settings"), ("10_audit", "/audit"), ("11_about", "/about")]
        incident = None
        if analysis:
            pages.insert(2, ("04_analysis", analysis))
            page.goto(BASE + analysis)
            inc = page.locator("a[href*='/incident/']")
            incident = inc.first.get_attribute("href") if inc.count() else None
            if incident:
                pages.insert(3, ("05_incident", incident))
        for name, url in pages:
            if only and name not in only:
                continue
            page.goto(BASE + url)
            snap(page, os.path.join(OUT, f"{name}.png"))
            print("saved", name)
        # Tahlil sahifasidagi qo'shimcha tablar (yopishqoq yuqori panel element skrinshotini to'smasligi uchun)
        if analysis and (not only or "04b_analysis_alerts" in only or "04c_analysis_response" in only):
            page.goto(BASE + analysis)
            page.wait_for_load_state("networkidle")
            page.add_style_tag(content=".topbar{position:static!important}")
            for tab, name in [("p-al", "04b_analysis_alerts"), ("p-resp", "04c_analysis_response")]:
                page.click(f"button[data-tab='{tab}']")
                page.wait_for_timeout(300)
                page.locator(f"#{tab}").screenshot(path=os.path.join(OUT, f"{name}.png"))
                print("saved", name)
        browser.close()


if __name__ == "__main__":
    main()

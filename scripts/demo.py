"""APT-Sentinel avtomatik namoyishi (masalan, himoya kuni uchun).

Chrome brauzerini ko'rinadigan rejimda ochadi va tizimning asosiy imkoniyatlarini
ketma-ket ko'rsatadi. Avval serverni ishga tushiring: python run.py
    python scripts/demo.py [--speed 1.0]
"""
import argparse
import os

from playwright.sync_api import sync_playwright

BASE = os.environ.get("BASE_URL", "http://127.0.0.1:5000")
USER, PASSWORD = os.environ.get("SENTINEL_USER", "admin"), os.environ.get("SENTINEL_PASS", "Admin@2026")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--speed", type=float, default=1.0, help="1.0 = oddiy, 2.0 = ikki marta tezroq")
    ap.add_argument("--keep-open", action="store_true", help="namoyishdan so'ng brauzerni yopmaslik")
    args = ap.parse_args()
    pause = lambda s: page.wait_for_timeout(int(s * 1000 / args.speed))

    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=False, slow_mo=int(250 / args.speed),
                                    args=["--start-maximized"])
        ctx = browser.new_context(no_viewport=True)
        page = ctx.new_page()

        def scroll(px, steps=4):
            for _ in range(steps):
                page.mouse.wheel(0, px / steps)
                pause(0.35)

        print("1. Tizimga kirish")
        page.goto(BASE + "/login")
        pause(1.5)
        page.fill("#u", USER)
        page.fill("#p", PASSWORD)
        pause(0.5)
        page.click("form button")
        page.wait_for_load_state("networkidle")
        pause(2)

        print("2. Namunaviy APT ssenariysini tahlil qilish")
        page.click("text=Trafik tahlili")
        pause(2)
        page.locator("form:has(input[value='demo_apt_scenario.csv']) button").click()
        page.wait_for_selector("button[data-tab='p-al']", timeout=120000)
        page.wait_for_load_state("networkidle")
        pause(3)
        scroll(900)
        pause(2)
        scroll(900)
        pause(2.5)

        print("3. Ogohlantirishlar va javob choralari")
        page.click("button[data-tab='p-al']")
        pause(3)
        scroll(600)
        pause(2)
        page.click("button[data-tab='p-resp']")
        pause(3)

        print("4. APT insidenti: hujum xronologiyasi")
        page.click("button[data-tab='p-inc']")
        pause(1)
        page.locator("#p-inc a.mono").first.click()
        page.wait_for_load_state("networkidle")
        pause(3)
        scroll(800)
        pause(3)

        print("5. Sun'iy intellekt modeli")
        page.click("text=Sun'iy intellekt")
        page.wait_for_load_state("networkidle")
        pause(3)
        scroll(800)
        pause(3)

        print("6. Tahdid razvedkasi")
        page.click("text=Tahdid razvedkasi")
        pause(3)

        print("7. Boshqaruv paneli")
        page.click("text=Boshqaruv paneli")
        page.wait_for_load_state("networkidle")
        pause(3)

        print("8. Qorong'i / yorug' rejim")
        page.click(".topbar [data-theme-toggle]")
        pause(3)
        page.click("text=Trafik tahlili")
        pause(1.5)
        page.locator("table a[href*='/analysis/']").first.click()
        page.wait_for_load_state("networkidle")
        pause(3)
        scroll(900)
        pause(2)
        page.click(".topbar [data-theme-toggle]")
        pause(3)
        print("Namoyish yakunlandi.")
        if args.keep_open:
            print("Brauzer ochiq qoldi. Yopish uchun brauzer oynasini yoping.")
            page.wait_for_event("close", timeout=0)
        browser.close()


if __name__ == "__main__":
    main()

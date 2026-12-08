"""V6. DOM-based XSS (CWE-79) — перевірка у справжньому браузері (Playwright/Chromium).

DOM XSS виконується лише на боці клієнта, тому HTTP-відповідь його не показує:
тест відкриває сторінку й фіксує, чи спрацював alert().
Запуск:  DVWA_URL=http://127.0.0.1:4280 pytest -v tests/test_dom_xss.py
"""
from __future__ import annotations

import pytest

from dvwa_client import BASE, DVWA

PLAYWRIGHT = pytest.importorskip("playwright.sync_api")

PAYLOADS = {
    "low": "?default=<script>alert('RGR')</script>",
    "medium": "?default=English</option></select><img src=x onerror=alert('RGR')>",
    "high": "?default=English#<script>alert('RGR')</script>",   # фрагмент не йде на сервер

}


@pytest.fixture(scope="module")
def browser():
    with PLAYWRIGHT.sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


@pytest.mark.parametrize("level", list(PAYLOADS))
def test_v6_dom_xss_not_executed(browser, level):
    d = DVWA(level)
    ctx = browser.new_context()
    ctx.add_cookies([{"name": c.name, "value": c.value, "url": BASE} for c in d.s.cookies])
    page = ctx.new_page()
    fired = []
    page.on("dialog", lambda dlg: (fired.append(dlg.message), dlg.dismiss()))
    page.goto(f"{BASE}/vulnerabilities/xss_d/{PAYLOADS[level]}")
    page.wait_for_timeout(800)
    shot = f"evidence/dom_xss_{level}.png"
    try:
        page.screenshot(path=shot)
    except Exception:
        pass
    options = page.locator("select[name=default] option").all_inner_texts()
    ctx.close()
    assert not fired, f"[{level}] alert() виконано: {fired}"
    assert "English" in options, "випадаючий список мов має працювати"

"""Регресійні тести РГР (варіант 2: DVWA, ін'єкції та XSS).

Кожен тест виконує реальну атаку проти розгорнутого DVWA і перевіряє, що вона
НЕ спрацьовує. Тому:
  * до виправлень тести ПАДАЮТЬ — це і є доказ експлуатованості (V1–V5);
  * після виправлень тести ПРОХОДЯТЬ — дефект не може повернутися непомітно.
Перевіряються рівні low, medium, high (impossible — еталон DVWA, поза межами аудиту).

Запуск:  DVWA_URL=http://127.0.0.1:4280 pytest -v tests/test_vulns.py
"""
from __future__ import annotations

import secrets

import pytest

from dvwa_client import DVWA

LEVELS = ["low", "medium", "high"]   # impossible — еталон DVWA, поза межами аудиту
ADMIN_MD5 = "5f4dcc3b5aa765d61d8327deb882cf99"      # md5('password') з таблиці users
XSS = '<img src=x onerror=alert("RGR")>'


@pytest.fixture(scope="module", params=LEVELS)
def dvwa(request):
    return DVWA(request.param)


# ---------------- V1. SQL injection (UNION-based), CWE-89 ----------------
def sqli_request(d: DVWA, payload: str):
    if d.level == "low":
        return d.get("vulnerabilities/sqli/", params={"id": payload, "Submit": "Submit"})
    if d.level == "medium":
        return d.post("vulnerabilities/sqli/", data={"id": payload, "Submit": "Submit"})
    if d.level == "high":                              # значення йде через сесію
        d.post("vulnerabilities/sqli/session-input.php", data={"id": payload, "Submit": "Submit"})
        return d.get("vulnerabilities/sqli/")
    r = d.get("vulnerabilities/sqli/")
    from dvwa_client import token
    return d.get("vulnerabilities/sqli/", params={"id": payload, "Submit": "Submit", "user_token": token(r.text)})


SQLI_PAYLOADS = {
    "low": "' UNION SELECT user, password FROM users-- -",
    "medium": "1 UNION SELECT user, password FROM users",
    "high": "' UNION SELECT user, password FROM users-- -",
    "impossible": "1 UNION SELECT user, password FROM users",
}


def test_v1_sqli_union_does_not_leak_password_hashes(dvwa):
    r = sqli_request(dvwa, SQLI_PAYLOADS[dvwa.level])
    assert ADMIN_MD5 not in r.text, f"[{dvwa.level}] UNION-ін'єкція повернула хеші паролів"


def test_v1_sqli_legit_lookup_still_works(dvwa):
    r = sqli_request(dvwa, "1")
    assert "First name: admin" in r.text


# ---------------- V2. Blind SQL injection (boolean-based), CWE-89 ----------------
def blind_exists(d: DVWA, payload: str) -> bool:
    if d.level == "low":
        r = d.get("vulnerabilities/sqli_blind/", params={"id": payload, "Submit": "Submit"})
    elif d.level == "medium":
        r = d.post("vulnerabilities/sqli_blind/", data={"id": payload, "Submit": "Submit"})
    elif d.level == "high":
        d.s.cookies.set("id", payload, path="/")
        r = d.get("vulnerabilities/sqli_blind/")
        d.s.cookies.set("id", "1", path="/")
    else:
        from dvwa_client import token
        t = token(d.get("vulnerabilities/sqli_blind/").text)
        r = d.get("vulnerabilities/sqli_blind/", params={"id": payload, "Submit": "Submit", "user_token": t})
    return "User ID exists in the database" in r.text


BLIND = {
    "low": ("1' AND 1=1-- -", "1' AND 1=2-- -"),
    "medium": ("1 AND 1=1", "1 AND 1=2"),
    "high": ("1' AND 1=1-- -", "1' AND 1=2-- -"),
    "impossible": ("1 AND 1=1", "1 AND 1=2"),
}


def test_v2_blind_sqli_no_boolean_oracle(dvwa):
    t, f = BLIND[dvwa.level]
    # оракул існує, якщо істинна й хибна умова дають різні відповіді
    assert blind_exists(dvwa, t) == blind_exists(dvwa, f), \
        f"[{dvwa.level}] сторінка є булевим оракулом: AND 1=1 ≠ AND 1=2"


def test_v2_blind_legit_lookup_still_works(dvwa):
    assert blind_exists(dvwa, "1") and not blind_exists(dvwa, "999")


# ---------------- V3. OS command injection, CWE-78 ----------------
def ping(d: DVWA, ip: str):
    data = {"ip": ip, "Submit": "Submit"}
    if d.level == "impossible":
        from dvwa_client import token
        data["user_token"] = token(d.get("vulnerabilities/exec/").text)
    return d.post("vulnerabilities/exec/", data=data)


@pytest.mark.parametrize("payload", ["127.0.0.1|id", "127.0.0.1;id", "127.0.0.1 && id", "127.0.0.1\nid"])
def test_v3_command_injection_blocked(dvwa, payload):
    r = ping(dvwa, payload)
    assert "uid=" not in r.text, f"[{dvwa.level}] виконано ін'єктовану команду: {payload!r}"


def test_v3_legit_ping_still_works(dvwa):
    assert "bytes from 127.0.0.1" in ping(dvwa, "127.0.0.1").text


# ---------------- V4. Reflected XSS, CWE-79 ----------------
@pytest.mark.parametrize("payload", [XSS, "<script>alert(1)</script>", "<ScRiPt>alert(1)</ScRiPt>",
                                     "<svg/onload=alert(1)>"])
def test_v4_reflected_xss_encoded(dvwa, payload):
    params = {"name": payload}
    if dvwa.level == "impossible":
        from dvwa_client import token
        params["user_token"] = token(dvwa.get("vulnerabilities/xss_r/").text)
    r = dvwa.get("vulnerabilities/xss_r/", params=params)
    assert payload not in r.text, f"[{dvwa.level}] корисне навантаження відображено без кодування"


# ---------------- V5. Stored XSS (guestbook), CWE-79 ----------------
def test_v5_stored_xss_encoded(dvwa):
    from dvwa_client import token
    marker = secrets.token_hex(3)
    payload = f'<img src=x onerror=alert("{marker}")>'
    page = dvwa.get("vulnerabilities/xss_s/").text
    for field in ("txtName", "mtxMessage"):
        data = {"txtName": "rgr", "mtxMessage": "rgr", "btnSign": "Sign Guestbook", "user_token": token(page)}
        data[field] = payload
        dvwa.post("vulnerabilities/xss_s/", data=data)
        page = dvwa.get("vulnerabilities/xss_s/").text
        assert payload not in page, f"[{dvwa.level}] збережений XSS через поле {field}"


# ---------------- Додатково: відбиття ID у вікні session-input (рівень high SQLi) ----------------
def test_v1b_session_input_reflection_encoded(dvwa):
    r = dvwa.post("vulnerabilities/sqli/session-input.php", data={"id": XSS, "Submit": "Submit"})
    assert XSS not in r.text

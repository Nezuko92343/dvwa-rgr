"""Клієнт DVWA для експлойтів і регресійних тестів РГР.

Базова адреса задається змінною DVWA_URL (за замовчуванням http://127.0.0.1:8080;
для стенда docker compose — http://127.0.0.1:4280).
"""
from __future__ import annotations

import os
import re

import requests

BASE = os.environ.get("DVWA_URL", "http://127.0.0.1:8080").rstrip("/")
USER = os.environ.get("DVWA_USER", "admin")
PASSWORD = os.environ.get("DVWA_PASSWORD", "password")

_TOKEN_RE = re.compile(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]")


def token(html: str) -> str | None:
    m = _TOKEN_RE.search(html)
    return m.group(1) if m else None


class DVWA:
    def __init__(self, level: str = "low", base: str = BASE):
        self.base = base
        self.s = requests.Session()
        self.login()
        self.set_level(level)

    def url(self, path: str) -> str:
        return f"{self.base}/{path.lstrip('/')}"

    def login(self) -> None:
        r = self.s.get(self.url("login.php"))
        r = self.s.post(self.url("login.php"), data={
            "username": USER, "password": PASSWORD, "Login": "Login", "user_token": token(r.text)})
        if "login.php" in r.url:
            raise RuntimeError("DVWA login failed")

    def set_level(self, level: str) -> None:
        r = self.s.get(self.url("security.php"))
        self.s.post(self.url("security.php"), data={
            "security": level, "seclev_submit": "Submit", "user_token": token(r.text)})
        self.s.cookies.set("security", level, path="/")
        self.level = level

    def get(self, path: str, **kw) -> requests.Response:
        return self.s.get(self.url(path), **kw)

    def post(self, path: str, **kw) -> requests.Response:
        return self.s.post(self.url(path), **kw)

#!/usr/bin/env python3
"""Mini-SIEM с веб-интерфейсом: регистрация, вход с лимитом попыток, 2FA, серверы, помощник.
Только стандартная библиотека.
Запуск: python app.py  (откроется браузер на http://127.0.0.1:8765)
"""
import contextlib
import io
import ipaddress
import json
import math
import os
import re
import secrets
import tempfile
import threading
import time
import webbrowser
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import assistant
import auth
import siem

ROOT = os.path.dirname(os.path.abspath(__file__))
MAX_BODY = 25 * 1024 * 1024   # 25 МБ: лог-файл
MAX_SMALL_BODY = 8 * 1024     # всё остальное
MAX_SERVERS = 50
JSON = "application/json; charset=utf-8"
HOST_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")

store = auth.Store()
sessions = auth.Sessions()
limiter = auth.Limiter()

MESSAGES = {
    "unauthorized": "требуется вход", "forbidden": "запрос отклонён", "bad_request": "некорректный запрос",
    "not_found": "не найдено", "too_large": "файл слишком большой (максимум 25 МБ)",
    "rate_limited": "слишком частые попытки", "bad_login": "неверное имя пользователя или пароль",
    "bad_username": "имя: 3-32 символа, латиница, цифры, _ . -", "bad_password": "пароль: от 8 до 128 символов",
    "user_exists": "такое имя уже занято", "bad_code": "неверный код", "bad_pw": "неверный пароль",
    "bad_ticket": "время входа истекло", "bad_server": "проверьте имя и адрес сервера",
    "too_many_servers": "достигнут лимит серверов", "totp_exists": "2FA уже включена",
    "no_pending": "сначала начните настройку 2FA",
}


class ApiError(Exception):
    def __init__(self, code, status=400, **extra):
        super().__init__(code)
        self.code, self.status, self.extra = code, status, extra


# ---------------------------------------------------------------- анализ логов
def analyze(lines, limit, window, lang="ru"):
    events = sorted((ev for ev in map(siem.parse_line, lines) if ev), key=lambda e: e["time"])
    det = siem.Detector(limit=limit, window=window, lang=lang)
    alerts = [a for ev in events for a in det.process(ev)]
    result = {
        "html": siem.build_report(events, alerts, lang),
        "events": len(events),
        "fails": sum(1 for e in events if e["type"] == "fail"),
        "alerts": len(alerts),
    }
    return result, alerts


def demo_lines():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "demo_auth.log")
        with contextlib.redirect_stdout(io.StringIO()):
            siem.generate_demo(path)
        with open(path, encoding="utf-8") as f:
            return f.read().splitlines()


def clamp(value, lo, hi, default):
    try:
        return max(lo, min(int(value), hi))
    except (TypeError, ValueError):
        return default


def clean_text(value, max_len, required=False):
    s = str(value or "").strip()
    if len(s) > max_len or any(ord(c) < 32 for c in s) or (required and not s):
        raise ApiError("bad_server")
    return s


def valid_host(host):
    if not host or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(HOST_RE.fullmatch(host)) and ".." not in host


# ---------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    # ---- вспомогательное
    def _send(self, code, body, ctype=JSON, headers=None):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, obj, headers=None):
        self._send(code, json.dumps(obj, ensure_ascii=False), JSON, headers)

    def _api_error(self, e):
        self._json(e.status, {"error": MESSAGES.get(e.code, e.code), "code": e.code, **e.extra})

    def _ip(self):
        return self.client_address[0]

    def _origin_ok(self):
        """Защита от запросов с чужих сайтов (CSRF, DNS rebinding)."""
        port = self.server.server_address[1]
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if self.headers.get("Host") not in hosts:
            return False
        origin = self.headers.get("Origin")
        return origin is None or origin in {f"http://{h}" for h in hosts}

    def _token(self):
        try:
            morsel = SimpleCookie(self.headers.get("Cookie", "")).get("sid")
        except CookieError:
            return None
        return morsel.value if morsel else None

    def _user(self):
        """Возвращает (токен, сессия) или отвечает 401."""
        token = self._token()
        sess = sessions.get(token) if token else None
        if not sess:
            raise ApiError("unauthorized", 401)
        return token, sess

    def _start_session(self, key):
        token = sessions.create(key)
        return {"Set-Cookie": f"sid={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={auth.SESSION_TTL}"}

    def _throttle(self, *keys):
        """Не чаще одной попытки в 10 секунд; иначе 429 с оставшимся временем."""
        left = limiter.acquire(*keys)
        if left > 0:
            raise ApiError("rate_limited", 429, retry_after=math.ceil(left))

    # ---- GET
    def do_GET(self):
        try:
            if not self._origin_ok():
                raise ApiError("forbidden", 403)
            if self.path in ("/", "/index.html"):
                with open(os.path.join(ROOT, "web", "index.html"), "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            if self.path == "/api/me":
                token = self._token()
                sess = sessions.get(token) if token else None
                return self._json(200, store.public(sess["user"]) if sess else {"user": None})
            raise ApiError("not_found", 404)
        except ApiError as e:
            self._api_error(e)

    # ---- POST
    def do_POST(self):
        try:
            if not self._origin_ok():
                raise ApiError("forbidden", 403)
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                raise ApiError("bad_request", 415)
            handler = {
                "/api/register": self.api_register, "/api/login": self.api_login,
                "/api/login/2fa": self.api_login_2fa, "/api/logout": self.api_logout,
                "/api/2fa/setup": self.api_2fa_setup, "/api/2fa/enable": self.api_2fa_enable,
                "/api/2fa/disable": self.api_2fa_disable,
                "/api/servers/add": self.api_server_add, "/api/servers/delete": self.api_server_delete,
                "/api/demo": self.api_analyze, "/api/analyze": self.api_analyze,
                "/api/assistant": self.api_assistant,
            }.get(self.path)
            if not handler:
                raise ApiError("not_found", 404)
            size = int(self.headers.get("Content-Length", 0))
            if size > (MAX_BODY if self.path == "/api/analyze" else MAX_SMALL_BODY):
                raise ApiError("too_large", 413)
            req = json.loads(self.rfile.read(size) or b"{}")
            if not isinstance(req, dict):
                raise ApiError("bad_request")
            handler(req)
        except ApiError as e:
            self._api_error(e)
        except Exception:
            self._api_error(ApiError("bad_request"))

    # ---- регистрация и вход
    def api_register(self, req):
        name = str(req.get("username", "")).strip()
        password = str(req.get("password", ""))
        if not auth.USER_RE.fullmatch(name):
            raise ApiError("bad_username")
        if not auth.MIN_PASSWORD <= len(password) <= auth.MAX_PASSWORD:
            raise ApiError("bad_password")
        self._throttle("reg:" + self._ip())  # не чаще одной регистрации в 10 секунд с одного адреса
        key = store.create(name, auth.hash_password(password))
        if not key:
            raise ApiError("user_exists", 409)
        self._json(200, store.public(key), self._start_session(key))

    def api_login(self, req):
        key = str(req.get("username", "")).strip().lower()[:64]
        password = str(req.get("password", ""))[:auth.MAX_PASSWORD + 1]
        keys = ("u:" + key, "ip:" + self._ip())
        self._throttle(*keys)  # пауза 10 секунд после каждой попытки
        user = store.get(key)
        ok = auth.verify_password(password, user["pw"] if user else auth.DUMMY_HASH) and user is not None
        if not ok:
            raise ApiError("bad_login", 401, retry_after=auth.LOCK_SECONDS)
        limiter.release(*keys)
        if user.get("totp"):
            return self._json(200, {"need_2fa": True, "ticket": sessions.new_ticket(key)})
        self._json(200, store.public(key), self._start_session(key))

    def api_login_2fa(self, req):
        ticket = str(req.get("ticket", ""))
        t = sessions.get_ticket(ticket)
        if not t:
            raise ApiError("bad_ticket", 401)
        key = t["user"]
        keys = ("2fa:" + key, "ip:" + self._ip())
        self._throttle(*keys)
        totp = (store.get(key) or {}).get("totp")
        counter = auth.totp_check(totp["secret"], req.get("code"), totp["last"]) if totp else None
        if counter is None:
            if sessions.ticket_failed(ticket):
                raise ApiError("bad_ticket", 401)
            raise ApiError("bad_code", 401, retry_after=auth.LOCK_SECONDS)
        limiter.release(*keys)
        store.update(key, lambda u: u["totp"].__setitem__("last", counter))
        sessions.drop_ticket(ticket)
        self._json(200, store.public(key), self._start_session(key))

    def api_logout(self, req):
        token = self._token()
        if token:
            sessions.delete(token)
        self._json(200, {"ok": True}, {"Set-Cookie": "sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})

    # ---- 2FA
    def api_2fa_setup(self, req):
        _, sess = self._user()
        key = sess["user"]
        if store.get(key).get("totp"):
            raise ApiError("totp_exists", 409)
        secret = auth.new_secret()
        store.update(key, lambda u: u.__setitem__("totp_pending", secret))
        self._json(200, {"secret": secret, "uri": auth.otpauth_uri(store.get(key)["name"], secret)})

    def api_2fa_enable(self, req):
        _, sess = self._user()
        key = sess["user"]
        pending = store.get(key).get("totp_pending")
        if not pending:
            raise ApiError("no_pending")
        keys = ("2fa:" + key, "ip:" + self._ip())
        self._throttle(*keys)
        counter = auth.totp_check(pending, req.get("code"))
        if counter is None:
            raise ApiError("bad_code", 400, retry_after=auth.LOCK_SECONDS)
        limiter.release(*keys)

        def enable(u):
            u["totp"] = {"secret": pending, "last": counter}
            u["totp_pending"] = None
        store.update(key, enable)
        self._json(200, store.public(key))

    def api_2fa_disable(self, req):
        _, sess = self._user()
        key = sess["user"]
        user = store.get(key)
        if not user.get("totp"):
            raise ApiError("bad_request")
        keys = ("2fa:" + key, "ip:" + self._ip())
        self._throttle(*keys)
        if not auth.verify_password(str(req.get("password", ""))[:auth.MAX_PASSWORD + 1], user["pw"]):
            raise ApiError("bad_pw", 401, retry_after=auth.LOCK_SECONDS)
        if auth.totp_check(user["totp"]["secret"], req.get("code"), user["totp"]["last"]) is None:
            raise ApiError("bad_code", 400, retry_after=auth.LOCK_SECONDS)
        limiter.release(*keys)

        def disable(u):
            u["totp"] = None
            u["totp_pending"] = None
        store.update(key, disable)
        self._json(200, store.public(key))

    # ---- серверы
    def api_server_add(self, req):
        _, sess = self._user()
        key = sess["user"]
        name = clean_text(req.get("name"), 60, required=True)
        host = clean_text(req.get("host"), 253, required=True)
        note = clean_text(req.get("note"), 200)
        if not valid_host(host):
            raise ApiError("bad_server")

        def add(u):
            if len(u["servers"]) >= MAX_SERVERS:
                raise ApiError("too_many_servers")
            u["servers"].append({"id": secrets.token_hex(4), "name": name, "host": host,
                                 "note": note, "added": int(time.time()), "last": None})
        store.update(key, add)
        self._json(200, store.public(key))

    def api_server_delete(self, req):
        _, sess = self._user()
        key = sess["user"]
        sid = str(req.get("id", ""))
        store.update(key, lambda u: u.__setitem__("servers", [s for s in u["servers"] if s["id"] != sid]))
        self._json(200, store.public(key))

    # ---- анализ и помощник
    def api_analyze(self, req):
        _, sess = self._user()
        key = sess["user"]
        limit = clamp(req.get("limit"), 1, 1000, 5)
        window = clamp(req.get("window"), 10, 86400, 600)
        lang = req.get("lang") if req.get("lang") in ("ru", "kk", "en") else "ru"
        server = None
        if req.get("server_id"):
            server = next((s for s in store.public(key)["servers"] if s["id"] == req["server_id"]), None)
            if not server:
                raise ApiError("bad_server", 404)
        lines = demo_lines() if self.path == "/api/demo" else str(req.get("text", "")).splitlines()
        result, alerts = analyze(lines, limit, window, lang)
        sess["last"] = {"events": result["events"], "fails": result["fails"], "alerts": result["alerts"],
                        "server": server["name"] if server else None,
                        "items": [{"rule": a["rule"], "level": a["level"], "ip": a["ip"]} for a in alerts[:200]]}
        if server:
            stats = {"time": int(time.time()), "events": result["events"],
                     "fails": result["fails"], "alerts": result["alerts"]}
            def save(u):
                for s in u["servers"]:
                    if s["id"] == server["id"]:
                        s["last"] = stats
            store.update(key, save)
        self._json(200, result)

    def api_assistant(self, req):
        _, sess = self._user()
        lang = req.get("lang") if req.get("lang") in ("ru", "kk", "en") else "ru"
        self._json(200, {"reply": assistant.reply(str(req.get("message", ""))[:500], lang, sess.get("last"))})

    def log_message(self, *args):
        pass


def main():
    for port in range(8765, 8776):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", port), Handler)  # только localhost
            break
        except OSError:
            continue
    else:
        raise SystemExit("Не нашёл свободный порт (8765-8775)")
    url = f"http://127.0.0.1:{port}"
    print(f"Mini-SIEM запущен: {url}\nОстановить: Ctrl+C")
    threading.Timer(0.6, webbrowser.open, args=(url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nОстановлено.")


if __name__ == "__main__":
    main()

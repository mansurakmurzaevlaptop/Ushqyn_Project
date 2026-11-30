"""Учётные записи, пароли, сессии, двухфакторная защита (TOTP) и лимит попыток входа.
Только стандартная библиотека."""
import base64
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import threading
import time
from urllib.parse import quote

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
USERS_FILE = os.path.join(DATA_DIR, "users.json")

LOCK_SECONDS = 10         # пауза между попытками входа: защита от перебора паролей
SESSION_TTL = 12 * 3600   # сессия живёт 12 часов
TICKET_TTL = 300          # после верного пароля даётся 5 минут на код 2FA
MAX_TICKET_TRIES = 5      # неверных кодов 2FA на один вход
PBKDF2_ITER = 600_000
MIN_PASSWORD, MAX_PASSWORD = 8, 128
USER_RE = re.compile(r"[A-Za-z0-9_.-]{3,32}")


# ---------------------------------------------------------------- пароли
def hash_password(password):
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITER)
    return f"pbkdf2_sha256${PBKDF2_ITER}${salt.hex()}${dk.hex()}"


def verify_password(password, stored):
    try:
        algo, iters, salt, digest = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iters))
        return algo == "pbkdf2_sha256" and hmac.compare_digest(dk, bytes.fromhex(digest))
    except ValueError:
        return False


# Хеш-пустышка: вход под несуществующим именем занимает столько же времени,
# поэтому по скорости ответа нельзя понять, есть ли такой пользователь.
DUMMY_HASH = hash_password("dummy-password")


# ---------------------------------------------------------------- хранилище
class Store:
    """Пользователи в data/users.json (пароли только в виде хеша)."""

    def __init__(self, path=USERS_FILE):
        self.path = path
        self.lock = threading.RLock()
        try:
            with open(path, encoding="utf-8") as f:
                self.users = json.load(f)
        except FileNotFoundError:
            self.users = {}

    def _save(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.users, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def get(self, key):
        return self.users.get(key)

    def create(self, name, pw_hash):
        key = name.lower()
        with self.lock:
            if key in self.users:
                return None
            self.users[key] = {"name": name, "pw": pw_hash, "created": int(time.time()),
                               "totp": None, "totp_pending": None, "servers": []}
            self._save()
            return key

    def update(self, key, fn):
        """Изменяет запись пользователя под блокировкой и сохраняет файл."""
        with self.lock:
            result = fn(self.users[key])
            self._save()
            return result

    def public(self, key):
        with self.lock:
            u = self.users[key]
            return {"user": u["name"], "totp": bool(u.get("totp")),
                    "servers": copy.deepcopy(u.get("servers", []))}


# ---------------------------------------------------------------- TOTP (RFC 6238)
def new_secret():
    return base64.b32encode(os.urandom(20)).decode()


def totp_code(secret, counter):
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", counter), "sha1").digest()
    o = mac[-1] & 0x0F
    return f"{(struct.unpack('>I', mac[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def totp_check(secret, code, last_counter=0, now=None):
    """Возвращает номер использованного 30-секундного шага или None.
    Допускается сдвиг часов на один шаг; повторно использовать код нельзя."""
    code = str(code or "").strip().replace(" ", "")
    if not re.fullmatch(r"[0-9]{6}", code):
        return None
    cur = int((time.time() if now is None else now) // 30)
    for counter in (cur - 1, cur, cur + 1):
        if counter > last_counter and hmac.compare_digest(totp_code(secret, counter), code):
            return counter
    return None


def otpauth_uri(account, secret):
    label = quote("Mini-SIEM:" + account, safe=":")
    return f"otpauth://totp/{label}?secret={secret}&issuer=Mini-SIEM&algorithm=SHA1&digits=6&period=30"


# ---------------------------------------------------------------- лимит попыток
class Limiter:
    """Не чаще одной попытки в LOCK_SECONDS на каждый ключ.
    acquire() проверяет и занимает ключи за одну операцию, поэтому параллельные
    запросы не могут обойти паузу. Неудачная попытка просто оставляет ключ занятым,
    удачная вызывает release()."""

    def __init__(self, seconds=LOCK_SECONDS):
        self.seconds = seconds
        self.last = {}
        self.lock = threading.Lock()

    def acquire(self, *keys):
        """0 — попытка разрешена; иначе сколько секунд осталось ждать."""
        now = time.monotonic()
        with self.lock:
            for k in [k for k, t in self.last.items() if now - t >= self.seconds]:
                del self.last[k]
            left = max((self.seconds - (now - self.last[k]) for k in keys if k in self.last), default=0)
            if left > 0:
                return left
            for k in keys:
                self.last[k] = now
            return 0

    def release(self, *keys):
        with self.lock:
            for k in keys:
                self.last.pop(k, None)


# ---------------------------------------------------------------- сессии
class Sessions:
    def __init__(self):
        self.lock = threading.Lock()
        self.sess = {}     # токен -> {"user", "exp", "last"}
        self.tickets = {}  # билет после пароля, до кода 2FA -> {"user", "exp", "tries"}

    def create(self, user):
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.sess[token] = {"user": user, "exp": time.time() + SESSION_TTL, "last": None}
        return token

    def get(self, token):
        with self.lock:
            s = self.sess.get(token)
            if s and s["exp"] < time.time():
                del self.sess[token]
                s = None
            return s

    def delete(self, token):
        with self.lock:
            self.sess.pop(token, None)

    def new_ticket(self, user):
        ticket = secrets.token_urlsafe(24)
        with self.lock:
            now = time.time()
            for k in [k for k, v in self.tickets.items() if v["exp"] < now]:
                del self.tickets[k]
            self.tickets[ticket] = {"user": user, "exp": now + TICKET_TTL, "tries": 0}
        return ticket

    def get_ticket(self, ticket):
        with self.lock:
            t = self.tickets.get(ticket)
            if t and t["exp"] < time.time():
                del self.tickets[ticket]
                t = None
            return t

    def ticket_failed(self, ticket):
        """Считает неверный код; после MAX_TICKET_TRIES билет сгорает. True — сгорел."""
        with self.lock:
            t = self.tickets.get(ticket)
            if not t:
                return True
            t["tries"] += 1
            if t["tries"] >= MAX_TICKET_TRIES:
                del self.tickets[ticket]
                return True
            return False

    def drop_ticket(self, ticket):
        with self.lock:
            self.tickets.pop(ticket, None)

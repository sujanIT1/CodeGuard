"""Step 9.1: password hashing, signed login tokens, and a login attempt limiter.

Only the Python standard library is used. Passwords are never stored or logged, only scrypt hashes.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import User

SECRET_PATH = Path(__file__).resolve().parents[2] / "storage" / "secret.key"
TOKEN_LIFETIME = 8 * 60 * 60          # a login lasts 8 hours
MIN_PASSWORD = 10
USERNAME_RE = re.compile(r"^[a-z0-9._-]{3,32}$")
ROLES = ("admin", "user")
SCRYPT = {"n": 2**14, "r": 8, "p": 1}


# ---------- passwords ----------
def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, dklen=32, **SCRYPT)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt, digest = stored.split("$")
        check = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), dklen=32, **SCRYPT)
        return hmac.compare_digest(check.hex(), digest)
    except ValueError:
        return False


# A real hash to compare against when the username does not exist, so a wrong username and a
# wrong password take the same time and cannot be told apart.
DUMMY_HASH = hash_password(secrets.token_hex(8))


# ---------- tokens ----------
def secret() -> bytes:
    env = os.environ.get("CODEGUARD_SECRET")
    if env:
        return env.encode()
    if not SECRET_PATH.exists():
        SECRET_PATH.parent.mkdir(parents=True, exist_ok=True)
        SECRET_PATH.write_text(secrets.token_hex(32))
        SECRET_PATH.chmod(0o600)
    return SECRET_PATH.read_text().strip().encode()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def make_token(user_id: int, now: float | None = None) -> str:
    payload = _b64(json.dumps({"sub": user_id, "exp": int((now or time.time()) + TOKEN_LIFETIME)}).encode())
    sig = _b64(hmac.new(secret(), payload.encode(), hashlib.sha256).digest())
    return f"{payload}.{sig}"


def read_token(token: str, now: float | None = None) -> int | None:
    """Return the user id if the token is genuine and not expired, otherwise None."""
    try:
        payload, sig = token.split(".")
        good = _b64(hmac.new(secret(), payload.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, good):
            return None
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        if data["exp"] < (now or time.time()):
            return None
        return int(data["sub"])
    except (ValueError, KeyError, TypeError):
        return None


# ---------- limiting guesses ----------
class LoginLimiter:
    """After 5 wrong passwords for one username, block that username for 5 minutes."""

    def __init__(self, max_failures: int = 5, window: int = 300, clock=time.time):
        self.max_failures, self.window, self.clock = max_failures, window, clock
        self.failures: dict[str, list[float]] = {}

    def _recent(self, key: str) -> list[float]:
        now = self.clock()
        self.failures[key] = [t for t in self.failures.get(key, []) if now - t < self.window]
        return self.failures[key]

    def retry_after(self, key: str) -> int:
        recent = self._recent(key)
        if len(recent) < self.max_failures:
            return 0
        return max(1, int(self.window - (self.clock() - recent[0])))

    def fail(self, key: str) -> None:
        self._recent(key).append(self.clock())

    def reset(self, key: str | None = None) -> None:
        if key is None:
            self.failures.clear()
        else:
            self.failures.pop(key, None)


limiter = LoginLimiter()


# ---------- users ----------
def clean_username(name: str) -> str:
    return (name or "").strip().lower()


def create_user(db: Session, username: str, password: str, role: str = "user") -> User:
    username = clean_username(username)
    if not USERNAME_RE.match(username):
        raise ValueError("Username must be 3 to 32 characters: letters, numbers, dot, dash or underscore.")
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"Password must be at least {MIN_PASSWORD} characters.")
    if role not in ROLES:
        raise ValueError("Role must be admin or user.")
    if db.scalar(select(User).where(User.username == username)):
        raise ValueError("That username is already taken.")
    user = User(username=username, password_hash=hash_password(password), role=role)
    db.add(user)
    db.commit()
    db.refresh(user)
    return user
"""Password verification, signed session cookies, CSRF and login throttling."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time
from typing import Dict, List, Optional, Tuple

DEFAULT_N = 2 ** 14
DEFAULT_R = 8
DEFAULT_P = 1
DK_LEN = 32


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def hash_password(
    password: str,
    *,
    n: int = DEFAULT_N,
    r: int = DEFAULT_R,
    p: int = DEFAULT_P,
    salt: Optional[bytes] = None,
) -> str:
    """Return a `scrypt$n$r$p$salt$hash` string; the plaintext is never stored."""
    salt = secrets.token_bytes(16) if salt is None else salt
    digest = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=DK_LEN
    )
    return f"scrypt${n}${r}${p}${_b64e(salt)}${_b64e(digest)}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        parts = encoded.split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        if not (1 < n <= 2 ** 20) or not (1 <= r <= 32) or not (1 <= p <= 16):
            return False
        salt = _b64d(parts[4])
        expected = _b64d(parts[5])
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=len(expected)
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def _sign(secret: str, message: str) -> str:
    mac = hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).digest()
    return _b64e(mac)


def new_session(secret: str, ttl_seconds: int, now: Optional[float] = None) -> Tuple[str, str]:
    """Return `(cookie_value, nonce)` for a fresh session."""
    now = time.time() if now is None else now
    expires = int(now + ttl_seconds)
    nonce = _b64e(secrets.token_bytes(16))
    message = f"v1|{expires}|{nonce}"
    return f"v1.{expires}.{nonce}.{_sign(secret, message)}", nonce


def parse_session(
    secret: str, token: str, now: Optional[float] = None
) -> Optional[Tuple[int, str]]:
    """Validate a session cookie; return `(expires, nonce)` or None."""
    now = time.time() if now is None else now
    parts = (token or "").split(".")
    if len(parts) != 4 or parts[0] != "v1":
        return None
    try:
        expires = int(parts[1])
    except ValueError:
        return None
    nonce, signature = parts[2], parts[3]
    if not nonce or expires <= int(now):
        return None
    expected = _sign(secret, f"v1|{expires}|{nonce}")
    if not hmac.compare_digest(signature, expected):
        return None
    return expires, nonce


def csrf_token(secret: str, nonce: str) -> str:
    return _sign(secret, f"csrf|{nonce}")[:22]


def check_csrf(secret: str, nonce: str, provided: str) -> bool:
    if not provided:
        return False
    return hmac.compare_digest(provided, csrf_token(secret, nonce))


class LoginLimiter:
    """In-memory sliding window of failed logins per client address."""

    def __init__(self, max_failures: int, window_seconds: int) -> None:
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self._failures: Dict[str, List[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, ip: str, now: float) -> None:
        entries = self._failures.get(ip, [])
        cutoff = now - self.window_seconds
        entries = [ts for ts in entries if ts > cutoff]
        if entries:
            self._failures[ip] = entries
        else:
            self._failures.pop(ip, None)

    def allowed(self, ip: str, now: Optional[float] = None) -> bool:
        now = time.time() if now is None else now
        with self._lock:
            self._prune(ip, now)
            return len(self._failures.get(ip, [])) < self.max_failures

    def record_failure(self, ip: str, now: Optional[float] = None) -> None:
        now = time.time() if now is None else now
        with self._lock:
            self._prune(ip, now)
            self._failures.setdefault(ip, []).append(now)

    def reset(self, ip: str) -> None:
        with self._lock:
            self._failures.pop(ip, None)

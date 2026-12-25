"""Signed session cookies, OAuth state cookies and CSRF tokens.

No user database and no password hashes: authentication is delegated to the
Oracle Identity Provider through OIDC; this module only signs the stateless
cookies the service issues after a successful callback.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass
from typing import Optional, Tuple


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _sign(secret: str, message: str) -> str:
    mac = hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).digest()
    return _b64e(mac)


@dataclass(frozen=True)
class Session:
    expires: int
    nonce: str
    identity: str


@dataclass(frozen=True)
class OAuthState:
    state: str
    nonce: str
    code_verifier: str


def pkce_challenge(verifier: str) -> str:
    """S256 PKCE challenge (RFC 7636)."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return _b64e(digest)


def new_session(
    secret: str, ttl_seconds: int, identity: str, now: Optional[float] = None
) -> Tuple[str, str]:
    """Return `(cookie_value, nonce)` for a fresh session."""
    now = time.time() if now is None else now
    expires = int(now + ttl_seconds)
    nonce = _b64e(secrets.token_bytes(16))
    identity_b64 = _b64e(identity.encode("utf-8"))
    message = f"v2|{expires}|{nonce}|{identity_b64}"
    token = f"v2.{expires}.{nonce}.{identity_b64}.{_sign(secret, message)}"
    return token, nonce


def parse_session(secret: str, token: str, now: Optional[float] = None) -> Optional[Session]:
    """Validate a session cookie; return Session or None."""
    now = time.time() if now is None else now
    parts = (token or "").split(".")
    if len(parts) != 5 or parts[0] != "v2":
        return None
    try:
        expires = int(parts[1])
    except ValueError:
        return None
    nonce, identity_b64, signature = parts[2], parts[3], parts[4]
    if not nonce or expires <= int(now):
        return None
    expected = _sign(secret, f"v2|{expires}|{nonce}|{identity_b64}")
    if not hmac.compare_digest(signature, expected):
        return None
    try:
        identity = _b64d(identity_b64).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return Session(expires=expires, nonce=nonce, identity=identity)


def new_oauth_state(
    secret: str, ttl_seconds: int = 600, now: Optional[float] = None
) -> Tuple[str, OAuthState]:
    """Return `(cookie_value, OAuthState)` for the authorization redirect."""
    now = time.time() if now is None else now
    expires = int(now + ttl_seconds)
    state = _b64e(secrets.token_bytes(16))
    nonce = _b64e(secrets.token_bytes(16))
    verifier = _b64e(secrets.token_bytes(32))
    message = f"oauth|{expires}|{state}|{nonce}|{verifier}"
    token = f"oauth.{expires}.{state}.{nonce}.{verifier}.{_sign(secret, message)}"
    return token, OAuthState(state=state, nonce=nonce, code_verifier=verifier)


def parse_oauth_state(
    secret: str, token: str, now: Optional[float] = None
) -> Optional[OAuthState]:
    now = time.time() if now is None else now
    parts = (token or "").split(".")
    if len(parts) != 6 or parts[0] != "oauth":
        return None
    try:
        expires = int(parts[1])
    except ValueError:
        return None
    state, nonce, verifier, signature = parts[2], parts[3], parts[4], parts[5]
    if not state or not nonce or not verifier or expires <= int(now):
        return None
    expected = _sign(secret, f"oauth|{expires}|{state}|{nonce}|{verifier}")
    if not hmac.compare_digest(signature, expected):
        return None
    return OAuthState(state=state, nonce=nonce, code_verifier=verifier)


def csrf_token(secret: str, nonce: str) -> str:
    return _sign(secret, f"csrf|{nonce}")[:22]


def check_csrf(secret: str, nonce: str, provided: str) -> bool:
    if not provided:
        return False
    return hmac.compare_digest(provided, csrf_token(secret, nonce))

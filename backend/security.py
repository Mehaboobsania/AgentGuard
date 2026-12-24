"""Credential generation, hashing, encryption-at-rest helpers, and signed tokens."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import secrets
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken

from config import settings

ENC_PREFIX = "enc:v1:"


def generate_api_key() -> str:
    """Create a high-entropy AgentGuard API key (192 bits of randomness)."""
    return "ag_" + secrets.token_hex(24)


def generate_session_token() -> str:
    return secrets.token_urlsafe(32)


def key_prefix(raw_key: str) -> str:
    """Non-secret prefix shown in listings to identify a credential."""
    return raw_key[:12]


def mask_key(raw_key: str | None) -> str:
    if not raw_key:
        return ""
    if len(raw_key) <= 14:
        return "set"
    return f"{raw_key[:7]}…{raw_key[-4:]}"


def hash_secret(raw: str) -> str:
    """Deterministic SHA-256 hash for lookups of high-entropy keys/tokens.

    Agent and operator keys carry 192+ bits of entropy, so a single SHA-256
    is appropriate and avoids storing anything that can be reversed.
    """
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def verify_secret(raw: str, stored_hash: str | None) -> bool:
    if not raw or not stored_hash:
        return False
    return hmac.compare_digest(hash_secret(raw), stored_hash)


# ---------------------------------------------------------------------------
# Encryption at rest for provider API keys stored in system_settings
# ---------------------------------------------------------------------------
@lru_cache(maxsize=4)
def _fernet(secret: str) -> Fernet:
    derived = hashlib.sha256(("agentguard-settings:" + secret).encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(derived))


def encrypt_value(plaintext: str) -> str:
    if not plaintext:
        return ""
    token = _fernet(settings.secret_key).encrypt(plaintext.encode("utf-8")).decode("ascii")
    return ENC_PREFIX + token


def decrypt_value(stored: str | None) -> str:
    if not stored:
        return ""
    if not stored.startswith(ENC_PREFIX):
        # Legacy plaintext value from the hackathon version.
        return stored
    try:
        return _fernet(settings.secret_key).decrypt(stored[len(ENC_PREFIX):].encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return ""


# ---------------------------------------------------------------------------
# Signed, expiring customer-portal session tokens (HMAC-SHA256)
# ---------------------------------------------------------------------------
def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64d(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _sign(payload: str) -> str:
    return hmac.new(settings.secret_key.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def issue_customer_token(customer_id: str, ttl_hours: int | None = None) -> tuple[str, dt.datetime]:
    ttl = ttl_hours or settings.customer_token_ttl_hours
    expires = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) + dt.timedelta(hours=ttl)
    payload = f"{customer_id}|{int(expires.replace(tzinfo=dt.timezone.utc).timestamp())}"
    token = f"{_b64e(payload.encode('utf-8'))}.{_sign(payload)}"
    return token, expires


def verify_customer_token(token: str | None) -> str | None:
    """Return the customer id bound to a valid, unexpired token, else None."""
    if not token or "." not in token:
        return None
    encoded, signature = token.rsplit(".", 1)
    try:
        payload = _b64d(encoded).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if not hmac.compare_digest(_sign(payload), signature):
        return None
    try:
        customer_id, expiry_raw = payload.rsplit("|", 1)
        expiry = dt.datetime.fromtimestamp(int(expiry_raw), tz=dt.timezone.utc).replace(tzinfo=None)
    except (ValueError, OverflowError):
        return None
    if expiry <= dt.datetime.now(dt.timezone.utc).replace(tzinfo=None):
        return None
    return customer_id or None

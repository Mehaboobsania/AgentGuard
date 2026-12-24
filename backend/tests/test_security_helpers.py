"""Unit tests for security helpers: keys, encryption, signed tokens, config validation."""
from __future__ import annotations

import datetime as dt

import pytest

import security
from config import DEFAULT_DEV_SECRET, Settings, settings


def test_generated_api_keys_are_high_entropy_and_unique():
    keys = {security.generate_api_key() for _ in range(50)}
    assert len(keys) == 50
    for key in keys:
        assert key.startswith("ag_")
        assert len(key) == 51
        int(key[3:], 16)  # hex payload
        assert security.key_prefix(key) == key[:12]


def test_hashing_and_constant_time_verification():
    raw = security.generate_api_key()
    digest = security.hash_secret(raw)
    assert len(digest) == 64
    assert raw not in digest
    assert security.hash_secret(raw) == digest
    assert security.verify_secret(raw, digest) is True
    assert security.verify_secret(raw + "x", digest) is False
    assert security.verify_secret(raw, None) is False
    assert security.verify_secret("", digest) is False


def test_mask_key_never_reveals_the_full_secret():
    raw = security.generate_api_key()
    masked = security.mask_key(raw)
    assert raw not in masked
    assert masked.startswith(raw[:7]) and masked.endswith(raw[-4:])
    assert "…" in masked
    assert security.mask_key(None) == ""
    assert security.mask_key("") == ""
    assert security.mask_key("short-key") == "set"


def test_encryption_roundtrip_and_wrong_secret(monkeypatch):
    token = security.encrypt_value("sk-provider-secret-123")
    assert token.startswith(security.ENC_PREFIX)
    assert "sk-provider-secret-123" not in token
    assert security.decrypt_value(token) == "sk-provider-secret-123"
    assert security.encrypt_value("") == ""
    assert security.decrypt_value("") == ""
    assert security.decrypt_value(None) == ""

    # Legacy plaintext (pre-encryption hackathon rows) remains readable.
    assert security.decrypt_value("plain-legacy-value") == "plain-legacy-value"
    # Garbage encrypted payload fails closed to an empty string.
    assert security.decrypt_value(security.ENC_PREFIX + "not-a-valid-token") == ""

    original = settings.secret_key
    try:
        settings.secret_key = "a-completely-different-secret-value-0000"
        assert security.decrypt_value(token) == ""
    finally:
        settings.secret_key = original
    assert security.decrypt_value(token) == "sk-provider-secret-123"


def test_customer_tokens_are_signed_bound_and_expiring():
    token, expires = security.issue_customer_token("cust-4821")
    assert "." in token
    assert security.verify_customer_token(token) == "cust-4821"
    assert expires > dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)

    other, _ = security.issue_customer_token("cust-1001")
    assert other != token
    assert security.verify_customer_token(other) == "cust-1001"

    # Tampered payload / signature / garbage / missing values all fail closed.
    encoded, signature = token.rsplit(".", 1)
    assert security.verify_customer_token(encoded + "x." + signature) is None
    assert security.verify_customer_token(encoded + "." + ("0" * len(signature))) is None
    assert security.verify_customer_token(token[:-1] + ("0" if token[-1] != "0" else "1")) is None
    assert security.verify_customer_token("not-a-token") is None
    assert security.verify_customer_token("a.b") is None
    assert security.verify_customer_token(f"{encoded}.") is None
    assert security.verify_customer_token(None) is None
    assert security.verify_customer_token("") is None

    # Re-encode a payload claiming another customer; signature no longer matches.
    forged = security._b64e(b"cust-9001|9999999999") + "." + signature
    assert security.verify_customer_token(forged) is None

    expired, _ = security.issue_customer_token("cust-4821", ttl_hours=-1)
    assert security.verify_customer_token(expired) is None


def test_production_configuration_validation(monkeypatch):
    monkeypatch.delenv("CORS_ORIGINS", raising=False)
    strong = "s" * 48
    assert Settings(app_env="production", secret_key=strong).validate() == []
    assert Settings(app_env="development", secret_key=DEFAULT_DEV_SECRET).validate() == []

    weak = Settings(app_env="production", secret_key=DEFAULT_DEV_SECRET).validate()
    assert any("AGENTGUARD_SECRET" in problem for problem in weak)

    monkeypatch.setenv("CORS_ORIGINS", "*")
    wildcard = Settings(app_env="production", secret_key=strong).validate()
    assert any("CORS_ORIGINS" in problem for problem in wildcard)

    bad_env = Settings(app_env="staging", secret_key=strong).validate()
    assert any("APP_ENV" in problem for problem in bad_env)


def test_production_defaults_are_fail_safe_for_seeding(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("AUTO_SEED", raising=False)
    monkeypatch.delenv("DOCS_ENABLED", raising=False)
    prod = Settings.from_env()
    assert prod.auto_seed is False  # never auto-seed a production database
    assert prod.app_env == "production"
    assert prod.docs_enabled is True  # explicit env toggle still controls docs

    monkeypatch.setenv("AUTO_SEED", "true")
    assert Settings.from_env().auto_seed is True

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.delenv("AUTO_SEED", raising=False)
    assert Settings.from_env().auto_seed is True


def test_cors_wildcard_is_never_accepted(monkeypatch):
    monkeypatch.setenv("CORS_ORIGINS", "*, https://console.example.com/, *")
    parsed = Settings.from_env().cors_origins
    assert parsed == ["https://console.example.com"]

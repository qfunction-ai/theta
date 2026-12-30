"""Encryption key and database password resolution.

The key resolves from, in order: the LETTA_ENCRYPTION_KEY environment
variable, the file named by LETTA_ENCRYPTION_KEY_FILE, and the file of
the secrets when it exists (so a docker exec'd CLI finds the key). File
keys are validated — at least 32 characters from [A-Za-z0-9_-], one
trailing newline stripped — and an empty, short or invalid file raises
naming the file. A key file that differs from the environment key is
refused; an identical one is accepted. The key value never reaches a
log; the source does.

The URI of the database reads the password from the file of the secrets,
URL-escapes it, and keeps today's fallback when the file does not
exist. The password never appears in logs.

The suite runs under a fixed test key set by tests/conftest.py; the
tests here set the key state they need explicitly.
"""

import logging

import pytest

from letta.settings import settings

# ≥32 chars from [A-Za-z0-9_-]
KEY_ENV = "env-key-abcdefghijklmnopqrstuvwxyz0123456789"
KEY_FILE = "file-key-abcdefghijklmnopqrstuvwxyz0123456789"


@pytest.fixture(autouse=True)
def _isolate_key_sources(monkeypatch):
    """Start each test from a known key-FILE and environment state. The
    environment-key field is left as the suite fixture set it; tests that
    need a specific value set it explicitly."""
    import sys

    settings_module = sys.modules["letta.settings"]

    monkeypatch.setattr(settings, "encryption_key_file", None)
    monkeypatch.setattr(settings_module, "_LOGGED_KEY_SOURCES", set())
    monkeypatch.delenv("LETTA_ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("LETTA_ENCRYPTION_KEY_FILE", raising=False)
    yield


# ---- resolution order ----


def test_the_environment_key_resolves_with_the_env_source(monkeypatch, caplog):
    monkeypatch.setattr(settings, "encryption_key", KEY_ENV)
    with caplog.at_level(logging.INFO, logger="letta.settings"):
        key, source = settings.resolved_encryption_key()
    assert key == KEY_ENV
    assert source == "env"
    assert any("Encryption key source: env" in record.getMessage() for record in caplog.records)
    for record in caplog.records:
        assert KEY_ENV not in record.getMessage()


def test_a_key_file_resolves_with_the_file_source(monkeypatch, tmp_path, caplog):
    key_path = tmp_path / "my_key"
    key_path.write_text(KEY_FILE + "\n")
    monkeypatch.setattr(settings, "encryption_key", None)
    monkeypatch.setattr(settings, "encryption_key_file", str(key_path))
    with caplog.at_level(logging.INFO, logger="letta.settings"):
        key, source = settings.resolved_encryption_key()
    assert key == KEY_FILE
    assert source == f"file:{key_path}"
    assert any(f"Encryption key source: file:{key_path}" in record.getMessage() for record in caplog.records)
    for record in caplog.records:
        assert KEY_FILE not in record.getMessage()


def test_without_any_key_the_resolution_reports_none(monkeypatch):
    monkeypatch.setattr(settings, "encryption_key", None)
    monkeypatch.setattr("letta.constants.LETTA_DIR", "/nonexistent-letta-dir")
    key, source = settings.resolved_encryption_key()
    assert key is None
    assert source == "none"


# ---- conflicts and malformed files ----


def test_environment_and_file_keys_that_differ_are_refused_naming_both(monkeypatch, tmp_path):
    key_path = tmp_path / "my_key"
    key_path.write_text(KEY_FILE)
    monkeypatch.setattr(settings, "encryption_key", KEY_ENV)
    monkeypatch.setattr(settings, "encryption_key_file", str(key_path))
    with pytest.raises(ValueError) as excinfo:
        settings.resolved_encryption_key()
    message = str(excinfo.value)
    assert "LETTA_ENCRYPTION_KEY" in message
    assert str(key_path) in message


def test_environment_and_file_keys_that_are_identical_are_accepted(monkeypatch, tmp_path):
    key_path = tmp_path / "my_key"
    key_path.write_text(KEY_ENV + "\n")
    monkeypatch.setattr(settings, "encryption_key", KEY_ENV)
    monkeypatch.setattr(settings, "encryption_key_file", str(key_path))
    key, _ = settings.resolved_encryption_key()
    assert key == KEY_ENV


@pytest.mark.parametrize("content", ["", "short-key", "this key has a space inside and is long enough to pass length checks"])
def test_an_empty_short_or_invalid_key_file_raises_naming_the_file(monkeypatch, tmp_path, content):
    key_path = tmp_path / "broken_key"
    key_path.write_text(content)
    monkeypatch.setattr(settings, "encryption_key", None)
    monkeypatch.setattr(settings, "encryption_key_file", str(key_path))
    with pytest.raises(ValueError) as excinfo:
        settings.resolved_encryption_key()
    assert str(key_path) in str(excinfo.value)


def test_a_named_key_file_that_is_missing_is_refused(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "encryption_key", None)
    monkeypatch.setattr(settings, "encryption_key_file", str(tmp_path / "missing"))
    with pytest.raises(ValueError, match="missing doesn't exist"):
        settings.resolved_encryption_key()


def test_a_key_file_with_a_trailing_newline_strips_exactly_it(monkeypatch, tmp_path):
    key_path = tmp_path / "my_key"
    key_path.write_text(KEY_FILE + "\n")
    monkeypatch.setattr(settings, "encryption_key", None)
    monkeypatch.setattr(settings, "encryption_key_file", str(key_path))
    key, _ = settings.resolved_encryption_key()
    assert key == KEY_FILE


# ---- the scrub fails closed on resolution failure ----


def test_the_scrub_still_covers_the_key_and_the_vllm_key_when_resolution_fails(monkeypatch, tmp_path):
    """A broken key configuration (env key and key file that differ) must
    not shrink the sensitive-env scrub: the env key and a configured vLLM
    proxy key are still collected."""
    from letta.security.server_credentials import get_sensitive_env_values
    from letta.settings import model_settings

    key_path = tmp_path / "conflicting_key"
    key_path.write_text(KEY_FILE)
    monkeypatch.setattr(settings, "encryption_key", KEY_ENV)
    monkeypatch.setattr(settings, "encryption_key_file", str(key_path))
    monkeypatch.setattr(model_settings, "vllm_api_key", "vllm-proxy-secret-value")

    values = get_sensitive_env_values()
    assert KEY_ENV in values
    assert "vllm-proxy-secret-value" in values


def test_a_key_file_read_error_still_raises_for_keys(monkeypatch, tmp_path):
    """Key files keep raising on any read error — a key must never degrade
    silently to 'no key'. (PermissionError here; FileNotFoundError is the
    normal absent case above.)"""
    key_path = tmp_path / "locked_key"
    key_path.write_text(KEY_FILE)
    monkeypatch.setattr(settings, "encryption_key", None)
    monkeypatch.setattr(settings, "encryption_key_file", str(key_path))

    real_open = open

    def selective_open(path, *args, **kwargs):
        if str(path) == str(key_path):
            raise PermissionError(13, "Permission denied", str(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", selective_open)
    with pytest.raises(PermissionError):
        settings.resolved_encryption_key()


# ---- the suite's test key ----


def test_the_conftest_key_is_active_in_an_ordinary_test():
    """tests/conftest.py sets a fixed key session-wide; an ordinary test
    (this one) must see it active."""
    from tests.conftest import TEST_ENCRYPTION_KEY

    assert settings.encryption_key == TEST_ENCRYPTION_KEY


def test_a_plaintext_path_test_can_still_see_no_key(monkeypatch):
    """Tests covering the no-key / plaintext path set their own state
    explicitly and the CryptoUtils read honors it."""
    monkeypatch.setattr(settings, "encryption_key", None)
    monkeypatch.setattr(settings, "encryption_key_file", None)
    key, source = settings.resolved_encryption_key()
    assert key is None
    assert source == "none"
    from letta.helpers.crypto_utils import CryptoUtils

    with pytest.raises(ValueError):
        CryptoUtils.encrypt("anything")

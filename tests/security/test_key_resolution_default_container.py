import os  # noqa: E402

import pytest

KEY = "c8-default-key-not-a-secret-0123456789abcdef"


def _resolver_globals():
    """The module globals the resolver functions actually read — reached
    through the function object, because the name letta.settings resolves
    to the Settings instance in sys.modules."""
    from letta.settings import settings

    return settings.resolved_encryption_key.__globals__


@pytest.fixture
def no_env_home_empty(tmp_path, monkeypatch):
    """LETTA_DIR unset everywhere; HOME points at an empty dir so ~/.letta
    holds nothing; the image's data directory patched to a temp path."""
    import letta.constants as constants

    home = tmp_path / "home"
    home.mkdir()
    secrets = tmp_path / "secrets"
    secrets.mkdir(parents=True)
    from letta.settings import settings as _settings

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("LETTA_DIR", raising=False)
    monkeypatch.delenv("LETTA_ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("LETTA_ENCRYPTION_KEY_FILE", raising=False)
    # the suite's conftest seeds the env var into the Settings instance at
    # creation; the default-container tests need no environment key at all
    monkeypatch.setattr(_settings, "encryption_key", None)
    monkeypatch.setattr(constants, "LETTA_DIR", os.path.join(str(home), ".letta"))
    monkeypatch.setitem(_resolver_globals(), "_SECRETS_FOLDER", str(secrets))
    return {"home": home, "secrets": secrets}


def test_the_resolver_finds_the_key_in_the_folder_of_the_secrets(no_env_home_empty):
    """The docker exec'd CLI has no environment: the managed-file lookup
    must consult the folder of the secrets, which every service that needs
    a secret mounts."""
    from letta.settings import settings

    (no_env_home_empty["secrets"] / "encryption_key").write_text(KEY)
    path = settings.encryption_file_path()
    assert path == str(no_env_home_empty["secrets"] / "encryption_key"), (
        "the resolver must check the folder of the secrets"
    )
    key, source = settings.resolved_encryption_key()
    assert key == KEY and source.startswith("file:")


def test_without_the_file_of_the_secrets_there_is_no_key(no_env_home_empty, monkeypatch):
    """With no key file anywhere, the resolver finds nothing — it never
    falls through to a default."""
    from letta.settings import settings

    monkeypatch.setenv("LETTA_DIR", str(no_env_home_empty["home"]))
    assert settings.encryption_file_path() is None
    _key, source = settings.resolved_encryption_key()
    assert not source.startswith("file"), "there is no key to find"


def test_the_managed_pg_password_comes_from_the_folder_of_the_secrets(no_env_home_empty):
    """The password of the database is in the file of the secrets, like
    every other secret."""
    from letta.settings import _read_managed_pg_password

    (no_env_home_empty["secrets"] / "database_server").write_text("pw-in-the-secrets")
    assert _read_managed_pg_password() == "pw-in-the-secrets"

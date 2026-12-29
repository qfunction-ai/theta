import os

import pytest

KEY = "d9-e2e-default-key-not-a-secret-0123456789abcdef"


def _resolver_globals():
    """The module globals the resolver functions actually read — reached
    through the function object, because the name letta.settings resolves
    to the Settings instance in sys.modules."""
    from letta.settings import settings

    return settings.resolved_encryption_key.__globals__


@pytest.fixture
def default_container(tmp_path, monkeypatch):
    """The default-container shape: no LETTA_DIR, an empty HOME, and the
    folder of the secrets holding the managed key."""
    import letta.constants as constants
    from letta.settings import settings as _settings

    home = tmp_path / "home"
    home.mkdir()
    secrets = tmp_path / "secrets"
    secrets.mkdir(parents=True)
    (secrets / "encryption_key").write_text(KEY)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("LETTA_DIR", raising=False)
    monkeypatch.delenv("LETTA_ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("LETTA_ENCRYPTION_KEY_FILE", raising=False)
    monkeypatch.setattr(constants, "LETTA_DIR", os.path.join(str(home), ".letta"))
    monkeypatch.setattr(_settings, "encryption_key", None)
    monkeypatch.setitem(_resolver_globals(), "_SECRETS_FOLDER", str(secrets))
    return {"home": home, "secrets": secrets}


def test_the_reencrypt_dry_run_succeeds_in_a_default_container(default_container, monkeypatch):
    """The documented recovery runs with the literal
    `docker exec … letta secrets reencrypt` — no `-e`, no LETTA_DIR in the
    exec environment — and must find the managed key."""
    import contextlib
    import re

    import sqlalchemy
    from typer.testing import CliRunner

    import letta.cli.secrets_cli as secrets_cli
    from letta.settings import settings as _settings

    _fake = {}

    class _Result:
        rowcount = 0

        def all(self):
            return []

        def one(self):
            raise AssertionError("no single row was expected")

        def scalar_one_or_none(self):
            return None

    class _Session:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        def begin(self):
            return self

        async def execute(self, sql, p=None):
            if re.fullmatch(r"SELECT COUNT\(\*\) FROM (\w+) WHERE .*", str(sql)):
                return _Result([(0,)])
            return _Result()

        async def commit(self):
            return None

        async def close(self):
            return None

    class _Reg:
        @staticmethod
        def async_session():
            return _Session()

    monkeypatch.setattr(sqlalchemy, "text", lambda s: s, raising=False)
    monkeypatch.setattr(secrets_cli, "db_registry", _Reg)

    runner = CliRunner()
    result = runner.invoke(secrets_cli.secrets_app, [])
    assert result.exit_code == 0, (
        "the reencrypt dry run must succeed with only the managed key file "
        f"(exit {result.exit_code}; output: {result.output[:400]})"
    )
    assert "scan:" in result.output

"""The product's own file: no secret is in it, and every one comes from a
file of the secrets that the setup container makes.

The single container asked the operator for a database password and an
encryption key, with `${VAR:?…}` guards. The new containers ask for
nothing: the setup makes the passwords and the key, gives each service
the ones it needs, and the file names where they are.
"""

from pathlib import Path

import yaml

COMPOSE = Path("deploy/compose.yaml")


def _parsed():
    return yaml.safe_load(COMPOSE.read_text())


def test_no_secret_is_in_the_file():
    """No value, no default: every secret is a file of the secrets."""
    text = COMPOSE.read_text()
    for name in ("LETTA_PG_PASSWORD", "LETTA_ENCRYPTION_KEY", "POSTGRES_PASSWORD", "LETTA_REDIS_PASSWORD"):
        assert f"{name}=" not in text, f"the file carries the value of {name}"
        assert f"{name}:" not in text, f"the file carries the value of {name}"


def test_the_database_password_is_a_file():
    parsed = _parsed()
    db_env = parsed["services"]["theta-db"]["environment"]
    assert "POSTGRES_PASSWORD_FILE" in db_env, db_env


def test_the_server_reads_the_passwords_and_the_key_from_files():
    parsed = _parsed()
    server_env = parsed["services"]["theta-server"]["environment"]
    for name in ("LETTA_PG_PASSWORD_FILE", "LETTA_ENCRYPTION_KEY_FILE", "LETTA_REDIS_PASSWORD_FILE"):
        assert name in server_env, name


def test_the_tools_container_holds_no_secret():
    parsed = _parsed()
    tools_env = parsed["services"]["theta-tools"].get("environment") or {}
    for key in tools_env:
        assert "PASSWORD" not in key and "KEY" not in key and "SECRET" not in key, key


def test_the_agents_files_are_on_a_volume():
    parsed = _parsed()
    assert "theta-agent-files:/data/agent-files" in parsed["services"]["theta-server"]["volumes"]
    assert "theta-agent-files" in parsed["volumes"]


def test_the_state_of_the_server_is_on_a_volume():
    """The server looks for the file RESTORED in its own folder, so that
    folder must be a volume of its own."""
    parsed = _parsed()
    assert "theta-state:/data/theta" in parsed["services"]["theta-server"]["volumes"]
    assert "theta-state" in parsed["volumes"]

"""`theta migrate` runs once at each start, before the server: it waits for the database, brings the tables up to date, checks the encryption key, and sets the accounts.

0 = the server may start. 1 = it may not. 2 = the encryption key is another one. 3 = secrets that need a decision. As `letta deployment preflight` has it today.
"""

import os
import re
import socket
import subprocess
import sys
import time

import pg8000.dbapi
import pytest

from tests.security.conftest import _pg_parts
from tests.security.test_audit_database import AUDIT_PASSWORD, SERVER_PASSWORD, Database, _everything, _password_is
from tests.security.test_deployment_preflight import AMBIGUOUS_VALUE, _seed

KEY = "c" * 64
FILES = {
    "LETTA_PG_PASSWORD_FILE": "database_owner",
    "LETTA_PG_SERVER_PASSWORD_FILE": "database_server",
    "LETTA_PG_AUDIT_PASSWORD_FILE": "database_audit",
    "LETTA_ENCRYPTION_KEY_FILE": "encryption_key",
}


@pytest.fixture
def folder(tmp_path, fresh_pg):
    made = tmp_path / "secrets"
    made.mkdir()
    for name, text in {
        "database_owner": _pg_parts()["password"],
        "database_server": SERVER_PASSWORD,
        "database_audit": AUDIT_PASSWORD,
        "encryption_key": KEY,
    }.items():
        (made / name).write_text(text)
    return made


@pytest.fixture
def empty(fresh_pg):
    """The name of a new and empty database."""
    name = f"mig_{os.urandom(6).hex()}"
    fresh_pg()
    _admin(f"CREATE DATABASE {name} TEMPLATE template0")  # template1 may hold the extension `vector` already
    yield name
    _admin(f"DROP DATABASE {name} WITH (FORCE)")
    for role in (f"theta_server_{name}", f"theta_audit_{name}", f"theta_log_owner_{name}"):
        _admin(f"DROP ROLE IF EXISTS {role}")


def _admin(query):
    p = _pg_parts()
    c = pg8000.dbapi.connect(user=p["user"], password=p["password"], host=p["host"], port=p["port"], database="postgres")
    c.autocommit = True
    c.cursor().execute(query)
    c.close()


def _admin_in(name, *queries):
    p = _pg_parts()
    c = pg8000.dbapi.connect(user=p["user"], password=p["password"], host=p["host"], port=p["port"], database=name)
    c.autocommit = True
    for query in queries:
        c.cursor().execute(query)
    c.close()


class Run:
    def __init__(self, name, folder, tmp_path, **more):
        p = _pg_parts()
        env = {
            "PATH": os.environ["PATH"],
            "PYTHONPATH": os.pathsep.join(x for x in sys.path if x),
            "HOME": str(tmp_path),
            **{variable: str(folder / file) for variable, file in FILES.items()},
            "LETTA_PG_HOST": p["host"],
            "LETTA_PG_PORT": str(p["port"]),
            "LETTA_PG_USER": p["user"],
            "LETTA_PG_DB": name,
            "THETA_MIGRATE_WAIT": "5",
            **more,
        }
        self.started = time.monotonic()
        self.p = subprocess.Popen(
            [sys.executable, "-m", "letta.main", "migrate"],
            env=env,
            cwd=tmp_path,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            text=True,
        )

    def end(self, code):
        self.text = self.p.communicate(timeout=280)[0]
        self.seconds = time.monotonic() - self.started
        assert self.p.returncode == code, self.text[-3000:]
        assert "Traceback" not in self.text, self.text[-3000:]
        assert not [x for x in (SERVER_PASSWORD, AUDIT_PASSWORD, KEY) if x in self.text]
        return self


@pytest.fixture
def migrate(empty, folder, tmp_path):
    return lambda code=0, **more: Run(empty, folder, tmp_path, **more).end(code)


def _uri(name):
    p = _pg_parts()
    return f"postgresql://{p['user']}:{p['password']}@{p['host']}:{p['port']}/{name}"


def test_an_empty_database(empty, migrate):
    migrate()
    db = Database(_uri(empty))
    db.event()
    assert db.number() == 1 and db.owner(f"SELECT count(*) FROM {db.schema}.deployment_state WHERE key = 'encryption_key_check'") == [(1,)]
    assert db.owner("SELECT keep_days FROM audit.settings") == [(365,)]
    before = _everything(db)
    second = migrate()
    assert _everything(db) == before and second.seconds < 60 and len(second.text) < 6000, "the second start is quiet"


def test_the_keeping_period_comes_from_the_setting(empty, migrate):
    migrate(LETTA_TELEMETRY_SECURITY_EVENT_RETENTION_DAYS="180")
    assert Database(_uri(empty)).owner("SELECT keep_days FROM audit.settings") == [(180,)]
    assert "90" in migrate(1, LETTA_TELEMETRY_SECURITY_EVENT_RETENTION_DAYS="30").text


def test_another_key(empty, migrate, folder):
    migrate()
    db = Database(_uri(empty))
    before = _everything(db)
    (folder / "encryption_key").write_text("d" * 64)
    (folder / "database_server").write_text("9" * 64)
    text = migrate(2).text
    assert "Put the old key back" in text and "theta deployment key-reset --discard-secrets" in text and "d" * 64 not in text
    assert "reencrypt" not in text, "that changes nothing here"
    assert _everything(db) == before
    assert _password_is(db, db.server, SERVER_PASSWORD), "nothing is changed before the key is right"


@pytest.mark.parametrize("name", FILES)
def test_a_missing_secret(empty, migrate, folder, name):
    (folder / FILES[name]).unlink()
    ran = migrate(1)
    assert name in ran.text and ran.seconds < 60
    p = _pg_parts()
    c = pg8000.dbapi.connect(user=p["user"], password=p["password"], host=p["host"], port=p["port"], database=empty)
    cursor = c.cursor()
    cursor.execute("SELECT count(*) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')")
    assert cursor.fetchone()[0] == 0, "nothing was begun"
    c.close()


def test_an_owner_with_a_difficult_password(empty, migrate, folder):
    """A database of the customer's own. Alembic reads its settings with a parser for which % has a meaning."""
    password = "p@s%41:/#%% ü"
    literal = password.replace("'", "''")
    _admin(f"CREATE ROLE own_{empty} SUPERUSER LOGIN PASSWORD '{literal}'")
    try:
        (folder / "database_owner").write_text(password + "\n")
        assert "p@s" not in migrate(LETTA_PG_USER=f"own_{empty}").text
    finally:
        _admin(f"DROP OWNED BY own_{empty}")
        _admin(f"DROP DATABASE {empty} WITH (FORCE)")
        _admin(f"DROP ROLE own_{empty}")
        _admin(f"CREATE DATABASE {empty} TEMPLATE template0")


def test_an_account_that_may_not_add_the_extension(empty, migrate, folder):
    """A database of the customer's own. It says what an administrator has to do, once."""
    _admin(f"CREATE ROLE own_{empty} LOGIN PASSWORD 'x'")
    try:
        (folder / "database_owner").write_text("x")
        assert "CREATE EXTENSION vector" in migrate(1, LETTA_PG_USER=f"own_{empty}").text
    finally:
        _admin(f"DROP ROLE own_{empty}")


def test_no_database(folder, tmp_path):
    ran = Run("theta", folder, tmp_path, LETTA_PG_HOST="127.0.0.1", LETTA_PG_PORT="9").end(1)
    assert "127.0.0.1" in ran.text and 4 < ran.seconds < 60 and len(ran.text.splitlines()) < 15


def test_a_database_that_comes_later(empty, folder, tmp_path):
    """Compose starts both at the same time."""
    _admin(f"ALTER DATABASE {empty} ALLOW_CONNECTIONS false")
    ran = Run(empty, folder, tmp_path, THETA_MIGRATE_WAIT="60")
    time.sleep(15)
    _admin(f"ALTER DATABASE {empty} ALLOW_CONNECTIONS true")
    ran.end(0)


def test_two_at_once(empty, folder, tmp_path):
    """Whoever waits must not do it inside a query: a migration that builds an index CONCURRENTLY waits for every running query, and both would wait for ever."""
    both = [Run(empty, folder, tmp_path) for _ in range(2)]
    [r.end(0) for r in both]


@pytest.mark.parametrize("version", ["ffffffffffff", "0a1b2c3d4e5f", os.urandom(6).hex()], ids=["the highest", "a later one", "any other"])
def test_a_newer_database(empty, migrate, version):
    """Any version that this program has no file for."""
    migrate()
    db = Database(_uri(empty))
    db.owner(f"UPDATE {db.schema}.alembic_version SET version_num = '{version}'")
    before = _everything(db)
    assert "newer" in migrate(1).text and _everything(db) == before


def test_secrets_that_need_a_decision(empty, migrate):
    """The code of the preflight is the code of the command."""
    migrate()
    db = Database(_uri(empty))
    _seed(
        db.uri,
        [
            "INSERT INTO agent_environment_variables (id, organization_id, agent_id, key, value, value_enc) "
            f"VALUES ('aev-amb', 'org-seed', 'agent-seed', 'TOKEN', 'placeholder', '{AMBIGUOUS_VALUE}')",
            "DELETE FROM deployment_state WHERE key = 'encryption_key_check'",
        ],
    )
    text = migrate(3).text
    assert "aev-amb" in text and "theta secrets reencrypt" in text and AMBIGUOUS_VALUE not in text


def test_a_migration_that_fails(empty, migrate):
    """The reason in a few lines. The whole output holds the statement with its values."""
    _admin_in(empty, "CREATE EXTENSION vector", "CREATE TABLE organizations (id int)")
    text = migrate(1).text
    assert "already exists" in text and "newer" not in text and "CREATE TABLE" not in text and len(text.splitlines()) < 12, text[-2000:]


def test_an_owner_that_may_not_make_accounts(empty, migrate, folder):
    """A database of the customer's own. An administrator gets the statements, and nobody has to stop a server for it."""
    _admin(f"CREATE ROLE own_{empty} LOGIN PASSWORD 'x'")
    _admin(f"ALTER DATABASE {empty} OWNER TO own_{empty}")
    _admin_in(empty, "CREATE EXTENSION vector", f"GRANT ALL ON SCHEMA public TO own_{empty}")
    try:
        (folder / "database_owner").write_text("x")
        text = migrate(1, LETTA_PG_USER=f"own_{empty}").text
        assert text.count(f'CREATE ROLE "theta_server_{empty}"') == 1 and "stop" not in text.lower(), (
            "it's said once, and nothing is tried again"
        )
    finally:
        _admin(f"DROP DATABASE {empty} WITH (FORCE)")
        _admin(f"DROP ROLE own_{empty}")
        _admin(f"CREATE DATABASE {empty}")


def test_a_wrong_password_of_the_owner(empty, migrate, folder):
    """Waiting doesn't help here, and `the database did not come` would send somebody to the wrong place."""
    (folder / "database_owner").write_text("wrong")
    p = _pg_parts()
    try:
        pg8000.dbapi.connect(user=p["user"], password="wrong", host=p["host"], port=p["port"], database="postgres").close()
        pytest.skip("this Postgres lets everybody in without a password")
    except pg8000.dbapi.Error:
        pass
    ran = migrate(1, THETA_MIGRATE_WAIT="60")
    assert "password" in ran.text and "LETTA_PG_PASSWORD_FILE" in ran.text and ran.seconds < 45


def test_an_address_that_takes_the_connection_and_says_nothing(folder, tmp_path):
    """The time counts, and not the number of tries."""
    with socket.create_server(("127.0.0.1", 0)) as silent:
        ran = Run("theta", folder, tmp_path, LETTA_PG_HOST="127.0.0.1", LETTA_PG_PORT=str(silent.getsockname()[1])).end(1)
        assert ran.seconds < 25


@pytest.mark.parametrize("name", ["THETA_MIGRATE_WAIT", "LETTA_TELEMETRY_SECURITY_EVENT_RETENTION_DAYS"])
def test_a_setting_that_is_not_a_number(empty, migrate, name):
    assert name in migrate(1, **{name: "soon"}).text


def test_while_the_server_works(empty, migrate):
    migrate()
    db = Database(_uri(empty))
    c = db.connect(db.server, SERVER_PASSWORD)
    c.autocommit = False
    c.cursor().execute("INSERT INTO audit.security_events (id, event_type, scope) VALUES ('open', 'x', 'deployment')")
    assert migrate().seconds < 60
    db.owner("CREATE FUNCTION public.nothing() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NULL; END'")
    c.rollback()
    db.owner("CREATE TRIGGER other BEFORE INSERT ON audit.security_events FOR EACH ROW EXECUTE FUNCTION public.nothing()")
    c.cursor().execute("INSERT INTO audit.security_events (id, event_type, scope) VALUES ('open', 'x', 'deployment')")
    ran = migrate(1)
    assert "theta-server" in ran.text and ran.seconds < 90, (
        "something has to be repaired and the table is in use: it gives up with a sentence"
    )
    c.rollback()
    c.close()
    migrate()
    assert db.owner("SELECT count(*) FROM pg_trigger WHERE tgname = 'other'") == [(0,)]


def test_the_output_names_no_address_with_a_password(empty, migrate):
    assert not re.search(r"://[^:\s]+:[^*@\s]+@", migrate().text)


def test_the_server_holds_the_lock(empty, migrate):
    """Its account can take it. Nobody should have to wait half an hour to be told."""
    migrate()
    db = Database(_uri(empty))
    c = db.connect(db.server, SERVER_PASSWORD)
    c.cursor().execute("SELECT pg_advisory_lock(20241207)")
    done = migrate(1)
    assert db.server in done.text and done.seconds < 60
    c.close()
    migrate()

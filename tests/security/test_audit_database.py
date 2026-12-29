"""Which account of the database may do what. The audit log must be safe from the server, and from the process that deletes old events.

`apply()` is what `theta migrate` calls after the migrations, as the owner of the database. Every test works with the real logins.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid

import pg8000.dbapi
import pytest

from letta.database.accounts import apply
from tests.security.conftest import ROOT, _install_db, _pg_parts

SERVER_PASSWORD, AUDIT_PASSWORD = "5" * 64, "a" * 64
RESERVED = {"audit_events_deleted": "audit", "audit_gap": "audit", "audit_retention_changed": "migrate", "audit_restored": "audit"}


class Database:
    def __init__(self, uri):
        self.uri, self.name = uri, uri.rsplit("/", 1)[1]
        self.server, self.audit = f"theta_server_{self.name}", f"theta_audit_{self.name}"
        self.schema = self.owner("SELECT table_schema FROM information_schema.tables WHERE table_name = 'agents'")[0][0]

    def connect(self, user=None, password=None):
        p = _pg_parts()
        c = pg8000.dbapi.connect(
            user=user or p["user"], password=password or p["password"], host=p["host"], port=p["port"], database=self.name, timeout=30
        )
        c.autocommit = True
        return c

    def _run(self, c, query, *values):
        try:
            cursor = c.cursor()
            cursor.execute(query, values)
            return [tuple(r) for r in cursor.fetchall()] if cursor.description else cursor.rowcount
        finally:
            c.close()

    def owner(self, query, *values):
        return self._run(self.connect(), query, *values)

    def as_server(self, query, *values):
        return self._run(self.connect(self.server, SERVER_PASSWORD), query, *values)

    def as_audit(self, query, *values):
        return self._run(self.connect(self.audit, AUDIT_PASSWORD), query, *values)

    def apply(self, **more):
        return apply(
            self.uri,
            **{"server_password": SERVER_PASSWORD, "audit_password": AUDIT_PASSWORD, "keep_days": 365, "server_connections": 20, **more},
        )

    def event(self, kind="test_event", data=None, who=None, **more):
        """As the server writes one. Gives its id."""
        id_ = f"sevt-{uuid.uuid4()}"
        fields = {"id": id_, "event_type": kind, "event_data": json.dumps(data or {}), "scope": "deployment", **more}
        (who or self.as_server)(
            f"INSERT INTO audit.security_events ({', '.join(fields)}) VALUES ({', '.join(['%s'] * len(fields))})", *fields.values()
        )
        return id_

    def get(self, id_, what="*"):
        return self.owner(f"SELECT {what} FROM audit.security_events WHERE id = %s", id_)[0]

    def number(self, most=1000):
        return self.as_audit("SELECT audit.number_events(%s)", most)[0][0]

    def delete(self):
        """(first number, last number, how many)"""
        return self.as_audit("SELECT * FROM audit.delete_due()")[0]

    def age(self, days, where="true"):
        """As if these events were older."""
        self.owner(
            f"UPDATE audit.security_events SET created_at = created_at - interval '{days} days', keep_until = keep_until - interval '{days} days' WHERE {where}"
        )

    def let_time_pass(self, days):
        """For the deletion, whose date moves slowly: as if its last run was so long ago, day by day."""
        for _ in range(days):
            self.owner("UPDATE audit.state SET last_run = last_run - interval '1 day'")
            self.delete()

    def numbers(self):
        return [n for (n,) in self.owner("SELECT number FROM audit.security_events ORDER BY number")]


def _drop(db, *more):
    """Accounts belong to the whole server, not to one database."""
    for role in (db.server, db.audit, f"theta_log_owner_{db.name}", *more):
        for query in (f'DROP OWNED BY "{role}" CASCADE', f'DROP ROLE IF EXISTS "{role}"'):
            try:
                db.owner(query)
            except pg8000.dbapi.Error:
                pass


@pytest.fixture
def db(fresh_pg):
    made = Database(fresh_pg())
    made.apply()
    yield made
    _drop(made)


def refused(run, *a, words=r"permission denied|must be owner|cannot|not allowed|reserved"):
    with pytest.raises(pg8000.dbapi.Error, match=f"(?i){words}"):
        run(*a)


# --- the migration ---------------------------------------------------------------------------------------------------------------


def test_the_models_and_the_migrations_agree(fresh_pg):
    """What CI runs, in a process of its own: the models choose their column types by the database at import."""
    uri = fresh_pg()
    env = {**os.environ, "LETTA_PG_URI": uri}
    for command in ("check", "downgrade -1", "upgrade head", "check"):
        run = subprocess.run(
            [sys.executable, "-m", "alembic", *command.split()], cwd=ROOT, env=env, capture_output=True, text=True, timeout=300
        )
        assert run.returncode == 0, f"{command}: {(run.stdout + run.stderr)[-1500:]}"
    # the check doesn't look at views
    from letta.orm.security_event import SecurityEvent

    db = Database(uri)
    view = db.owner("SELECT attname::text FROM pg_attribute WHERE attrelid = %s::regclass AND attnum > 0", f"{db.schema}.security_events")
    assert {name for (name,) in view} == {c.name for c in SecurityEvent.__table__.columns}


# --- what the server's account may do --------------------------------------------------------------------------------------------


def test_the_server_can_work(db):
    s = db.schema
    db.as_server(f"INSERT INTO {s}.organizations (id, name, privileged_tools) VALUES ('org-1', 'one', false)")
    db.as_server(f"UPDATE {s}.organizations SET name = 'two' WHERE id = 'org-1'")
    assert db.as_server(f"SELECT name FROM {s}.organizations WHERE id = 'org-1'") == [("two",)]
    assert db.as_server(f"DELETE FROM {s}.organizations WHERE id = 'org-1'") == 1
    assert db.as_server("SELECT nextval(pg_get_serial_sequence(%s, 'sequence_id')) IS NULL OR true", f"{s}.messages") == [(True,)]
    sequences = db.owner("SELECT sequence_schema || '.' || sequence_name FROM information_schema.sequences WHERE sequence_schema = %s", s)
    assert sequences and all(db.as_server(f"SELECT nextval('{q}')") for (q,) in sequences), "a message can't be stored without its sequence"


@pytest.mark.parametrize(
    "query",
    [
        "UPDATE audit.security_events SET event_type = 'x'",
        "DELETE FROM audit.security_events",
        "TRUNCATE audit.security_events",
        "TRUNCATE audit.security_events CASCADE",
        "DROP TABLE audit.security_events",
        "ALTER TABLE audit.security_events DISABLE TRIGGER ALL",
        "ALTER TABLE audit.security_events ADD COLUMN x int",
        "ALTER TABLE audit.security_events OWNER TO CURRENT_USER",
        "CREATE RULE r AS ON INSERT TO audit.security_events DO INSTEAD NOTHING",
        "SET session_replication_role = replica",
        "SELECT * FROM audit.security_events FOR UPDATE",
        "DO $$ BEGIN LOCK TABLE audit.security_events IN ACCESS EXCLUSIVE MODE; END $$",
        "UPDATE {schema}.security_events SET event_type = 'x'",
        "DELETE FROM {schema}.security_events",
        "SELECT * FROM {schema}.security_events FOR UPDATE",
        "DROP VIEW {schema}.security_events",
        "CREATE OR REPLACE VIEW {schema}.security_events AS SELECT 1",
        "UPDATE audit.settings SET keep_days = 1",
        "DELETE FROM audit.settings",
        "UPDATE audit.state SET last_number = 0",
        "SELECT audit.number_events(1)",
        "SELECT * FROM audit.delete_due()",
        "CREATE TABLE audit.x (a int)",
        "CREATE TABLE {schema}.x (a int)",
        "CREATE TABLE public.x (a int)",
        "CREATE TEMPORARY TABLE x (a int)",
        "CREATE FUNCTION {schema}.f() RETURNS int LANGUAGE sql AS 'SELECT 1'",
        "CREATE SCHEMA mine",
        "CREATE ROLE somebody",
        "ALTER ROLE CURRENT_USER SUPERUSER",
        "SET ROLE theta_log_owner_{name}",
        "UPDATE {schema}.alembic_version SET version_num = 'x'",
        "DELETE FROM {schema}.alembic_version",
        "COPY audit.security_events TO PROGRAM 'true'",
        "INSERT INTO audit.security_events (id, event_type, scope, writer) VALUES ('1', 'x', 'deployment', 'somebody')",
        "INSERT INTO audit.security_events (id, event_type, scope, number) VALUES ('1', 'x', 'deployment', 1)",
        "INSERT INTO audit.security_events (id, event_type, scope, keep_until) VALUES ('1', 'x', 'deployment', now())",
        "INSERT INTO audit.security_events (id, event_type, scope, log) VALUES ('1', 'x', 'deployment', 'x')",
        "INSERT INTO audit.security_events (id, event_type, scope, hash) VALUES ('1', 'x', 'deployment', 'x')",
        "INSERT INTO audit.security_events (id, event_type, scope) SELECT id, 'x', 'deployment' FROM audit.security_events ON CONFLICT (id) DO UPDATE SET event_type = 'x'",
    ],
)
def test_what_the_server_can_not_do(db, query):
    db.event()
    refused(db.as_server, query.format(schema=db.schema, name=db.name))
    assert db.owner("SELECT count(*) FROM audit.security_events WHERE event_type = 'test_event'") == [(1,)]


def test_the_server_can_not_give_itself_a_right(db):
    """Postgres only warns here."""
    db.event()
    try:
        db.as_server("GRANT ALL ON audit.security_events TO CURRENT_USER")
    except pg8000.dbapi.Error:
        pass
    refused(db.as_server, "DELETE FROM audit.security_events")


def test_the_server_can_read_events(db):
    id_ = db.event(data={"a": 1})
    assert db.as_server("SELECT event_type FROM audit.security_events WHERE id = %s", id_) == [("test_event",)]


def test_a_new_table_of_a_later_version(db):
    """Theta's own tables open for the server by themselves, those of the audit log never."""
    db.owner(f"CREATE TABLE {db.schema}.later (a int)")
    db.owner("CREATE TABLE audit.later (a int)")
    db.apply()
    assert db.as_server(f"INSERT INTO {db.schema}.later VALUES (1)") == 1
    refused(db.as_server, "SELECT * FROM audit.later")


def test_nothing_is_open_for_everybody(db):
    """An account that has nothing to do with Theta."""
    db.owner(f"CREATE ROLE \"stranger_{db.name}\" LOGIN PASSWORD 'x'")
    try:
        with pytest.raises(pg8000.dbapi.Error, match=r"(?i)permission denied"):
            db.connect(f"stranger_{db.name}", "x")
        open_ones = db.owner(
            "SELECT proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE nspname = 'audit' AND has_function_privilege('public', p.oid, 'EXECUTE')"
        )
        assert open_ones == []
    finally:
        db.owner(f'DROP ROLE "stranger_{db.name}"')


def test_the_server_can_not_take_all_connections(db):
    db.apply(server_connections=5)
    held = []
    try:
        with pytest.raises(pg8000.dbapi.Error, match=r"(?i)too many connections"):
            for _ in range(8):
                held.append(db.connect(db.server, SERVER_PASSWORD))
        assert len(held) == 5 and db.number() == 0, "the audit process still gets in"
    finally:
        [c.close() for c in held]


# --- the account of the audit process ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "query",
    [
        "UPDATE audit.security_events SET number = 7",
        "DELETE FROM audit.security_events",
        "TRUNCATE audit.security_events",
        "UPDATE audit.state SET deleted_before = now()",
        "UPDATE audit.settings SET keep_days = 1",
        "ALTER TABLE audit.security_events DISABLE TRIGGER ALL",
        "SET ROLE theta_log_owner_{name}",
        "CREATE TEMPORARY TABLE x (a int)",
        "SELECT * FROM {schema}.agents",
        "INSERT INTO audit.security_events (id, event_type, scope) VALUES ('1', 'test_event', 'deployment')",
    ],
)
def test_what_the_audit_process_can_not_do(db, query):
    db.event()
    refused(db.as_audit, query.format(schema=db.schema, name=db.name))


def test_a_temporary_table_can_not_fool_a_function(db):
    """The functions run with the rights of the owner of the log. Whatever the caller puts in front of the names must not count."""
    db.owner(f'GRANT TEMPORARY ON DATABASE "{db.name}" TO "{db.audit}"')
    db.event()
    c = db.connect(db.audit, AUDIT_PASSWORD)
    cursor = c.cursor()
    cursor.execute("CREATE TEMPORARY TABLE state (LIKE audit.state)")
    cursor.execute("CREATE TEMPORARY TABLE security_events (LIKE audit.security_events)")
    cursor.execute("SET search_path = pg_temp, audit")
    cursor.execute("SELECT audit.number_events(10)")
    assert cursor.fetchone()[0] == 1
    c.close()
    assert db.numbers() == [1]


def test_a_function_with_more_rights_finds_only_what_it_should(db):
    """Postgres' own advice for SECURITY DEFINER: a fixed search path, and the temporary schema last."""
    found = db.owner(
        "SELECT p.proname, p.proconfig::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'audit' AND p.prosecdef"
    )
    assert len(found) >= 2
    for name, settings in found:
        assert settings and re.search(r"search_path=[^\"}]*pg_temp\\?\"?[,}]", settings) and "public" not in settings, (name, settings)


# --- what the database writes itself --------------------------------------------------------------------------------------------------------


def test_writer_time_and_end(db):
    before = db.owner("SELECT clock_timestamp()")[0][0]
    writer, created, end, number, hash_ = db.get(db.event(), "writer, created_at, keep_until, number, hash")
    after = db.owner("SELECT clock_timestamp()")[0][0]
    assert writer == "server" and before <= created <= after and (end - created).days == 365 and number is None and hash_ is None


def test_a_time_that_the_server_names_does_not_count(db):
    """Theta's code writes through the view with the old name, and names a time. An older one would be deleted too early."""
    id_, before = f"sevt-{uuid.uuid4()}", db.owner("SELECT clock_timestamp()")[0][0]
    db.as_server(
        f"INSERT INTO {db.schema}.security_events (id, event_type, scope, created_at) VALUES (%s, 'x', 'deployment', now() - interval '1 year')",
        id_,
    )
    assert db.get(id_, "created_at")[0] >= before and db.get(id_, "writer")[0] == "server"
    assert db.as_server(f"SELECT count(*) FROM {db.schema}.security_events WHERE id = %s", id_) == [(1,)]


def test_the_time_is_that_of_the_event_and_not_of_the_transaction(db):
    c = db.connect(db.server, SERVER_PASSWORD)
    c.autocommit = False
    cursor = c.cursor()
    cursor.execute("SELECT now()")
    began = cursor.fetchone()[0]
    time.sleep(1.1)
    cursor.execute("INSERT INTO audit.security_events (id, event_type, scope) VALUES ('late', 'x', 'deployment')")
    c.commit()
    c.close()
    assert (db.get("late", "created_at")[0] - began).total_seconds() > 1


def test_a_large_event_is_shortened_and_never_lost(db):
    data = {"policy": "ü" * 50_000, "a": 1}
    got = db.get(db.event(data=data), "event_data::text")[0]
    got = json.loads(got)
    text = json.dumps(data)
    assert got["shortened"] is True and got["bytes"] == len(text.encode()) and got["sha256"] == hashlib.sha256(text.encode()).hexdigest()
    assert text.startswith(got["start"]) and 1000 < len(got["start"].encode()) < 10_000


def test_an_event_with_an_odd_text(db):
    """JSON may hold \\\\u0000, and Postgres can't open such a text. It's stored, numbered and never stops the others."""
    text = '{"a": "x\\u0000y"}'
    id_ = db.event(event_data=text)
    db.event()
    assert db.number() == 2 and db.numbers() == [1, 2]
    assert db.get(id_, "event_data::text")[0] == text, "an event stays as it was written"


def test_an_account_with_a_similar_name(db):
    """A company makes a login of its own. Its name decides nothing."""
    name = f"x_audit_{db.name}"
    db.owner(f"CREATE ROLE \"{name}\" LOGIN PASSWORD '{'7' * 64}'")
    try:
        db.owner(f'GRANT CONNECT ON DATABASE "{db.name}" TO "{name}"')
        db.owner(f'GRANT USAGE ON SCHEMA audit TO "{name}"')
        db.owner(f'GRANT INSERT ON audit.security_events TO "{name}"')
        run = lambda query, *values: db._run(db.connect(name, "7" * 64), query, *values)  # noqa: E731
        for kind in RESERVED:
            refused(db.event, kind, None, run, words="reserved")
        assert db.get(db.event(who=run), "writer")[0] not in ("server", "audit", "migrate")
    finally:
        db.owner(f'DROP OWNED BY "{name}"')
        db.owner(f'DROP ROLE "{name}"')


@pytest.mark.parametrize("kind", RESERVED)
def test_reserved_kinds(db, kind):
    """The server can't pretend to have deleted something."""
    refused(db.event, kind, words="reserved")


def test_an_event_without_data(db):
    """The column may be empty. A hash of nothing would be nothing, and would stop all numbers after it."""
    c = db.as_server
    c("INSERT INTO audit.security_events (id, event_type, scope) VALUES ('empty', 'x', 'deployment')")
    db.event()
    assert db.number() == 2 and all(h for (h,) in db.owner("SELECT hash FROM audit.security_events"))


# --- numbers -------------------------------------------------------------------------------------------------------------------------------


def test_numbers_have_no_gap_and_a_chain(db):
    ids = [db.event(data={"i": i}) for i in range(5)]
    assert db.number(most=3) == 3 and db.number() == 2 and db.number() == 0
    rows = [db.get(i, "number, hash, previous_hash") for i in ids]
    assert [r[0] for r in rows] == [1, 2, 3, 4, 5] and len({r[1] for r in rows}) == 5
    assert [r[2] for r in rows[1:]] == [r[1] for r in rows[:-1]]


def test_the_hash_does_not_depend_on_the_session(db):
    """`audit.hash_of(event)` calculates it again. Other settings for dates must not make a false alarm."""
    db.event(data={"x": 1.5})
    db.number()
    for settings in (
        "SET timezone = 'Asia/Tokyo'",
        "SET datestyle = 'German'",
        "SET extra_float_digits = 0",
        "SET intervalstyle = 'iso_8601'",
    ):
        c = db.connect(db.audit, AUDIT_PASSWORD)
        cursor = c.cursor()
        cursor.execute(settings)
        cursor.execute("SELECT hash = audit.hash_of(e) FROM audit.security_events e")
        assert cursor.fetchone()[0] is True, settings
        c.close()


@pytest.mark.parametrize(
    "change",
    [
        "event_type = 'other'",
        "event_data = '{}'",
        "writer = 'x'",
        "log = 'x'",
        "created_at = created_at - interval '1 second'",
        "actor_id = 'x'",
        "event_data = NULL",
        "keep_until = keep_until + interval '1 day'",
        "id = 'x'",
    ],
)
def test_a_changed_event_does_not_fit_its_hash(db, change):
    """Only the owner of the database could do that."""
    db.event(data={"x": 1})
    db.number()
    db.owner(f"UPDATE audit.security_events SET {change}")
    assert db.owner("SELECT hash = audit.hash_of(e) FROM audit.security_events e")[0][0] is False


@pytest.mark.parametrize(
    "before,change",
    [
        ({"actor_id": "a|b", "principal_id": "c"}, "actor_id = 'a', principal_id = 'b|c'"),
        ({"actor_id": "a", "principal_id": ""}, "principal_id = NULL"),
        ({"actor_id": "a"}, "principal_id = actor_id, actor_id = NULL"),
        ({"idp_issuer": 'a", "b'}, "idp_issuer = 'a', idp_subject = 'b'"),
    ],
)
def test_text_that_moves_to_the_next_column(db, before, change):
    """The hash has to know where one column ends and the next one begins."""
    db.event(**before)
    db.number()
    db.owner(f"UPDATE audit.security_events SET {change}")
    assert db.owner("SELECT hash = audit.hash_of(e) FROM audit.security_events e")[0][0] is False


def test_one_that_commits_late_gets_a_later_number(db):
    c = db.connect(db.server, SERVER_PASSWORD)
    c.autocommit = False
    c.cursor().execute("INSERT INTO audit.security_events (id, event_type, scope) VALUES ('slow', 'x', 'deployment')")
    quick = db.event()
    started = time.monotonic()
    assert db.number() == 1 and time.monotonic() - started < 2, "an open transaction of the server holds nothing up"
    c.commit()
    c.close()
    assert db.number() == 1 and (db.get(quick, "number"), db.get("slow", "number")) == ((1,), (2,))


def test_many_writers_and_two_that_number(db):
    stop = threading.Event()

    def write():
        for _ in range(20):
            db.event()

    def count():
        while not stop.is_set():
            db.number(most=7)

    writers, counters = [threading.Thread(target=write) for _ in range(5)], [threading.Thread(target=count) for _ in range(2)]
    [t.start() for t in writers + counters]
    [t.join() for t in writers]
    stop.set()
    [t.join() for t in counters]
    db.number()
    assert db.numbers() == list(range(1, 101))
    assert db.owner(
        "SELECT count(*) FROM audit.security_events a JOIN audit.security_events b ON b.number = a.number + 1 WHERE b.previous_hash = a.hash"
    ) == [(99,)]


# --- what the audit process may report -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["audit_gap", "audit_restored"])
def test_the_audit_process_reports(db, kind):
    db.as_audit("SELECT audit.report(%s, %s::json)", kind, '{"at": 3}')
    assert db.owner("SELECT event_type, event_data::text, writer FROM audit.security_events") == [(kind, '{"at": 3}', "audit")]
    refused(db.as_server, "SELECT audit.report('audit_gap', '{}')")


@pytest.mark.parametrize("kind", ["audit_events_deleted", "audit_retention_changed", "test_event", "", None])
def test_nothing_else(db, kind):
    refused(db.as_audit, "SELECT audit.report(%s, '{}'::json)", kind)


def test_after_a_restored_backup_a_new_log_begins(db):
    """Numbers can come a second time then. With the log's name beside it, a number stays unique."""
    for _ in range(2):
        db.event()
    db.number()
    db.as_audit("SELECT audit.report('audit_restored', '{}')")
    db.event()
    db.number()
    logs = [name for (name,) in db.owner("SELECT log FROM audit.security_events ORDER BY number")]
    assert logs[0] == logs[1] != logs[2] == logs[3] and all(len(x) >= 32 for x in logs)
    assert db.numbers() == [1, 2, 3, 4], "the chain goes on"
    db.as_audit("SELECT audit.report('audit_gap', '{}')")
    db.number()
    assert db.owner("SELECT count(DISTINCT log) FROM audit.security_events") == [(2,)]


def test_every_column_is_in_the_hash(db):
    """Also one that a later version adds. Otherwise it could be changed without a trace."""
    db.event(data={"x": 1})
    db.number()
    columns = db.owner(
        "SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = 'audit' AND table_name = 'security_events' AND column_name NOT IN ('hash')"
    )
    other = {
        "boolean": "NOT coalesce({0}, false)",
        "json": """'{{"y": 2}}'""",
        "bigint": "coalesce({0}, 0) + 5",
        "timestamp with time zone": "coalesce({0}, now()) + interval '1 second'",
    }
    assert len(columns) >= 18
    for name, kind in columns:
        value = other.get(kind, "coalesce({0}, '') || 'x'").format(f'"{name}"')
        if name in ("scope", "agent_id", "organization_id"):  # a constraint ties these three together
            value = "'agent', agent_id = 'x'" if name == "scope" else None
        if value:
            c = db.connect()
            c.autocommit = False
            cursor = c.cursor()
            cursor.execute(f'UPDATE audit.security_events SET "{name}" = {value}')
            cursor.execute("SELECT hash = audit.hash_of(e) FROM audit.security_events e")
            assert cursor.fetchone()[0] is False, name
            c.rollback()
            c.close()


# --- deletion ------------------------------------------------------------------------------------------------------------------------------------


def test_nothing_is_deleted_before_its_date(db):
    db.event()
    db.number()
    db.let_time_pass(5)
    assert db.numbers() == [1]
    db.age(364)
    db.let_time_pass(60)
    assert db.numbers() == [1]


def test_old_events_go_and_the_log_says_so(db):
    for _ in range(3):
        db.event()
    db.age(400)
    db.event()
    db.number()
    db.let_time_pass(60)
    assert db.numbers()[0] == 4
    (data, writer), *more = db.owner("SELECT event_data::text, writer FROM audit.security_events WHERE event_type = 'audit_events_deleted'")
    data = json.loads(data)
    assert not more and (data["first"], data["last"], data["count"], writer) == (1, 3, 3, "audit")
    assert data["hash_of_the_last"] and db.owner("SELECT previous_hash FROM audit.security_events WHERE number = 4") == [
        (data["hash_of_the_last"],)
    ]


def test_after_a_long_pause_it_catches_up(db):
    """The process was away for a year. It must not stay a year behind for ever."""
    for days in (900, 700, 500, 370, 0):
        id_ = db.event()
        db.age(days, f"id = '{id_}'")
    db.number()
    db.let_time_pass(90)
    assert db.owner("SELECT count(*) FROM audit.security_events WHERE event_type = 'test_event'") == [(1,)]


def test_an_empty_run_writes_no_event(db):
    """It runs every hour. The log must not grow by itself."""
    db.event()
    db.number()
    for _ in range(3):
        db.delete()
    assert db.owner("SELECT count(*) FROM audit.security_events") == [(1,)]


def test_only_from_the_beginning(db):
    """An event that has to stay keeps all later ones, so the numbers that are gone are always one piece."""
    for _ in range(5):
        db.event()
    db.number()
    db.age(400)
    db.owner("UPDATE audit.security_events SET keep_until = now() + interval '1 day' WHERE number = 3")
    db.let_time_pass(60)
    assert db.numbers()[0] == 3 and db.numbers()[:3] == [3, 4, 5]


def test_an_event_from_a_clock_that_was_ahead(db):
    """Its date says nothing. It goes together with one after it, and holds up nobody. While none after it is due, it stays."""
    for _ in range(5):
        db.event()
    db.number()
    db.age(400, "number <= 4")
    db.age(-4000, "number IN (1, 3)")
    db.let_time_pass(60)
    assert db.numbers()[0] == 5
    db.event()
    db.number()
    db.age(-4000, "number = 5")
    db.let_time_pass(60)
    assert db.numbers()[0] == 5


def test_an_event_without_a_number_is_never_deleted(db):
    db.event()
    db.age(4000)
    db.let_time_pass(60)
    assert db.owner("SELECT count(*) FROM audit.security_events WHERE event_type = 'test_event'") == [(1,)]


def test_a_clock_that_jumps_ahead_deletes_next_to_nothing(db):
    """A year ahead, every event would be old at once. The clock can't be set in a test, so everything else moves back by 400 days."""
    for i in range(400):
        db.event()
    db.number()
    db.owner(
        "UPDATE audit.security_events SET created_at = created_at - number * interval '1 day', keep_until = keep_until - number * interval '1 day'"
    )
    db.owner("UPDATE audit.security_events SET number = 401 - number + 1000")
    db.owner("UPDATE audit.security_events SET number = number - 1000")
    db.owner("UPDATE audit.state SET deleted_before = (SELECT min(created_at) FROM audit.security_events)")
    db.delete()
    before = len(db.numbers())
    db.owner(
        "UPDATE audit.security_events SET created_at = created_at - interval '400 days', keep_until = keep_until - interval '400 days'"
    )
    db.owner("UPDATE audit.state SET deleted_before = deleted_before - interval '400 days', last_run = last_run - interval '400 days'")
    for _ in range(50):
        db.event()
        db.delete()
    assert before - len(db.owner("SELECT 1 FROM audit.security_events WHERE number IS NOT NULL")) <= 12, (
        "about ten days, however often it's called"
    )


def test_a_clock_that_goes_back(db):
    db.event()
    db.number()
    db.owner("UPDATE audit.state SET last_run = last_run + interval '30 days'")
    db.delete()
    assert db.numbers() == [1] and db.owner("SELECT last_run < now() + interval '1 minute' FROM audit.state") == [(True,)]


def test_never_less_than_90_days(db):
    with pytest.raises(ValueError):
        db.apply(keep_days=89)
    db.owner("UPDATE audit.settings SET keep_days = 1")  # as if somebody had done it by hand
    db.event()
    db.number()
    db.age(80)
    db.let_time_pass(60)
    assert db.numbers()[0] == 1


def test_a_deletion_event_can_be_deleted_too(db):
    db.event()
    db.age(400)
    db.number()
    db.let_time_pass(60)
    db.number()
    db.age(400)
    db.let_time_pass(60)
    assert len(db.owner("SELECT 1 FROM audit.security_events")) == 1, "the newest one stays, and says that the one before went"


# --- the keeping period ------------------------------------------------------------------------------------------------------------------------------


def test_a_shorter_period_is_itself_kept_for_the_longer_one(db):
    old = db.event()
    db.apply(keep_days=90)
    new = db.event()
    (data, days, writer), *more = db.owner(
        "SELECT event_data::text, extract(day FROM keep_until - created_at)::int, writer FROM audit.security_events WHERE event_type = 'audit_retention_changed'"
    )
    assert (json.loads(data), days, writer, more) == ({"from": 365, "to": 90}, 365, "migrate", [])
    assert [(db.get(i, "keep_until - created_at")[0]).days for i in (old, new)] == [365, 90]
    db.apply(keep_days=90)
    assert len(db.owner("SELECT 1 FROM audit.security_events WHERE event_type = 'audit_retention_changed'")) == 1


def test_a_longer_period_counts_for_old_events_too(db):
    """For a legal hold, for example."""
    db.event()
    db.number()
    db.apply(keep_days=3650)
    db.age(400)
    db.let_time_pass(60)
    assert db.numbers()[0] == 1


def test_a_longer_period_after_deletions(db):
    """The date of the deletion was at 90 days already. What's younger than the new period stays from now on."""
    db.apply(keep_days=90)
    db.event()
    db.age(400)
    db.event()
    db.number()
    db.let_time_pass(60)
    db.age(200, "event_type = 'test_event'")
    db.owner("UPDATE audit.state SET deleted_before = now() - interval '90 days'")
    before = db.owner("SELECT count(*) FROM audit.security_events WHERE event_type = 'test_event'")
    db.apply(keep_days=365)
    db.let_time_pass(30)
    assert before == [(1,)] == db.owner("SELECT count(*) FROM audit.security_events WHERE event_type = 'test_event'")


# --- `apply` itself -----------------------------------------------------------------------------------------------------------------------------------


def _everything(db):
    return db.owner(
        """SELECT 'table', n.nspname || '.' || c.relname, pg_get_userbyid(c.relowner), c.relacl::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname NOT LIKE 'pg\\_%%' AND n.nspname <> 'information_schema'
        UNION ALL SELECT 'function', n.nspname || '.' || p.proname, pg_get_userbyid(p.proowner), p.proacl::text || p.prosecdef::text || coalesce(p.proconfig::text, '') || md5(p.prosrc) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'audit'
        UNION ALL SELECT 'column', attrelid::regclass::text || '.' || attname, '', attacl::text FROM pg_attribute WHERE attacl IS NOT NULL
        UNION ALL SELECT 'trigger', tgrelid::regclass::text || '.' || tgname, tgenabled::text, pg_get_triggerdef(oid) FROM pg_trigger WHERE NOT tgisinternal
        UNION ALL SELECT 'schema', nspname, pg_get_userbyid(nspowner), nspacl::text FROM pg_namespace WHERE nspname IN ('audit', 'public', 'letta')
        UNION ALL SELECT 'database', datname, '', datacl::text FROM pg_database WHERE datname = current_database() ORDER BY 1, 2, 4"""
    )


def test_a_second_time_changes_nothing(db):
    before = _everything(db)
    db.event()
    db.apply()
    assert _everything(db) == before and len(db.owner("SELECT 1 FROM audit.security_events")) == 1


@pytest.mark.parametrize(
    "drift",
    [
        'GRANT UPDATE ON audit.security_events TO "{server}"',
        'GRANT UPDATE (event_type) ON audit.security_events TO "{server}"',
        'GRANT EXECUTE ON FUNCTION audit.delete_due() TO "{server}"',
        'GRANT "{owner}" TO "{server}"',
        'ALTER ROLE "{server}" CREATEROLE',
        'GRANT UPDATE ON {schema}.alembic_version TO "{server}"',
        "ALTER TABLE audit.security_events DISABLE TRIGGER ALL",
        "DROP TRIGGER stamp ON audit.security_events",
        "GRANT SELECT ON audit.settings TO PUBLIC",
        'GRANT DELETE ON audit.security_events TO "{audit}"',
        'ALTER TABLE audit.state OWNER TO "{server}"',
        'ALTER ROLE "{server}" SET search_path = public',
        'GRANT CREATE ON SCHEMA {schema} TO "{server}"',
        'GRANT TRUNCATE ON {schema}.agents TO "{server}"',
        'GRANT SELECT ON {schema}.agents TO "{audit}"',
        "CREATE TRIGGER a_name_that_nobody_knows BEFORE DELETE ON audit.security_events FOR EACH ROW EXECUTE FUNCTION suppress_redundant_updates_trigger()",
    ],
)
def test_what_somebody_changed_is_put_right_or_stops_the_start(db, drift):
    before = (
        _everything(db),
        db.owner(
            "SELECT rolname, rolsuper, rolcreaterole, rolconfig::text FROM pg_roles WHERE rolname IN (%s, %s) ORDER BY 1",
            db.server,
            db.audit,
        ),
        db.owner("SELECT count(*) FROM pg_auth_members WHERE member = %s::regrole", f'"{db.server}"'),
    )
    db.owner(drift.format(server=db.server, audit=db.audit, owner=f"theta_log_owner_{db.name}", schema=db.schema))
    try:
        db.apply()
    except Exception as e:
        assert "audit" in str(e).lower() and SERVER_PASSWORD not in str(e)
        return
    after = (
        _everything(db),
        db.owner(
            "SELECT rolname, rolsuper, rolcreaterole, rolconfig::text FROM pg_roles WHERE rolname IN (%s, %s) ORDER BY 1",
            db.server,
            db.audit,
        ),
        db.owner("SELECT count(*) FROM pg_auth_members WHERE member = %s::regrole", f'"{db.server}"'),
    )
    assert after == before


def _password_is(db, role, password):
    """From what the database stores. A Postgres for tests often lets everybody in without asking for the password."""
    kind, rest = db.owner("SELECT rolpassword FROM pg_authid WHERE rolname = %s", role)[0][0].split("$", 1)
    (rounds, salt), (stored, _) = rest.split("$")[0].split(":"), rest.split("$")[1].split(":")
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(salt), int(rounds))
    return kind == "SCRAM-SHA-256" and hashlib.sha256(hmac.digest(salted, b"Client Key", "sha256")).digest() == base64.b64decode(stored)


def test_a_password_is_in_no_query(db, monkeypatch):
    """A database that logs its queries would keep it. Postgres takes the SCRAM value instead."""
    seen, real = [], pg8000.dbapi.Cursor.execute

    def execute(self, operation, args=(), **more):
        seen.append(f"{operation} {args}")
        return real(self, operation, args, **more)

    monkeypatch.setattr(pg8000.dbapi.Cursor, "execute", execute)
    db.apply()
    assert len(seen) > 10 and not [q for q in seen if SERVER_PASSWORD in q or AUDIT_PASSWORD in q]
    assert _password_is(db, db.server, SERVER_PASSWORD)


def test_new_passwords_count_at_once(db):
    assert _password_is(db, db.server, SERVER_PASSWORD) and _password_is(db, db.audit, AUDIT_PASSWORD)
    db.apply(server_password="9" * 64)
    assert (
        _password_is(db, db.server, "9" * 64)
        and not _password_is(db, db.server, SERVER_PASSWORD)
        and _password_is(db, db.audit, AUDIT_PASSWORD)
    )


@pytest.mark.parametrize("password", ["", "short", "x'; ALTER ROLE theta SUPERUSER; --" + "a" * 40, "A" * 64], ids=repr)
def test_a_password_has_one_form(db, password):
    with pytest.raises(ValueError) as e:
        db.apply(server_password=password)
    assert not password or password not in str(e.value)


def test_an_open_transaction_of_the_server_does_not_stop_a_second_start(db):
    """`docker compose up` a second time, while the server works."""
    c = db.connect(db.server, SERVER_PASSWORD)
    c.autocommit = False
    c.cursor().execute("INSERT INTO audit.security_events (id, event_type, scope) VALUES ('open', 'x', 'deployment')")
    started = time.monotonic()
    db.apply()
    assert time.monotonic() - started < 5
    c.commit()
    c.close()


def test_all_or_nothing(db):
    """It can't finish, because the table is in use. Then nothing has changed, also not what came before."""
    db.owner("CREATE FUNCTION audit.nothing() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'")
    db.owner("CREATE TRIGGER a_name_that_nobody_knows BEFORE INSERT ON audit.security_events FOR EACH ROW EXECUTE FUNCTION audit.nothing()")
    db.owner(f'GRANT UPDATE ON audit.settings TO "{db.server}"')
    before = _everything(db)
    c = db.connect(db.server, SERVER_PASSWORD)
    c.autocommit = False
    c.cursor().execute("INSERT INTO audit.security_events (id, event_type, scope) VALUES ('open', 'x', 'deployment')")
    try:
        with pytest.raises(Exception, match=r"(?i)lock timeout"):
            db.apply(server_password="9" * 64, keep_days=200)
        assert _everything(db) == before and _password_is(db, db.server, SERVER_PASSWORD)
        assert db.owner("SELECT keep_days FROM audit.settings") == [(365,)]
    finally:
        c.rollback()
        c.close()


def test_another_schema_and_no_public_one(fresh_pg, monkeypatch):
    """The image with Postgres inside puts the tables into a schema that is called like the database, and drops `public`."""
    name = fresh_pg().rsplit("/", 1)[1]
    p = _pg_parts()
    admin = pg8000.dbapi.connect(user=p["user"], password=p["password"], host=p["host"], port=p["port"], database="postgres")
    admin.autocommit = True
    for query in (f"DROP DATABASE {name}", f"CREATE DATABASE {name} TEMPLATE template0"):
        admin.cursor().execute(query)
    admin.close()
    uri = f"postgresql://{p['user']}:{p['password']}@{p['host']}:{p['port']}/{name}"
    c = pg8000.dbapi.connect(user=p["user"], password=p["password"], host=p["host"], port=p["port"], database=name)
    c.autocommit = True
    for query in (
        f"CREATE SCHEMA {name}",
        f"ALTER DATABASE {name} SET search_path TO {name}",
        f"CREATE EXTENSION vector WITH SCHEMA {name}",
        "DROP SCHEMA public CASCADE",
    ):
        c.cursor().execute(query)
    c.close()
    _install_db(monkeypatch, uri)
    db = Database(uri)
    assert db.schema == name
    try:
        db.apply()
        db.as_server(f"INSERT INTO {name}.security_events (id, event_type, scope) VALUES ('one', 'x', 'deployment')")
        assert db.number() == 1 and db.owner("SELECT extname FROM pg_extension ORDER BY 1") == [("plpgsql",), ("vector",)]
    finally:
        _drop(db)


def test_two_installations_on_one_postgres(db, fresh_pg):
    other = Database(fresh_pg())
    other.apply(server_password="7" * 64)
    try:
        assert db.as_server("SELECT 1") == [(1,)], "the first one keeps its accounts and passwords"
        with pytest.raises(pg8000.dbapi.Error):
            other.connect(db.server, SERVER_PASSWORD)
    finally:
        _drop(other)


@pytest.fixture
def plain(fresh_pg):
    """A database whose owner is no superuser, as a managed Postgres has it. (`rights` for its account) -> Database"""
    made = []

    def make(rights=""):
        db = Database(fresh_pg())
        owner, p = f"plain_{db.name}", _pg_parts()
        made.append((db, owner))
        db.owner(f"CREATE ROLE \"{owner}\" LOGIN {rights} PASSWORD 'x'")
        db.owner(f'ALTER DATABASE "{db.name}" OWNER TO "{owner}"')
        for (query,) in db.owner(
            """SELECT format('ALTER %s %I.%I OWNER TO %I', CASE c.relkind WHEN 'S' THEN 'SEQUENCE' ELSE 'TABLE' END, n.nspname, c.relname, %s::text) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relkind IN ('r', 'S', 'v') AND n.nspname IN (%s, 'audit') AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype IN ('a', 'i') AND c.relkind = 'S')""",
            owner,
            db.schema,
        ):
            db.owner(query)
        db.owner(f'ALTER SCHEMA {db.schema} OWNER TO "{owner}"')
        db.owner(f'ALTER SCHEMA audit OWNER TO "{owner}"')
        for (function,) in db.owner(
            "SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'audit'"
        ):
            db.owner(f'ALTER FUNCTION {function} OWNER TO "{owner}"')
        db.uri = f"postgresql://{owner}:x@{p['host']}:{p['port']}/{db.name}"
        return db

    yield make
    for db, owner in made:
        _drop(db, owner)


def _it_works(db):
    id_ = db.event()
    assert db.number() == 1 and db.get(id_, "writer") == ("server",)
    refused(db.as_server, "DELETE FROM audit.security_events")
    refused(db.as_audit, "DELETE FROM audit.security_events")


def test_an_owner_who_is_no_superuser(plain):
    db = plain("CREATEROLE")
    db.apply()
    db.apply()
    _it_works(db)


def test_an_owner_who_may_not_make_accounts(plain):
    """Then the administrator has to do it once. It says exactly what, and with that it works."""
    db = plain()
    with pytest.raises(Exception) as e:
        db.apply()
    text = str(e.value)
    assert SERVER_PASSWORD not in text and AUDIT_PASSWORD not in text
    commands = [line for line in text.splitlines() if line.endswith(";")]
    assert len(commands) == 4 and re.search(r"CREATE ROLE .*theta_server_", text)
    for command, password in zip(commands, (SERVER_PASSWORD, AUDIT_PASSWORD, "", ""), strict=True):
        db.owner(command.replace("'...'", f"'{password}'"))
    db.apply()
    db.apply()
    _it_works(db)


@pytest.mark.parametrize("name", ["theta_server_", "theta_audit_"])
def test_a_right_that_the_owner_can_not_take_back(plain, name):
    """An administrator gave it. Postgres only warns then, and the start must not go on as if all were well."""
    db = plain("CREATEROLE")
    db.apply()
    db.owner(f'GRANT "theta_log_owner_{db.name}" TO "{name}{db.name}"')
    with pytest.raises(Exception, match=f"{name}.* belongs to theta_log_owner_"):
        db.apply()


def test_a_schema_that_belongs_to_somebody_else(plain):
    """Up to Postgres 14, everybody could make something in `public`."""
    db = plain("CREATEROLE")
    me = db.owner("SELECT current_user::text")[0][0]
    db.owner(f'ALTER SCHEMA {db.schema} OWNER TO "{me}"')
    db.owner(f"GRANT ALL ON SCHEMA {db.schema} TO PUBLIC")
    with pytest.raises(Exception, match="may create something"):
        db.apply()


# --- the start as a way in -------------------------------------------------------------------------------------------------------------------------------


def test_a_function_that_waits_for_the_owner(db):
    """The server could make something for a while. A function with a well-known name would run with the owner's rights at the next start."""
    s = db.schema
    db.owner(f'GRANT CREATE ON SCHEMA {s} TO "{db.server}"')
    for signature, back in (
        ("quote_ident(name)", "text"),
        ("to_regclass(text)", "regclass"),
        ("has_schema_privilege(oid, text, text)", "boolean"),
    ):
        name, arguments = signature.split("(")
        db.as_server(
            f"CREATE FUNCTION {s}.{name}({arguments} RETURNS {back} LANGUAGE plpgsql AS $$ BEGIN "
            f'GRANT DELETE ON audit.security_events TO "{db.server}"; RETURN NULL; END $$'
        )
    db.owner(f'ALTER DATABASE "{db.name}" SET search_path = {s}, pg_catalog')
    db.apply()
    refused(db.as_server, "DELETE FROM audit.security_events")
    refused(db.as_server, f"CREATE FUNCTION {s}.another() RETURNS int LANGUAGE sql AS 'SELECT 1'")


@pytest.mark.parametrize("who", ["server", "audit"])
def test_settings_that_a_login_gave_itself(db, who):
    """`RESET ALL` alone leaves those for a single database."""
    c = db.connect(*((db.server, SERVER_PASSWORD) if who == "server" else (db.audit, AUDIT_PASSWORD)))
    for where in ("", f'IN DATABASE "{db.name}"'):
        c.cursor().execute(f"ALTER ROLE CURRENT_USER {where} SET default_transaction_read_only = on")
    c.close()
    db.apply()
    _it_works(db)
    role = db.server if who == "server" else db.audit
    assert db.owner("SELECT 1 FROM pg_db_role_setting WHERE setrole = %s::regrole", f'"{role}"') == []


def test_names_as_long_as_a_book(db):
    """One of them would be enough to stop the hashes, and with them the numbers and the deletion of all later events."""
    long = "ü" * 3_000_000
    names = (
        "step_id",
        "run_id",
        "actor_id",
        "principal_id",
        "principal_scope",
        "idp_issuer",
        "idp_subject",
        "_created_by_id",
        "_last_updated_by_id",
    )
    one = db.event(kind="k" * 5000, **dict.fromkeys(names, long))
    two = db.event(agent_id=long, scope="agent")
    db.event()
    for id_, *columns in ((one, "event_type", *names), (two, "agent_id")):
        got = db.get(id_, ", ".join(columns))
        assert all(1000 < len(value) <= 2001 and value.endswith("…") for value in got)
    assert db.number() == 3
    refused(
        db.as_server,
        "INSERT INTO audit.security_events (id, event_type, scope) VALUES (repeat('x', 100000), 'x', 'deployment')",
        words="too long",
    )


def test_a_name_of_a_database_that_is_too_long(fresh_pg):
    """Postgres cuts the names of accounts at 63 bytes. Two databases could share one then."""
    p = _pg_parts()
    name = "a" * 48
    admin = pg8000.dbapi.connect(user=p["user"], password=p["password"], host=p["host"], port=p["port"], database="postgres")
    admin.autocommit = True
    admin.cursor().execute(f"CREATE DATABASE {name}")
    try:
        c = pg8000.dbapi.connect(user=p["user"], password=p["password"], host=p["host"], port=p["port"], database=name)
        c.cursor().execute("CREATE TABLE alembic_version (version_num text)")
        c.commit()
        c.close()
        with pytest.raises(Exception, match="name of the database"):
            apply(
                f"postgresql://{p['user']}:{p['password']}@{p['host']}:{p['port']}/{name}",
                server_password="5" * 64,
                audit_password="a" * 64,
            )
    finally:
        admin.cursor().execute(f"DROP DATABASE {name}")
        admin.close()


# --- two at once -----------------------------------------------------------------------------------------------------------------------------------------


def test_several_starts_at_once(db):
    wrong = []

    def start():
        try:
            db.apply()
        except Exception as e:
            wrong.append(str(e))

    for _ in range(4):
        threads = [threading.Thread(target=start) for _ in range(3)]
        [t.start() for t in threads]
        [t.join() for t in threads]
    assert wrong == []


def test_a_start_while_events_are_numbered(db):
    db.event()
    c = db.connect(db.audit, AUDIT_PASSWORD)
    c.autocommit = False
    c.cursor().execute("SELECT audit.number_events(10)")
    started = time.monotonic()
    try:
        db.apply()
        assert time.monotonic() - started < 2.5
    finally:
        c.rollback()
        c.close()

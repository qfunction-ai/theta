"""A real server that signs in to Postgres with the account of the server, which can't change the audit log and can't change a table. Everything it did before still has to work."""

import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

import pytest

from tests.security.conftest import _pg_parts
from tests.security.test_audit_database import AUDIT_PASSWORD, SERVER_PASSWORD, Database, db  # noqa: F401

PASSWORD = "p" * 40


class Server:
    def __init__(self, database, tmp_path, user, password, **more):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        secret = tmp_path / "db"
        secret.write_text(password)
        p = _pg_parts()
        env = {
            "PATH": os.environ["PATH"],
            "PYTHONPATH": os.pathsep.join(x for x in sys.path if x),
            "HOME": str(tmp_path),
            "LETTA_DIR": str(tmp_path / "letta"),
            "LETTA_PG_HOST": p["host"],
            "LETTA_PG_PORT": str(p["port"]),
            "LETTA_PG_USER": user,
            "LETTA_PG_DB": database.name,
            "LETTA_PG_PASSWORD_FILE": str(secret),
            "LETTA_SERVER_PASSWORD": PASSWORD,
            "LETTA_ENCRYPTION_KEY": "e" * 64,
            "LETTA_ADMIN_DATA_PLANE": "allow",
            "NO_PROXY": "127.0.0.1",
            **more,
        }
        self.log = tmp_path / "server.log"
        self.p = subprocess.Popen(
            [sys.executable, "-m", "letta.main", "server", "--host", "127.0.0.1", "--port", str(self.port)],
            env=env,
            cwd=tmp_path,
            stdout=open(self.log, "ab"),
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
        )
        end = time.monotonic() + 150
        while time.monotonic() < end:
            assert self.p.poll() is None, self.log.read_text()[-4000:]
            try:
                if self.ask("GET", "/v1/health/")[0] == 200:
                    return
            except OSError:
                time.sleep(0.5)
        raise AssertionError("the server didn't start: " + self.log.read_text()[-4000:])

    def ask(self, method, path, body=None, password=PASSWORD):
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {password}"},
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as r:
                return r.status, json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def stop(self):
        self.p.terminate()
        try:
            self.p.wait(40)
        except subprocess.TimeoutExpired:
            self.p.kill()


@pytest.fixture
def server(db, tmp_path):  # noqa: F811
    made = Server(db, tmp_path, db.server, SERVER_PASSWORD)
    yield made
    made.stop()


def test_the_server_works_with_its_own_account(db, server):  # noqa: F811
    """One server for all of this, because a start takes long."""
    # an ordinary day
    code, block = server.ask("POST", "/v1/blocks/", {"label": "human", "value": "one"})
    assert code == 200, block
    assert server.ask("PATCH", f"/v1/blocks/{block['id']}", {"value": "two"})[0] == 200
    assert server.ask("GET", f"/v1/blocks/{block['id']}")[1]["value"] == "two"
    assert server.ask("DELETE", f"/v1/blocks/{block['id']}")[0] in (200, 204)
    code, tool = server.ask(
        "POST",
        "/v1/tools/",
        {"source_code": 'def add(a: int):\n    """Adds.\n\n    Args:\n        a (int): a number\n    """\n    return a\n'},
    )
    assert code == 200, tool

    # an event that the server writes by itself
    before = db.owner("SELECT count(*) FROM audit.security_events WHERE writer = 'server'")[0][0]
    code, made = server.ask("POST", "/v1/admin/apps", {"name": "an-app"})
    assert code in (200, 201), made
    rows = db.owner("SELECT event_type, writer, created_at, now() FROM audit.security_events ORDER BY created_at")
    assert len(rows) > before and all(abs((r[3] - r[2]).total_seconds()) < 600 for r in rows)
    assert {r[1] for r in rows} == {"server"}

    # and it can be read
    code, listed = server.ask("GET", "/v1/security/events?limit=50")
    events = listed if isinstance(listed, list) else listed.get("events") or listed.get("items")
    assert code == 200 and events
    assert server.ask("GET", f"/v1/security/events/{events[0]['id']}")[0] == 200

    # what the report on the state says
    db.number()
    code, posture = server.ask("GET", "/v1/admin/posture")
    assert (
        code == 200
        and posture["audit_log_protected"] is True
        and posture["audit_events_waiting"] == 0
        and posture["audit_write_failures"] == 0
    )
    db.event()
    db.age(1, "number IS NULL")
    assert server.ask("GET", "/v1/admin/posture")[1]["audit_events_waiting"] == 1, "the process that numbers them doesn't run"

    # nothing was refused on the way
    log = server.log.read_text().lower()
    assert "permission denied" not in log and "insufficientprivilege" not in log, [
        x for x in log.splitlines() if "denied" in x or "insufficient" in x
    ][:5]


def test_with_one_account_for_everything(db, tmp_path):  # noqa: F811
    """A server from source, or a customer's database with a single account. It works, and says that the log isn't protected."""
    p = _pg_parts()
    server = Server(db, tmp_path, p["user"], p["password"])
    try:
        assert server.ask("POST", "/v1/admin/apps", {"name": "an-app"})[0] in (200, 201)
        posture = server.ask("GET", "/v1/admin/posture")[1]
        assert posture["audit_log_protected"] is False and posture["audit_write_failures"] == 0
        assert db.owner("SELECT count(*) > 0 FROM audit.security_events") == [(True,)]
    finally:
        server.stop()


def test_after_the_migration_alone(fresh_pg, tmp_path):
    """`alembic upgrade head` without `theta migrate`, as a developer does it."""
    plain = Database(fresh_pg())
    p = _pg_parts()
    server = Server(plain, tmp_path, p["user"], p["password"])
    try:
        assert server.ask("POST", "/v1/admin/apps", {"name": "an-app"})[0] in (200, 201)
        assert server.ask("GET", "/v1/admin/posture")[1]["audit_write_failures"] == 0
        assert plain.owner("SELECT count(*) > 0 FROM audit.security_events WHERE keep_until > now() + interval '300 days'") == [(True,)]
    finally:
        server.stop()


@pytest.mark.parametrize("what", ["the retention job"])
def test_the_server_deletes_no_events_on_postgres(db, tmp_path, what):  # noqa: F811
    """That's the audit process' work. The old job would only fail each time, or, with one account for everything, delete without a trace."""
    db.event()
    db.age(4000)
    p = _pg_parts()
    program = "import asyncio\nfrom letta.jobs.provider_trace_retention import _run_retention as job\nasyncio.run(job(None))\n"
    secret = tmp_path / "db"
    secret.write_text(p["password"])
    env = {
        "PATH": os.environ["PATH"],
        "PYTHONPATH": os.pathsep.join(x for x in sys.path if x),
        "HOME": str(tmp_path),
        "LETTA_PG_HOST": p["host"],
        "LETTA_PG_PORT": str(p["port"]),
        "LETTA_PG_USER": p["user"],
        "LETTA_PG_DB": db.name,
        "LETTA_PG_PASSWORD_FILE": str(secret),
    }
    ran = subprocess.run([sys.executable, "-c", program], env=env, cwd=tmp_path, capture_output=True, text=True, timeout=120)
    assert ran.returncode == 0 and "failed" not in ran.stdout + ran.stderr, ran.stderr[-2000:]
    assert db.owner("SELECT count(*) FROM audit.security_events WHERE event_type = 'test_event'") == [(1,)]


def test_no_password_that_it_was_given_is_in_its_folder(db, tmp_path):  # noqa: F811
    """The folder goes into the backup of the data, and the keys and passwords into another one."""
    word, folder = "from-a-file-" + "q" * 30, tmp_path / "letta"
    (tmp_path / "admin").write_text(word)
    # an earlier version left the address in this file
    folder.mkdir()
    address = "".join(["postgresql", "://a:", SERVER_PASSWORD, "@b/c"])
    (folder / "config").write_text(f"[recall_storage]\ntype = postgres\nuri = {address}\n")
    given = {"LETTA_SERVER_PASSWORD": "", "LETTA_SERVER_PASSWORD_FILE": str(tmp_path / "admin")}
    server = Server(db, tmp_path, db.server, SERVER_PASSWORD, **given)
    try:
        assert server.ask("GET", "/v1/agents/", password=word)[0] == 200
    finally:
        server.stop()
    said = (tmp_path / "server.log").read_text()
    assert "generated password" not in said and word not in said
    for path in folder.rglob("*"):
        content = path.read_bytes() if path.is_file() else b""
        assert not [w for w in (word, SERVER_PASSWORD, "e" * 64) if w.encode() in content], path

"""The restore, tried with a real server process and with the commands of the instructions, and what happens when something breaks in the middle.

`letta.security.restore_wait.MINUTE` says how many seconds the server's own task waits between two minutes (60). The marker lies in the data folder itself, `LETTA_DIR/RESTORED`: that's where a volume's archive has it.
"""

import asyncio
import json
import logging
import os
import re
import socket
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from datetime import timedelta
from pathlib import Path

import pg8000.dbapi
import pytest

from tests.security.conftest import _pg_parts
from tests.security.test_restore_wait import (  # noqa: F401
    CODE,
    COUNTER_FILE,
    MARKER,
    App,
    _batch,
    no_calls_outside,
    on_postgres,
    run,
    waiting,
    world,
)

ROOT = Path(__file__).parents[2]
PASSWORD = "p" * 40
START = "import letta.security.restore_wait as r; r.MINUTE = 0.3; from letta.main import app; app()"


class Real:
    """A server as a customer has it: a process, a folder, Postgres."""

    def __init__(self, folder, uri):
        self.uri, self.name = uri, uri.rsplit("/", 1)[1]
        self.home, self.folder, self.p = folder, folder / "letta", None
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.env = {
            "PATH": os.environ["PATH"],
            "PYTHONPATH": os.pathsep.join(p for p in sys.path if p),
            "HOME": str(folder),
            "LETTA_DIR": str(self.folder),
            "LETTA_PG_URI": uri,
            "LETTA_SERVER_PASSWORD": PASSWORD,
            "LETTA_ENCRYPTION_KEY": "e" * 64,
            "NO_PROXY": "127.0.0.1",
            "LETTA_ADMIN_DATA_PLANE": "allow",
        }

    def start(self):
        self.p = subprocess.Popen(
            [sys.executable, "-c", START, "server", "--host", "127.0.0.1", "--port", str(self.port)],
            env=self.env,
            cwd=self.home,
            stdout=open(self.home / "log", "ab"),
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
        )
        end = time.monotonic() + 120
        while time.monotonic() < end:
            assert self.p.poll() is None, "the server ended: " + self.log()[-3000:]
            try:
                if self.ask("/v1/health/")[0] == 200:
                    return self
            except OSError:
                time.sleep(0.3)
        raise AssertionError("the server doesn't answer: " + self.log()[-3000:])

    def stop(self):
        if self.p and self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(30)
            except subprocess.TimeoutExpired:
                self.p.kill()

    def log(self):
        return (self.home / "log").read_text()

    def ask(self, path, body=None, token=PASSWORD):
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=None if body is None else json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as r:
                return r.status, json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def command(self, *arguments):
        return subprocess.run(
            [sys.executable, "-m", "letta.main", "deployment", *arguments],
            env=self.env,
            cwd=self.home,
            capture_output=True,
            text=True,
            timeout=120,
            stdin=subprocess.DEVNULL,
        )

    def sql(self, query, *values, database=None):
        p = _pg_parts()
        c = pg8000.dbapi.connect(user=p["user"], password=p["password"], host=p["host"], port=p["port"], database=database or self.name)
        c.autocommit = True
        cursor = c.cursor()
        cursor.execute(query, values)
        rows = [tuple(x) for x in cursor.fetchall()] if cursor.description else []
        c.close()
        return rows

    def copy_database(self, source, target):
        """As `pg_dump` and `pg_restore` would. The server is stopped."""
        for name in (source, target):
            self.sql("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s", name, database="postgres")
        self.sql(f"DROP DATABASE IF EXISTS {target}", database="postgres")
        self.sql(f"CREATE DATABASE {target} TEMPLATE {source}", database="postgres")

    def count(self):
        try:
            return json.loads((self.folder / COUNTER_FILE).read_text())["counter"]
        except (OSError, ValueError, KeyError):
            return 0

    def until(self, what, seconds=40):
        end = time.monotonic() + seconds
        while time.monotonic() < end and not what():
            time.sleep(0.2)
        assert what(), self.log()[-3000:]


@pytest.fixture
def real(fresh_pg, tmp_path, request):
    made = Real(tmp_path, fresh_pg())
    made.env.update(getattr(request, "param", {}))
    if made.env.get("LETTA_DISABLE_SQLALCHEMY_POOLING") == "false":
        made.env["LETTA_PG_URI"] += "?sslmode=disable"  # with a pool, the server asks for TLS, and a Postgres for tests has none
    yield made
    made.stop()
    made.sql(f"DROP DATABASE IF EXISTS {made.name}_backup", database="postgres")


def _app(real):
    code, made = real.ask("/v1/admin/apps", {"name": "billing"})
    assert code == 200, made
    made = made.get("app", made)
    credential = real.ask(f"/v1/admin/apps/{made['id']}/credentials", {})[1]
    token = next(v for v in credential.values() if isinstance(v, str) and v.startswith("llapp_"))
    return made["id"], credential, token


@pytest.mark.parametrize("real", [{}, {"LETTA_DISABLE_SQLALCHEMY_POOLING": "false"}], ids=["as it is", "with a pool"], indirect=True)
def test_the_whole_story_with_a_real_server(real):
    real.start()
    app_id, credential, token = _app(real)
    id_ = credential.get("id") or credential.get("credential_id")
    assert real.ask("/v1/models/", token=token)[0] == 200
    real.until(lambda: real.count() >= 3)  # the task of its own runs, with the batch scheduler off
    real.stop()

    # the backup, with the marker; then somebody revokes the credential, and then the disk dies
    backup = real.home / "backup.tar"
    with tarfile.open(backup, "w") as t:
        t.add(real.folder, ".")
    real.copy_database(real.name, f"{real.name}_backup")
    real.start()
    assert real.ask(f"/v1/admin/apps/{app_id}/credentials/{id_}/revoke", {})[0] == 200 and real.ask("/v1/models/", token=token)[0] == 401
    real.stop()
    real.folder.rename(real.home / "lost")
    with tarfile.open(backup) as t:
        t.extractall(real.folder, filter="data")
    real.copy_database(f"{real.name}_backup", real.name)
    (real.folder / MARKER).write_text("2027-01-04T09:00:00Z 7f3a\n")

    real.start()
    code, text = real.ask("/v1/models/", token=token)
    assert code == 403 and CODE in text and not (real.folder / MARKER).exists()
    assert real.ask("/v1/admin/posture")[1]["restore"]["waiting"]["reason"] == "marker"
    listed = real.command("confirm-credentials")
    assert listed.returncode == 0 and id_ in listed.stdout and token not in listed.stdout
    assert real.command("confirm-credentials", "--keep-all").returncode == 2, "nobody sits at a terminal here"
    name = re.search(r"^List (\w+):$", listed.stdout, re.M)[1]
    assert real.command("confirm-credentials", "--revoke", id_).returncode == 2, "it has to say which list it means"
    done = real.command("confirm-credentials", "--revoke", id_, "--list", name)
    assert done.returncode == 0, done.stdout + done.stderr
    assert real.ask("/v1/models/", token=token)[0] == 401 and real.ask("/v1/admin/posture")[1]["restore"]["waiting"] is None


def test_a_running_server_remembers_without_the_file(real):
    """Its folder can't be written, so only its own memory knows how far the counter was."""
    real.start()
    _, _, token = _app(real)
    before = real.sql("SELECT key, value FROM deployment_state")
    (real.folder / COUNTER_FILE).unlink(missing_ok=True)
    (real.folder / COUNTER_FILE).mkdir()
    time.sleep(6)
    for key, value in before:  # the database goes back while the server runs, as after a restore by the hosting company
        real.sql("UPDATE deployment_state SET value = %s WHERE key = %s", value, key)
    real.until(lambda: real.ask("/v1/models/", token=token)[0] == 403)
    assert real.ask("/v1/admin/posture")[1]["restore"]["waiting"]["reason"] == "database_went_back"


# --- the marker, when something is wrong with it --------------------------------------------------------------------------------------


def test_a_marker_that_can_not_be_deleted(world, monkeypatch):  # noqa: F811
    """It starts the wait all the same, and only once."""
    app = App()
    world.start().runs(1).stops(minutes=5)
    (world.data / MARKER).write_text("one")

    def refuse(*a, **k):
        raise PermissionError

    monkeypatch.setattr(Path, "unlink", refuse)
    monkeypatch.setattr(os, "remove", refuse)
    monkeypatch.setattr(os, "unlink", refuse)
    world.start()
    assert world.wait() and not world.is_let_in(app)
    assert world.command("confirm-credentials", "--keep", app.credential).exit_code == 0
    world.stops(minutes=5).start()
    assert world.wait() is None and world.is_let_in(app)


@pytest.mark.parametrize("content", [b"\xff\xfe\x00abc", b"x" * 100_000], ids=["no text", "large"])
def test_a_marker_with_anything_in_it(world, content):  # noqa: F811
    app = App()
    world.start().runs(1).stops(minutes=5)
    (world.data / MARKER).write_bytes(content)
    world.start()
    assert world.wait()["reason"] == "marker" and not world.is_let_in(app)


def test_a_marker_that_can_not_be_read(world, monkeypatch):  # noqa: F811
    """Something called RESTORED is there. That's enough to wait, or not to start. It never counts as nothing."""
    app = App()
    world.start().runs(1).stops(minutes=5)
    (world.data / MARKER).mkdir()
    world.start()
    assert world.wait() and not world.is_let_in(app)
    assert world.command("confirm-credentials", "--keep", app.credential).exit_code == 0
    world.stops(minutes=1).start()
    assert world.wait() is None, "it stays there, and that's no reason to wait after every start"


def test_a_start_that_breaks_in_the_middle(world, monkeypatch):  # noqa: F811
    """The process dies, or the database fails, after the wait began and before everything is written. The next start must still know about the restore."""
    from letta.security.audit import AuditLogger

    app = App()
    world.start().runs(1).stops(minutes=5)
    (world.data / MARKER).write_text("one")
    real_log = AuditLogger.log

    async def broken(self, *a, **k):
        raise RuntimeError("no space")

    monkeypatch.setattr(AuditLogger, "log", broken)
    with pytest.raises(Exception, match="no space"):
        world.start()
    assert (world.data / MARKER).exists() and world.wait() is None, "all or nothing"
    monkeypatch.setattr(AuditLogger, "log", real_log)
    world.start()
    assert world.wait() and not world.is_let_in(app) and len(world.events("restore_wait_started")) == 1


# --- if in doubt, nobody gets in ----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["", "{", "[]", "null", "{}"])
def test_a_wait_that_can_not_be_read_is_a_wait(waiting, value):  # noqa: F811
    w, app = waiting, waiting.good
    w.write("UPDATE deployment_state SET value = :v WHERE key = 'restore_wait'", v=value)
    assert not w.is_let_in(app)


def test_running_work_ends_if_nobody_knows(waiting, monkeypatch):  # noqa: F811
    import letta.security.restore_wait as r
    from letta.jobs.llm_batch_job_polling import poll_running_llm_batches
    from letta.security.principal_resume import principal_allowed

    app = waiting.good

    async def broken():
        raise RuntimeError("the database doesn't answer")

    monkeypatch.setattr(r, "current_wait", broken)
    try:
        allowed = run(principal_allowed(f"app:{app.id}", app.organization))
    except RuntimeError:
        allowed = False
    assert not allowed
    try:
        assert run(poll_running_llm_batches(None)) == []  # with no server, any further step would fail
    except RuntimeError:
        pass


# --- the command ----------------------------------------------------------------------------------------------------------------------


def test_keep_all_shows_what_it_keeps(waiting, monkeypatch):  # noqa: F811
    """`yes` to a list that nobody has seen is worth nothing."""
    import letta.security.restore_wait as r

    w, app = waiting, waiting.good
    printed = []
    monkeypatch.setattr("builtins.print", lambda *a, **k: printed.append(" ".join(map(str, a))))
    import typer

    monkeypatch.setattr(typer, "echo", lambda *a, **k: printed.append(" ".join(map(str, a))))
    monkeypatch.setattr(r, "is_a_terminal", lambda: True)
    before = []

    def ask(question):
        before.extend(printed)
        return "yes"

    monkeypatch.setattr(r, "ask", ask)
    assert w.command("confirm-credentials", "--keep-all").exit_code == 0
    assert app.credential in "\n".join(before)


def test_the_list_says_enough_to_decide(waiting):  # noqa: F811
    """The organization of the app, when the credential was made, and when it was last used."""
    w, app = waiting, waiting.good
    w.write(
        "UPDATE app_credentials SET created_at = '2026-03-04 05:06:07', last_used_at = '2026-08-09 10:11:12' WHERE id = :i",
        i=app.credential,
    )
    text = w.command("confirm-credentials").output
    assert app.organization in text and "2026-03-04" in text and "2026-08-09" in text


def test_a_wait_with_nothing_to_name(waiting):  # noqa: F811
    """The admin has revoked the last credential while it waited. The wait must still be able to end."""
    w = waiting
    for (id_,) in w.rows("SELECT id FROM app_credentials WHERE revoked_at IS NULL"):
        from letta.orm.app_security_managers import AppCredentialManager

        run(AppCredentialManager().revoke(id_))
    assert w.command("confirm-credentials").exit_code == 0
    if w.wait():
        import letta.security.restore_wait as r

        r_terminal, r_ask = r.is_a_terminal, r.ask
        r.is_a_terminal, r.ask = lambda: True, lambda q: "yes"
        try:
            assert w.command("confirm-credentials", "--keep-all").exit_code == 0
        finally:
            r.is_a_terminal, r.ask = r_terminal, r_ask
    assert w.wait() is None


def _asked_in_between(monkeypatch, work):
    """Runs `work` in the middle of the next request, between two looks at the database."""
    import threading

    from letta.orm.app_security_managers import AppOrganizationManager

    real, once = AppOrganizationManager.list_for_app, []

    async def slow(self, *a, **k):
        if not once:
            once.append(1)
            other = threading.Thread(target=work)
            other.start()
            await asyncio.to_thread(other.join)
        return await real(self, *a, **k)

    monkeypatch.setattr(AppOrganizationManager, "list_for_app", slow)


def test_no_request_slips_through_while_somebody_confirms(waiting, monkeypatch):  # noqa: F811
    """The credential was still good when the request came, and nobody waits any more when it's looked at again."""
    w, done = waiting, []
    _asked_in_between(
        monkeypatch,
        lambda: done.append(w.command("confirm-credentials", "--keep", w.good.credential, "--revoke", w.bad.credential).exit_code),
    )
    first = w.ask(w.bad.token, "/v1/models/").status_code
    assert done == [0] and first in (401, 403) and w.ask(w.bad.token, "/v1/models/").status_code == 401


def test_an_old_list_ends_no_newer_wait(waiting):  # noqa: F811
    w = waiting
    listed = w.command("confirm-credentials").output
    name = re.search(r"^List (\w+):$", listed, re.M)[1]
    assert w.command("mark-restored").exit_code == 0
    done = w.command("confirm-credentials", "--keep", w.good.credential, "--keep", w.bad.credential, "--list", name)
    assert done.exit_code == 2 and "old list" in done.output and w.wait() and not w.is_let_in(w.good)


def test_a_refused_request_is_no_use_of_the_credential(waiting):  # noqa: F811
    """A person decides by "last used". A revoked app that keeps trying must not look alive."""
    w = waiting
    w.write("UPDATE app_credentials SET last_used_at = '2026-08-09 10:11:12'")
    assert w.ask(w.bad.token).status_code == 403
    assert "2026-08-09" in w.command("confirm-credentials").output.split(w.bad.credential)[1].splitlines()[0]


def test_an_app_that_was_ended_says_so(waiting):  # noqa: F811
    waiting.write("UPDATE app_principals SET status = 'revoked' WHERE id = :i", i=waiting.bad.id)
    lines = waiting.command("confirm-credentials").output.splitlines()
    assert [("(ended)" in x) for x in lines if "appcred-" in x and "made" in x] == [
        waiting.bad.credential in x for x in lines if "appcred-" in x and "made" in x
    ]


def test_the_end_of_the_input_is_a_no(waiting, monkeypatch):  # noqa: F811
    import letta.security.restore_wait as r

    def ask(question):
        raise EOFError

    monkeypatch.setattr(r, "is_a_terminal", lambda: True)
    monkeypatch.setattr(r, "ask", ask)
    assert waiting.command("confirm-credentials", "--keep-all").exit_code == 2 and waiting.wait()


def test_mark_restored_says_if_nobody_has_to_wait(world):  # noqa: F811
    world.start()
    assert "no app credential" in world.command("mark-restored").output and world.wait() is None


# --- restored more than once -----------------------------------------------------------------------------------------------------------


def _confirmed(w, good, bad):
    assert w.wait(), "the restore wasn't noticed"
    assert w.command("confirm-credentials", "--keep", good.credential, "--revoke", bad.credential).exit_code == 0
    assert w.is_let_in(good) and not w.is_let_in(bad)


@pytest.mark.parametrize("minutes", [0, 1, 4, 30])
def test_the_same_database_put_back_again(world, minutes):  # noqa: F811
    """The first try went wrong, so somebody puts the database back again and leaves the data folder. The backup is old, but the counters are close together."""
    good, bad = App("good"), App("bad")
    copy = world.start().runs(10).backup()
    world.runs(100)
    bad.revoke()
    world.stops(minutes=5).restore(copy).start()
    _confirmed(world, good, bad)
    world.runs(minutes).stops(minutes=1).restore(copy, data=False).start()
    _confirmed(world, good, bad)


def test_the_same_database_put_back_again_after_the_command(world):  # noqa: F811
    good, bad = App("good"), App("bad")
    copy = world.start().runs(10).backup(marker=False)
    bad.revoke()
    assert world.command("mark-restored").exit_code == 0
    world.runs(1)
    assert world.command("confirm-credentials", "--keep", good.credential).exit_code == 0
    world.stops(minutes=1).restore(copy, data=False).start()
    _confirmed(world, good, bad)


def test_one_archive_of_the_data_with_a_later_database(world):  # noqa: F811
    """With an external Postgres, the database is saved every night and the data folder now and then. The later dump knows the marker already."""
    good, bad = App("good"), App("bad")
    first = world.start().runs(10).backup()
    world.runs(100).stops(minutes=1).restore(first).start()
    assert world.command("confirm-credentials", "--keep", good.credential, "--keep", bad.credential).exit_code == 0
    second = world.runs(500).backup()
    world.runs(10)
    bad.revoke()
    world.stops(minutes=1).restore(second, data=False).restore(first, database=False).start()
    _confirmed(world, good, bad)


def test_many_processes_and_a_failover(on_postgres):  # noqa: F811
    """The new database lacks the last minute. That isn't a restore, however many processes there are."""
    from letta.security.restore_wait import RestoreWatch

    w = on_postgres
    App()
    watches = [RestoreWatch(w.folder / str(i), now=lambda: w.now) for i in range(8)]
    [x.folder.mkdir() for x in watches]

    async def minute(first=False):
        w.now += timedelta(minutes=1)
        for x in watches:
            await (x.at_start() if first else x.each_minute())

    run(minute(first=True))
    run(minute())
    before = w.rows("SELECT key, value FROM deployment_state")
    run(minute())
    for key, value in before:
        w.write("UPDATE deployment_state SET value = :v WHERE key = :k", v=value, k=key)
    run(minute())
    assert w.wait() is None


# --- batches that somebody asks about at that moment -------------------------------------------------------------------------------------


def test_a_poll_that_has_begun_wakes_no_batch(world, no_calls_outside):  # noqa: F811
    from letta.schemas.enums import JobStatus
    from letta.schemas.job import JobUpdate
    from letta.services.job_manager import JobManager
    from letta.services.llm_batch_manager import LLMBatchManager

    app = App()
    world.start().runs(1)
    state = _batch(world, "running", None, app.organization)
    batch, job, user = world.rows("SELECT b.id, j.id, j.user_id FROM llm_batch_job b JOIN jobs j ON j.id = b.letta_batch_job_id")[0]
    assert world.command("mark-restored").exit_code == 0
    # the provider's answer comes after that
    run(LLMBatchManager().bulk_update_llm_batch_statuses_async([(batch, JobStatus.completed, None)]))
    assert state()[:2] == ("failed", "failed")
    from letta.schemas.user import User

    actor = User.model_construct(id=user, organization_id=app.organization)
    run(JobManager().update_job_by_id_async(job, JobUpdate(status=JobStatus.completed), actor))
    assert no_calls_outside == [], "the callback may have been called before the restore"


# --- quiet and quick -------------------------------------------------------------------------------------------------------------------


def test_nothing_waits_for_itself(world):  # noqa: F811
    """On SQLite, a second session inside an open transaction waits five seconds for a lock and then gives up, and what it wanted to know is lost."""
    App()
    world.start().runs(1).stops(minutes=5)
    (world.data / MARKER).write_text("one")
    started = time.monotonic()
    world.start()
    assert time.monotonic() - started < 3
    assert json.loads((world.data / COUNTER_FILE).read_text())["deployment_id"]
    started = time.monotonic()
    world.runs(3)
    assert time.monotonic() - started < 3


def test_after_the_week_it_is_quiet(world, caplog):  # noqa: F811
    App()
    world.start().runs(1).stops(hours=3).start()
    world.now += timedelta(days=8)
    world.runs(1)
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        world.runs(5)
    assert not [r for r in caplog.records if "restore" in r.name or "restore" in r.getMessage().lower()]


def test_a_folder_that_can_not_be_written_is_said_once(world, caplog):  # noqa: F811
    App()
    world.start()
    (world.data / COUNTER_FILE).unlink()
    (world.data / COUNTER_FILE).mkdir()
    with caplog.at_level(logging.WARNING):
        world.runs(5)
    assert caplog.text.count("can't be written") == 1


def test_several_processes_and_one_marker(on_postgres, caplog):  # noqa: F811
    from letta.security.restore_wait import RestoreWatch

    w = on_postgres
    App()
    w.start().runs(1)
    (w.data / MARKER).write_text("one")
    caplog.clear()

    async def all_at_once():
        await asyncio.gather(*(RestoreWatch(w.data, now=lambda: w.now).at_start() for _ in range(6)))

    run(all_at_once())
    assert "can't be" not in caplog.text and len(w.events("restore_wait_started")) == 1


@pytest.mark.parametrize(
    "value",
    ["", "{", "[]", '{"n": null}', '{"n": "7", "at": "x"}', '{"n": 7, "at": "2027-01-04T09:00:00"}', '{"n": 7, "at": 5}', '{"n": true}'],
)
def test_a_damaged_counter_stops_no_start(world, value):  # noqa: F811
    App()
    world.start().runs(3)
    world.write("UPDATE deployment_state SET value = :v WHERE key = 'restore_counter'", v=value)
    world.stops(minutes=1).start().runs(2)
    assert world.wait() is None


def test_very_many_batches(on_postgres):  # noqa: F811
    """Postgres takes no more than 32767 values in one query."""
    w, app = on_postgres, App()
    w.start()
    _batch(w, "running", None, app.organization)
    w.write(
        """INSERT INTO llm_batch_job (id, status, llm_provider, create_batch_response, letta_batch_job_id, organization_id, created_at, updated_at, is_deleted)
        SELECT 'x' || g, 'running', llm_provider, create_batch_response, letta_batch_job_id, organization_id, now(), now(), false FROM llm_batch_job, generate_series(1, 33000) g"""
    )
    assert w.command("mark-restored").exit_code == 0
    assert w.events("restore_wait_started")[-1]["batches_ended"] == 33001


def test_a_second_long_stop_warns_again(world, caplog):  # noqa: F811
    App()
    world.start().runs(1).stops(hours=3).start().runs(2).stops(hours=30)
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        world.start()
    assert "mark-restored" in caplog.text


# --- one transaction, one lock ----------------------------------------------------------------------------------------------------------


def _transactions(work):
    """The statements of each transaction that came to its end."""
    from sqlalchemy import event
    from sqlalchemy.engine import Engine

    open_, done = {}, []

    def statement(connection, cursor, text, *more):
        open_.setdefault(id(connection), []).append(" ".join(text.split()))

    def commit(connection):
        done.append(open_.pop(id(connection), []))

    event.listen(Engine, "before_cursor_execute", statement)
    event.listen(Engine, "commit", commit)
    try:
        work()
    finally:
        event.remove(Engine, "before_cursor_execute", statement)
        event.remove(Engine, "commit", commit)
    return done


@pytest.mark.parametrize("what", ["marker", "minute", "command", "confirm"])
def test_it_is_one_transaction_that_locks_first(on_postgres, what):  # noqa: F811
    """Whoever writes a wait, or ends one, holds the lock from before the first look until everything is written, the event too."""
    from letta.security.restore_wait import mark_restored

    w, app = on_postgres, App()
    w.start().runs(1)
    if what == "confirm":
        run(mark_restored())
        work = lambda: w.command("confirm-credentials", "--revoke", app.credential)  # noqa: E731
    elif what == "marker":
        w.stops(minutes=5)
        (w.data / MARKER).write_text("one")
        work = w.start
    elif what == "command":
        work = lambda: run(mark_restored())  # noqa: E731
    else:
        work = lambda: w.runs(1)  # noqa: E731
    writing = [
        t
        for t in _transactions(work)
        if any(
            re.match("(INSERT INTO|UPDATE|DELETE FROM) (deployment_state|app_credentials|security_events|llm_batch_job|jobs)", s)
            and "DO NOTHING" not in s
            for s in t
        )
    ]
    assert len(writing) == 1, writing
    (t,) = writing
    lock = next(i for i, s in enumerate(t) if "deployment_state" in s and "FOR UPDATE" in s)
    assert not [s for s in t[:lock] if s.startswith("SELECT") and "deployment_state" in s and "FOR UPDATE" not in s], (
        "it looked before it had the lock"
    )
    assert what == "minute" or any("security_events" in s for s in t[lock:])


def test_a_new_restore_while_somebody_confirms(on_postgres):  # noqa: F811
    """Many times both at once: a wait that began after the list was read never ends with it."""
    from letta.security.restore_wait import mark_restored

    w, app = on_postgres, App()
    w.start().runs(1)

    async def both(delay):
        def confirm():
            return w.command("confirm-credentials", "--keep", app.credential)

        async def restore():
            await asyncio.sleep(delay)
            await mark_restored()

        await asyncio.gather(asyncio.to_thread(confirm), restore())

    for i in range(25):
        run(mark_restored())
        before = len(w.events("restore_wait_ended"))
        run(both(i * 0.002))
        ended = len(w.events("restore_wait_ended")) - before
        order = [k for (k,) in w.rows("SELECT event_type FROM security_events WHERE event_type LIKE 'restore_wait%' ORDER BY created_at")][
            -2:
        ]
        if order[-1] == "restore_wait_started" or not ended:
            assert w.wait(), f"round {i}: the last restore has no wait"
        if w.wait():
            assert w.command("confirm-credentials", "--keep", app.credential).exit_code == 0


def test_the_wait_is_checked_again_under_the_lock(on_postgres):  # noqa: F811
    """The same for certain: the command has read the list and waits for the lock, and whoever holds it writes a new wait."""
    import threading

    from sqlalchemy import create_engine, text

    from letta.database_utils import get_database_uri_for_context
    from letta.security.restore_wait import mark_restored
    from letta.server import db

    w, app = on_postgres, App()
    w.start().runs(1)
    run(mark_restored())
    engine = create_engine(get_database_uri_for_context(db.db_registry.engine.url.render_as_string(hide_password=False), "sync"))
    done = []
    with engine.connect() as other:
        other.execute(text("SELECT * FROM deployment_state FOR UPDATE")).all()
        person = threading.Thread(target=lambda: done.append(w.command("confirm-credentials", "--keep", app.credential)))
        person.start()
        for _ in range(200):
            time.sleep(0.05)
            other.execute(text("SELECT pg_stat_clear_snapshot()"))  # otherwise, Postgres shows the first answer until the transaction ends
            if other.execute(
                text("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database()")
            ).scalar():
                break
        else:
            raise AssertionError("the command didn't wait for the lock")
        new = json.dumps({"id": "the-new-one", "reason": "marker", "since": "2027-01-04T09:00:00+00:00"})
        other.execute(text("UPDATE deployment_state SET value = :v WHERE key = 'restore_wait'"), {"v": new})
        other.commit()
    person.join(30)
    assert done[0].exit_code == 2 and w.wait()["id"] == "the-new-one" and w.events("restore_wait_ended") == []


# --- the commands of the instructions ---------------------------------------------------------------------------------------------------


FAKE_DOCKER = r"""#!/bin/bash
# runs what `docker run --rm --entrypoint sh -v A:/v[:ro] -v B:/b IMAGE -c COMMAND` would run, with the folders in place of /v and /b
[ "$1" = compose ] && exit 0
declare -a mounts; command=""
while [ $# -gt 0 ]; do case "$1" in -v) mounts+=("$2"); shift;; -c) command="$2"; shift;; esac; shift; done
for m in "${mounts[@]}"; do
  from="${m%%:*}"; rest="${m#*:}"; to="${rest%%:*}"
  [ -d "$from" ] || from="$VOLUMES/$from"
  [ "${rest#*:}" = ro ] && chmod -R a-w "$from"
  command="$(printf '%s' "$command" | sed -E "s#(^|[ \"'=>])$to(/|[ \"']|\$)#\1$from\2#g")"
done
sh -c "$command"; code=$?
chmod -R u+w "$VOLUMES"; exit $code
"""


def test_the_backup_commands_do_what_they_say(world, tmp_path):  # noqa: F811
    """Taken from the page and run: the marker is in the archive and not in the live folder, and the key is in its own archive only."""
    page = (ROOT / "docs/backup-restore.md").read_text()
    part = page[page.index("## Back up the keys separately") : page.index("## External Postgres")]
    block = next(b for b in re.findall(r"```bash\n(.*?)```", part, re.S) if "tar czf" in b and "keys.tgz" in b)
    volumes, here, tools = tmp_path / "volumes", tmp_path / "here", tmp_path / "tools"
    keys, database = volumes / "keys-volume", volumes / "database-volume"
    state, agents = volumes / "state-volume", volumes / "agent-files-volume"
    keys.mkdir(parents=True)
    (keys / "encryption_key").write_text("the-key")
    (keys / "admin").write_text("x")
    database.mkdir()
    (database / "PG_VERSION").write_text("17")
    state.mkdir()
    (state / "server_password").write_text("x")
    agents.mkdir()
    (agents / "notes.txt").write_text("a note")
    here.mkdir()
    tools.mkdir()
    (tools / "docker").write_text(FAKE_DOCKER)
    (tools / "docker").chmod(0o755)
    before = sorted(str(p.relative_to(volumes)) for p in volumes.rglob("*"))
    block = block.replace("<keys-volume>", "keys-volume").replace("<database-volume>", "database-volume")
    block = block.replace("<state-volume>", "state-volume").replace("<agent-files-volume>", "agent-files-volume")
    block = block.replace("<image>", "image")
    ran = subprocess.run(
        ["bash", "-e", "-c", block],
        cwd=here,
        env={"PATH": f"{tools}:{os.environ['PATH']}", "VOLUMES": str(volumes)},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert ran.returncode == 0, ran.stdout + ran.stderr
    assert sorted(str(p.relative_to(volumes)) for p in volumes.rglob("*")) == before, "the live folders are as they were"
    inside = {a.name: [n.removeprefix("./") for n in tarfile.open(a).getnames()] for a in here.glob("*.t*gz")}
    assert not [p for p in here.iterdir() if p.name not in inside], "nothing else is left lying there"
    with_key = [n for n, names in inside.items() if any(x.startswith("encryption_key") for x in names)]
    assert with_key == ["keys.tgz"], inside
    with_marker = [n for n, names in inside.items() if MARKER in names]
    assert len(with_marker) == 1 and "server_password" in inside[with_marker[0]], inside
    assert len([n for n, names in inside.items() if "server_password" in names]) == 1, (
        "one archive of the state, not two of which one has no marker"
    )

    # and the server finds it there
    app = App()
    world.start().runs(1).stops(minutes=5)
    with tarfile.open(here / with_marker[0]) as t:
        t.extract(next(m for m in t.getmembers() if m.name.removeprefix("./") == MARKER), world.data, filter="data")
    world.start()
    assert world.wait()["reason"] == "marker" and not world.is_let_in(app)


def test_the_marker_by_hand_works_before_the_first_start():
    """`docker exec` needs a container that runs, and then it's too late."""
    page = (ROOT / "docs/backup-restore.md").read_text()
    lines = [
        line for block in re.findall(r"```bash\n(.*?)```", page, re.S) for line in block.replace("\\\n", " ").splitlines() if MARKER in line
    ]
    assert lines and not [line for line in lines if "docker exec" in line or "docker compose exec" in line], lines
    assert not re.search(r"/data/letta/data", page)

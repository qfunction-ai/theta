"""After a restore, app credentials wait for a person.

A backup brings old credentials back, also those that somebody revoked after it was made. So after a restore no app
gets in until a person has looked at the list on the server. Each "backup" here is a copy of the real files, and each
start is a new `RestoreWatch`, as a new process has.
"""

import asyncio
import contextlib
import importlib
import json
import pkgutil
import shutil
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool
from typer.testing import CliRunner

from letta.orm.app_security_managers import AppCredentialManager, AppOrganizationManager, AppPrincipalManager
from letta.settings import settings
from tests.security.test_app_data_plane import PASSWORD, _make_app, _register_admin_password

run = asyncio.run
MARKER, COUNTER_FILE = "RESTORED", "restore-check.json"
CODE = "credential_awaiting_confirmation"
COMMAND = "theta deployment confirm-credentials"


class Registry:
    def __init__(self, uri):
        self.engine = create_async_engine(uri, poolclass=NullPool)
        self._factory = async_sessionmaker(self.engine, expire_on_commit=False)

    @contextlib.asynccontextmanager
    async def async_session(self):
        async with self._factory() as session:
            yield session
            await session.commit()


class World:
    """One server: its database, its data folder, and a clock."""

    def __init__(self, folder, database=None):
        self.folder, self.database = folder, database
        self.data = folder / "data"
        self.data.mkdir()
        self.now = datetime(2027, 1, 4, 9, 0, tzinfo=timezone.utc)
        self.watch = None

    # --- the life of a server ---

    def start(self, data=None):
        from letta.security.app_identity import reset_deployment_id_cache
        from letta.security.restore_wait import RestoreWatch

        reset_deployment_id_cache()
        self.watch = RestoreWatch(data or self.data, now=lambda: self.now)
        run(self.watch.at_start())
        return self

    def runs(self, minutes):
        async def on():
            for _ in range(minutes):
                self.now += timedelta(minutes=1)
                await self.watch.each_minute()

        run(on())
        return self

    def stops(self, **time):
        self.watch, self.now = None, self.now + timedelta(**time)
        return self

    # --- backups are copies of the real files ---

    def backup(self, marker=True):
        copy = self.folder / f"backup-{uuid.uuid4().hex[:6]}"
        shutil.copytree(self.data, copy / "data")
        shutil.copy(self.database, copy / "db")
        if marker:  # what the documented command puts into the archive
            (copy / "data" / MARKER).write_text(f"{self.now.isoformat()} {uuid.uuid4().hex}\n")
        return copy

    def restore(self, copy, database=True, data=True):
        if database:
            shutil.copy(copy / "db", self.database)
        if data:
            shutil.rmtree(self.data)
            shutil.copytree(copy / "data", self.data)
        return self

    # --- what people see ---

    def ask(self, token, path="/v1/tags/", method="GET"):
        async def body():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=_make_app()), base_url="http://t") as http:
                return await http.request(method, path, headers={"Authorization": f"Bearer {token}"})

        with _register_admin_password():
            return run(body())

    def is_let_in(self, app):
        answer = self.ask(app.token, "/v1/models/")
        assert answer.status_code in (200, 401, 403), answer.text
        return answer.status_code == 200

    def wait(self):
        from letta.security.restore_wait import current_wait

        return run(current_wait())

    def rows(self, query, **values):
        async def body():
            from letta.server import db

            async with db.db_registry.async_session() as session:
                return [tuple(r) for r in (await session.execute(text(query), values)).all()]

        return run(body())

    def write(self, query, **values):
        async def body():
            from letta.server import db

            async with db.db_registry.async_session() as session:
                await session.execute(text(query), values)

        run(body())

    def events(self, kind):
        found = self.rows("SELECT event_data FROM security_events WHERE event_type = :k ORDER BY created_at", k=kind)
        return [json.loads(d) if isinstance(d, str) else d for (d,) in found]

    def command(self, *arguments):
        """With the name of the present list, as a person has it who has just looked."""
        from letta.main import app
        from letta.security.restore_wait import name_of

        if ("--keep" in arguments or "--revoke" in arguments) and "--list" not in arguments and (wait := self.wait()):
            arguments = (*arguments, "--list", name_of(wait))
        done = CliRunner().invoke(app, ["deployment", *arguments])
        assert "Traceback" not in done.output, done.output
        return done


class App:
    def __init__(self, name="billing", organization=None):
        self.name, self.token = name, f"llapp_{uuid.uuid4().hex[:8]}_{uuid.uuid4().hex}"

        async def make():
            from letta.orm.organization import Organization
            from letta.server import db

            self.organization = organization or f"org-{uuid.uuid4()}"
            if not organization:
                async with db.db_registry.async_session() as session:
                    session.add(Organization(id=self.organization, name=f"{name} org", privileged_tools=False))
            self.id = (await AppPrincipalManager().create(name)).id
            await AppOrganizationManager().attach(self.id, self.organization)
            self.credential = (await AppCredentialManager().create(self.id, self.token))[0].id

        run(make())

    def revoke(self):
        run(AppCredentialManager().revoke(self.credential))


def _use(registry, monkeypatch):
    import letta.server.db as dbmod
    import letta.services

    for info in pkgutil.iter_modules(letta.services.__path__):
        name = f"letta.services.{info.name}"
        module = sys.modules.get(name) or importlib.import_module(name)
        if hasattr(module, "db_registry"):
            monkeypatch.setattr(module, "db_registry", registry)
    monkeypatch.setattr(dbmod, "db_registry", registry)


@pytest.fixture()
def world(tmp_path, monkeypatch):
    from letta.orm.base import Base

    registry = Registry(f"sqlite+aiosqlite:///{tmp_path / 'db.sqlite'}")

    async def create():
        async with registry.engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

    run(create())
    _use(registry, monkeypatch)
    monkeypatch.setattr(settings, "letta_dir", tmp_path / "data")
    monkeypatch.setattr(settings, "confirm_after_long_stop", False, raising=False)
    return World(tmp_path, tmp_path / "db.sqlite")


@pytest.fixture()
def waiting(world):
    """A server that was put back, with an app that was revoked after the backup and one that wasn't."""
    world.good, world.bad = App("good"), App("bad")
    copy = world.start().runs(3).backup()
    world.bad.revoke()
    world.restore(copy).start()
    return world


# --- what starts the wait -------------------------------------------------------------------------------------


def test_the_revoked_app_stays_out_after_a_restore(world):
    good, bad = App("good"), App("bad")
    world.start().runs(3)
    copy = world.backup()
    bad.revoke()
    assert world.is_let_in(good) and not world.is_let_in(bad)
    world.stops(minutes=5).restore(copy).start()
    assert not world.is_let_in(bad), "the backup brought the revoked credential back, and it works"
    assert not world.is_let_in(good), "nobody has looked yet which ones were revoked"
    done = world.command("confirm-credentials", "--keep", good.credential, "--revoke", bad.credential)
    assert done.exit_code == 0, done.output
    assert world.is_let_in(good) and not world.is_let_in(bad)
    world.stops(minutes=1).start()
    assert world.is_let_in(good) and not world.is_let_in(bad), "a restart doesn't begin the wait again"


def test_the_marker_counts_once_but_every_restore_brings_a_new_one(world, monkeypatch):
    app = App()
    copy = world.start().runs(1).backup()
    with monkeypatch.context() as m:

        def refuse(*a, **k):
            raise PermissionError

        m.setattr(Path, "unlink", refuse)
        world.restore(copy).start()
        assert world.wait()["reason"] == "marker" and (world.data / MARKER).exists()
        assert world.command("confirm-credentials", "--keep", app.credential).exit_code == 0
        world.stops(minutes=1).start()
    assert world.wait() is None and world.is_let_in(app), "the same marker again isn't a new restore"
    world.stops(minutes=1).restore(copy).start()
    assert world.wait() and not (world.data / MARKER).exists(), "the same archive put back a second time is a new restore"


def test_a_marker_that_somebody_made_by_hand_counts_too(world):
    """For old backups and snapshots, the instructions say: create the file before the first start."""
    app = App()
    world.start().runs(1).stops(minutes=1)
    for content in ("", "x", "\x00\xff"):
        (world.data / MARKER).write_text(content, encoding="utf-8")
        world.start()
        assert world.wait(), repr(content)
        assert world.command("confirm-credentials", "--keep", app.credential).exit_code == 0
    # an empty file has nothing in it that could be told apart, and it must count every time
    (world.data / MARKER).write_text("")
    world.start()
    assert world.wait()


def test_a_database_that_went_back_alone_is_noticed(world):
    """An external database: the data folder stays as it was."""
    App()
    copy = world.start().runs(10).backup(marker=False)
    world.runs(6).stops(minutes=1).restore(copy, data=False).start()
    assert world.wait()["reason"] == "database_went_back"


def test_a_database_that_goes_back_while_the_server_runs_is_noticed(world):
    app = App()
    copy = world.start().runs(10).backup(marker=False)
    world.runs(6)
    (world.data / COUNTER_FILE).unlink()  # only the process itself remembers
    world.restore(copy, data=False).runs(1)
    assert world.wait()["reason"] == "database_went_back" and not world.is_let_in(app)


def test_after_the_confirmation_the_counter_goes_on(world):
    app = App()
    copy = world.start().runs(10).backup(marker=False)
    world.runs(60).restore(copy, data=False).start()
    assert world.command("confirm-credentials", "--keep", app.credential).exit_code == 0
    world.runs(3)
    assert world.wait() is None
    world.stops(minutes=1).start().runs(3)
    assert world.wait() is None, "the number in the database has to go on from the higher one"
    (world.data / COUNTER_FILE).unlink()
    world.start()
    assert json.loads((world.data / COUNTER_FILE).read_text())["counter"] >= 70, "the higher number was only in the file"


def test_the_command_starts_it_on_a_running_server(world):
    app = App()
    world.start().runs(2)
    assert world.command("mark-restored").exit_code == 0
    assert world.wait()["reason"] == "command" and not world.is_let_in(app)


def test_a_new_restore_replaces_a_wait_that_is_there(waiting):
    first = waiting.wait()["id"]
    copy = waiting.backup()
    waiting.restore(copy).start()
    assert waiting.wait()["id"] != first
    assert not waiting.is_let_in(waiting.good)


# --- what doesn't start it ------------------------------------------------------------------------------------------


def _other_deployment(w):
    (w.data / COUNTER_FILE).write_text(json.dumps({"deployment_id": str(uuid.uuid4()), "counter": 10**6}))


def _broken_file(w):
    (w.data / COUNTER_FILE).write_text('{"deployment_id": "')


def _odd_file(w):
    old = json.loads((w.data / COUNTER_FILE).read_text())
    (w.data / COUNTER_FILE).write_text(json.dumps({**old, "counter": "many"}))


def _empty_folder(w):
    shutil.rmtree(w.data)
    w.data.mkdir()


ORDINARY = {
    "a restart": lambda w: w.stops(seconds=5),
    "a slow upgrade": lambda w: w.stops(minutes=90),
    "a weekend without power": lambda w: w.stops(days=3),
    "a year in the cupboard": lambda w: w.stops(days=365),
    "a clock that went back": lambda w: w.stops(hours=-2),
    "the documented backup": lambda w: (w.stops(minutes=1), w.backup(), w.stops(hours=2)),
    "a new data folder": _empty_folder,
    "the data folder of another server": _other_deployment,
    "a file that was half written": _broken_file,
    "a file with nonsense": _odd_file,
    "many restarts": lambda w: [w.stops(seconds=2).start() for _ in range(20)],
}


@pytest.mark.parametrize("event", ORDINARY)
def test_an_ordinary_event_locks_nobody_out(world, event):
    app = App()
    world.start().runs(30)
    ORDINARY[event](world)
    world.start().runs(10)
    assert world.wait() is None and world.is_let_in(app), event


def test_a_database_up_to_five_minutes_behind_is_a_failover(world):
    app = App()
    copy = world.start().runs(10).backup(marker=False)
    world.runs(5).stops(minutes=1).restore(copy, data=False).start().runs(10)
    assert world.wait() is None and world.is_let_in(app)


def test_the_first_start_after_an_older_version(world):
    """Nothing is stored yet, neither in the database nor in the folder."""
    app = App()
    world.start()
    assert world.wait() is None and world.is_let_in(app)


def test_two_servers_with_one_database(world):
    from letta.security.restore_wait import RestoreWatch

    app, other = App(), world.folder / "other"
    other.mkdir()
    world.start()
    second = RestoreWatch(other, now=lambda: world.now + timedelta(minutes=9))
    run(second.at_start())
    for _ in range(15):
        world.runs(1)
        run(second.each_minute())
    world.stops(minutes=1).start().runs(5)
    run(second.each_minute())
    assert world.wait() is None and world.is_let_in(app)


def test_a_folder_that_nobody_can_write(world, monkeypatch):
    """The server still starts, and it goes on."""
    app = App()
    world.start().runs(2)

    def refused(*a, **k):
        raise PermissionError("read-only")

    for name in ("write_text", "write_bytes", "replace", "rename", "unlink"):
        monkeypatch.setattr(Path, name, refused)
    monkeypatch.setattr("os.replace", refused)
    monkeypatch.setattr("os.rename", refused)
    world.start().runs(10)
    assert world.wait() is None and world.is_let_in(app)


# --- a long stop only warns ----------------------------------------------------------------------------------------


def _warning():
    from letta.security.posture import build_posture

    return run(build_posture())["restore"]["long_stop"]


def test_a_long_stop_only_warns(world, caplog):
    app = App()
    world.start().runs(5).stops(minutes=61).start()
    assert world.wait() is None and world.is_let_in(app)
    assert "theta deployment mark-restored" in caplog.text
    assert _warning() == world.now.isoformat()
    world.stops(days=1).start()
    assert _warning(), "after another restart it's still there"


def test_the_warning_ends(world):
    App()
    world.start().runs(5).stops(minutes=61).start()
    world.now += timedelta(days=8)
    run(world.watch.each_minute())
    assert _warning() is None, "after a week"


@pytest.mark.parametrize("stop", [{"minutes": 59}, {"seconds": 5}, {"hours": -3}])
def test_a_short_stop_says_nothing(world, stop, caplog):
    App()
    world.start().runs(5).stops(**stop).start()
    assert _warning() is None and "mark-restored" not in caplog.text


def test_the_setting_makes_a_long_stop_lock(world, monkeypatch):
    app = App()
    monkeypatch.setattr(settings, "confirm_after_long_stop", True)
    world.start().runs(5)
    assert world.wait() is None, "a first start isn't a long stop"
    world.stops(minutes=59).start()
    assert world.wait() is None
    world.runs(1).stops(minutes=61).start()
    assert world.wait()["reason"] == "long_stop" and not world.is_let_in(app)


def test_the_setting_is_off_and_has_its_name(monkeypatch):
    from letta.settings import Settings

    monkeypatch.delenv("LETTA_CONFIRM_AFTER_LONG_STOP", raising=False)
    assert Settings().confirm_after_long_stop is False
    monkeypatch.setenv("LETTA_CONFIRM_AFTER_LONG_STOP", "true")
    assert Settings().confirm_after_long_stop is True


# --- when it can't be checked ----------------------------------------------------------------------------------


def test_the_server_does_not_start_if_the_database_does_not_answer(world):
    App()
    world.start().runs(1)
    world.write("ALTER TABLE deployment_state RENAME TO gone")
    with pytest.raises(Exception):
        world.start()


def test_a_request_during_a_database_error_does_not_get_in(waiting):
    waiting.write("ALTER TABLE deployment_state RENAME TO gone")
    with pytest.raises(OperationalError, match="no such table: deployment_state"):
        waiting.ask(waiting.good.token, "/v1/models/")


# --- what waits -----------------------------------------------------------------------------------------------------


def test_the_answer_says_what_to_do(waiting):
    answer = waiting.ask(waiting.good.token)
    assert answer.status_code == 403
    assert answer.json()["error_code"] == CODE and COMMAND in answer.json()["detail"]


@pytest.mark.parametrize("path", ["/v1/openai/chat/completions", "/latest/openai/chat/completions", "/v1/openai/models/"])
def test_the_openai_routes_say_it_in_their_own_shape(waiting, path):
    answer = waiting.ask(waiting.good.token, path, "POST")
    assert answer.status_code == 403
    assert answer.json()["error"]["code"] == CODE and COMMAND in answer.json()["error"]["message"]


def test_only_somebody_with_a_good_token_learns_about_the_wait(world):
    good, revoked, detached, ended = App("good"), App("revoked"), App("detached"), App("ended")
    revoked.revoke()
    world.write("DELETE FROM app_organizations WHERE app_id = :a", a=detached.id)
    world.write("UPDATE app_principals SET status = 'revoked' WHERE id = :a", a=ended.id)
    others = {"revoked": revoked.token, "detached": detached.token, "ended": ended.token}
    others |= {"unknown": "llapp_x_" + "0" * 32, "cut off": good.token[:-1], "one letter wrong": good.token[:-1] + "_"}
    paths = ("/v1/tags/", "/v1/openai/models")
    def ask():
        return {(name, p): self_(world.ask(token, p)) for name, token in others.items() for p in paths}
    def self_(a):
        return (a.status_code, a.content, sorted(k for k in a.headers))
    world.start()
    before = ask()
    assert {code for code, _, _ in before.values()} == {401}
    assert world.command("mark-restored").exit_code == 0
    assert ask() == before
    assert world.ask(good.token).status_code == 403


def test_what_is_made_during_the_wait_waits_too(waiting):
    new = App("made meanwhile")
    assert not waiting.is_let_in(new)
    other = "llapp_y_" + uuid.uuid4().hex
    run(AppCredentialManager().create(waiting.good.id, other))
    assert waiting.ask(other).status_code == 403


def test_the_admin_can_still_work(waiting):
    assert waiting.ask(PASSWORD, "/v1/admin/apps").status_code == 200


def test_running_work_of_an_app_ends(waiting):
    from letta.security.principal_resume import principal_allowed

    app = waiting.good
    def allowed(who, *organization):
        return run(principal_allowed(who, *organization))
    assert not allowed(f"app:{app.id}") and not allowed(f"app:{app.id}", app.organization)
    assert allowed("admin") and allowed(None)
    assert waiting.command("confirm-credentials", "--keep", app.credential, "--revoke", waiting.bad.credential).exit_code == 0
    assert allowed(f"app:{app.id}", app.organization)


# --- batches ----------------------------------------------------------------------------------------------------------


def _batch(world, status, principal, organization):
    job, batch = f"job-{uuid.uuid4()}", f"batch_req-{uuid.uuid4()}"

    async def make():
        from anthropic.types.beta.messages import BetaMessageBatch

        from letta.orm.job import Job
        from letta.orm.llm_batch_job import LLMBatchJob
        from letta.orm.user import User
        from letta.server import db

        async with db.db_registry.async_session() as session:
            user = (await session.execute(select(User))).scalars().first()
            if user is None:
                user = User(id=f"user-{uuid.uuid4()}", name="u", organization_id=organization)
                session.add(user)
                await session.flush()
            session.add(Job(id=job, status=status, job_type="batch", user_id=user.id, organization_id=organization, callback_url="https://example.test/hook"))
            await session.flush()
            sent = BetaMessageBatch(
                id="msgbatch_1", created_at=world.now, expires_at=world.now, processing_status="in_progress", type="message_batch",
                request_counts={"canceled": 0, "errored": 0, "expired": 0, "processing": 1, "succeeded": 0},
            )  # fmt: skip
            row = {"id": batch, "status": status, "llm_provider": "anthropic", "create_batch_response": sent, "principal_id": principal}
            session.add(LLMBatchJob(**row, letta_batch_job_id=job, organization_id=organization))

    run(make())
    return lambda: world.rows(
        "SELECT b.status, j.status, j.callback_sent_at FROM llm_batch_job b JOIN jobs j ON j.id = b.letta_batch_job_id WHERE b.id = :b", b=batch
    )[0]


@pytest.fixture()
def no_calls_outside(monkeypatch):
    from letta.services.job_manager import JobManager

    called = []

    async def note(self, info):
        called.append(info)
        return {"callback_sent_at": datetime.now(timezone.utc)}

    monkeypatch.setattr(JobManager, "_dispatch_callback_async", note)
    return called


def test_batches_of_the_backup_end_and_never_go_on(world, no_calls_outside):
    app = App()
    world.start().runs(1)
    going = [_batch(world, s, p, app.organization) for s in ("running", "created") for p in (f"app:{app.id}", "admin", None)]
    over = {s: _batch(world, s, None, app.organization) for s in ("completed", "failed", "cancelled", "expired")}
    world.restore(world.backup()).start()
    assert [b() for b in going] == [("failed", "failed", None)] * 6
    assert {s: b()[:2] for s, b in over.items()} == {s: (s, s) for s in over}
    assert world.events("restore_wait_started")[-1]["batches_ended"] == 6
    assert no_calls_outside == [], "the result of the first time may already have been used"
    # a batch of the admin during the wait is new work, and a restart leaves it alone
    new = _batch(world, "running", "admin", app.organization)
    world.stops(minutes=1).start()
    assert new()[:2] == ("running", "running")


def test_the_poll_asks_nobody_during_the_wait(waiting):
    from letta.jobs.llm_batch_job_polling import poll_running_llm_batches

    asked = []

    class Server:
        class batch_manager:
            @staticmethod
            async def list_running_llm_batches_async(**k):
                asked.append(k)
                return []

    run(poll_running_llm_batches(Server))
    assert asked == []
    waiting.command("confirm-credentials", "--keep", waiting.good.credential, "--revoke", waiting.bad.credential)
    run(poll_running_llm_batches(Server))
    assert len(asked) == 1


def test_a_server_without_credentials_has_nothing_to_wait_for(world):
    from letta.orm.organization import Organization

    async def make():
        from letta.server import db

        async with db.db_registry.async_session() as session:
            session.add(Organization(id="org-alone", name="alone", privileged_tools=False))

    run(make())
    world.start().runs(1)
    batch = _batch(world, "running", None, "org-alone")
    world.restore(world.backup()).start()
    assert world.wait() is None and batch()[:2] == ("failed", "failed")


def test_only_revoked_credentials_are_nothing_to_wait_for(world):
    App().revoke()
    world.start().runs(1)
    world.restore(world.backup()).start()
    assert world.wait() is None


# --- the command --------------------------------------------------------------------------------------------------------


def test_the_list(waiting):
    done = waiting.command("confirm-credentials")
    out = done.output
    assert done.exit_code == 0 and waiting.wait(), "looking changes nothing"
    assert "revoked after" in out.splitlines()[0], "the first line has to warn: a revoked one looks good here"
    for app in (waiting.good, waiting.bad):
        shown = AppCredentialManager.display_prefix(app.token)
        assert app.name in out and app.credential in out and app.organization in out and shown in out
        assert app.token not in out and AppCredentialManager.hash_token(app.token) not in out


def test_every_one_has_to_be_named(waiting):
    good, bad = waiting.good.credential, waiting.bad.credential
    wrong = {
        "one is missing": ["--keep", good],
        "one that doesn't exist": ["--keep", good, "--revoke", bad, "--keep", "nothing-like-this"],
        "both at once": ["--keep", good, "--keep", bad, "--revoke", bad],
        "all and one": ["--keep-all", "--revoke", bad],
    }
    before = waiting.wait()
    for name, arguments in wrong.items():
        done = waiting.command("confirm-credentials", *arguments)
        assert done.exit_code == 2, (name, done.output)
        assert waiting.wait() == before and not waiting.is_let_in(waiting.good), name
        assert waiting.rows("SELECT count(*) FROM app_credentials WHERE revoked_at IS NOT NULL") == [(0,)], name
    assert bad in waiting.command("confirm-credentials", "--keep", good).output, "it has to say which one is missing"


def test_a_second_time_there_is_nothing_to_do(waiting):
    arguments = ["confirm-credentials", "--keep", waiting.good.credential, "--revoke", waiting.bad.credential]
    assert waiting.command(*arguments).exit_code == 0
    again = waiting.command(*arguments)
    assert again.exit_code == 0 and "Nothing waits" in again.output
    assert len(waiting.events("restore_wait_ended")) == 1


def test_without_a_wait_the_command_revokes_nothing(world):
    app = App()
    world.start()
    done = world.command("confirm-credentials", "--revoke", app.credential)
    assert "Nothing waits" in done.output and world.is_let_in(app)


def test_keep_all_needs_a_person(waiting, monkeypatch):
    from letta.security import restore_wait

    for terminal, typed, code in ((False, "yes", 2), (True, "y", 2), (True, "", 2), (True, "no", 2), (True, "yes", 0)):
        monkeypatch.setattr(restore_wait, "is_a_terminal", lambda terminal=terminal: terminal)
        monkeypatch.setattr(restore_wait, "ask", lambda question, typed=typed: typed)
        assert waiting.command("confirm-credentials", "--keep-all").exit_code == code, (terminal, typed)
        assert (waiting.wait() is None) is (code == 0)
    assert waiting.is_let_in(waiting.good) and waiting.is_let_in(waiting.bad)


@pytest.mark.parametrize("meanwhile", ["another credential", "another restore"])
def test_keep_all_keeps_only_what_was_shown(waiting, monkeypatch, meanwhile):
    """While the person reads the list, something changes."""
    import threading

    from letta.security import restore_wait

    def change():
        App("made meanwhile") if meanwhile == "another credential" else run(restore_wait.mark_restored())

    def ask(question):
        thread = threading.Thread(target=change)
        thread.start()
        thread.join()
        return "yes"

    monkeypatch.setattr(restore_wait, "is_a_terminal", lambda: True)
    monkeypatch.setattr(restore_wait, "ask", ask)
    assert waiting.command("confirm-credentials", "--keep-all").exit_code == 2
    assert waiting.wait() and not waiting.is_let_in(waiting.good)


def test_a_name_can_not_write_on_the_terminal(world):
    App("\x1b[2Kgood\r\nKEEP THIS \u202eeno\u2066\x07\x9b1A")
    world.start().command("mark-restored")
    out = world.command("confirm-credentials").output
    assert "good" in out and not set(out) & set("\x1b\r\x07\x9b\u202e\u2066")
    assert not any(line.startswith("KEEP THIS") for line in out.splitlines())


def test_the_events_tell_the_story(waiting):
    waiting.command("confirm-credentials", "--keep", waiting.good.credential, "--revoke", waiting.bad.credential)
    (started,), (ended,) = waiting.events("restore_wait_started"), waiting.events("restore_wait_ended")
    assert started["reason"] == "marker"
    assert ended["kept"] == [waiting.good.credential] and ended["revoked"] == [waiting.bad.credential]
    assert waiting.good.token not in json.dumps([started, ended])


def test_without_the_record_nothing_is_confirmed(waiting, monkeypatch):
    """Revoking, the end of the wait and the event are one step."""
    from letta.security.audit import AuditLogger

    async def broken(self, *a, **k):
        raise RuntimeError("no record")

    monkeypatch.setattr(AuditLogger, "log", broken)
    done = waiting.command("confirm-credentials", "--keep", waiting.good.credential, "--revoke", waiting.bad.credential)
    assert done.exit_code == 1 and waiting.wait()
    assert waiting.rows("SELECT count(*) FROM app_credentials WHERE revoked_at IS NOT NULL") == [(0,)]


def test_the_posture_shows_it(waiting):
    from letta.security.posture import build_posture

    shown = run(build_posture())["restore"]
    assert shown["waiting"] == {"since": waiting.wait()["since"], "reason": "marker", "credentials": 2}
    waiting.command("confirm-credentials", "--keep", waiting.good.credential, "--revoke", waiting.bad.credential)
    assert run(build_posture())["restore"]["waiting"] is None


# --- the server and the instructions --------------------------------------------------------------------------------------


def test_the_server_checks_before_anything_else_runs():
    source = (Path(__file__).parents[2] / "letta/server/rest_api/app.py").read_text()
    order = [source.index(x) for x in ("await verify_key_check_async()", "at_start()", "await start_scheduler_with_leader_election(")]
    assert order == sorted(order)
    before = source[: source.index("at_start()")].rsplit("\n\n", 1)[1]
    assert "try:" not in before, "an error here has to stop the start"


def test_the_instructions_put_the_marker_into_the_archive_only():
    page = (Path(__file__).parents[2] / "docs/backup-restore.md").read_text()
    assert COMMAND in page and "theta deployment mark-restored" in page and "LETTA_CONFIRM_AFTER_LONG_STOP" in page
    archive = page[page.index("## Back up the keys separately") : page.index("## External Postgres")]
    assert MARKER in archive and ":/v:ro" in archive, "the live folder stays read-only during a backup"


# --- Postgres: several processes at once ---------------------------------------------------------------------------------------


@pytest.fixture()
def on_postgres(fresh_pg, tmp_path, monkeypatch):
    from letta.database_utils import get_database_uri_for_context

    uri = fresh_pg()
    _use(Registry(get_database_uri_for_context(uri, "async")), monkeypatch)
    monkeypatch.setattr(settings, "letta_dir", tmp_path / "data")
    monkeypatch.setattr(settings, "confirm_after_long_stop", False, raising=False)
    return World(tmp_path)


def test_two_processes_that_start_at_once_begin_one_wait(on_postgres):
    from letta.security.restore_wait import RestoreWatch

    w, app = on_postgres, App()
    w.start().runs(1)
    for _ in range(5):
        (w.data / MARKER).write_text(uuid.uuid4().hex)
        before = len(w.events("restore_wait_started"))

        async def both():
            await asyncio.gather(*(RestoreWatch(w.data, now=lambda: w.now).at_start() for _ in range(4)))

        run(both())
        assert len(w.events("restore_wait_started")) == before + 1
        assert w.command("confirm-credentials", "--keep", app.credential).exit_code == 0


def test_the_counter_counts_minutes_and_not_processes(on_postgres):
    """Otherwise a failover that loses one minute would look like a restore if there are many of them."""
    from letta.security.restore_wait import RestoreWatch

    w = on_postgres
    App()
    folders = [w.folder / str(i) for i in range(4)]
    [f.mkdir() for f in folders]
    watches = [RestoreWatch(f, now=lambda: w.now) for f in folders]

    async def on():
        for one in watches:
            await one.at_start()
        for _ in range(10):
            w.now += timedelta(minutes=1)
            await asyncio.gather(*(one.each_minute() for one in watches))

    run(on())
    assert max(json.loads((f / COUNTER_FILE).read_text())["counter"] for f in folders) == 10
    assert w.wait() is None


def test_the_whole_way_on_postgres(on_postgres):
    w = on_postgres
    good, bad = App("good"), App("bad")
    w.start().runs(3)
    (w.data / MARKER).write_text("x")
    w.start()
    assert not w.is_let_in(good)
    assert w.command("confirm-credentials", "--keep", good.credential, "--revoke", bad.credential).exit_code == 0
    assert w.is_let_in(good) and not w.is_let_in(bad)

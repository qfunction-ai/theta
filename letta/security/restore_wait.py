"""After a restore, app credentials wait for a person.

A backup brings old app credentials back, also those that somebody revoked after it was made. So after a restore no app gets in until a
person has looked at the list on the server (`theta deployment confirm-credentials`).

The server waits as long as the row `restore_wait` exists in `deployment_state`, whatever stands in it. What starts a wait:

- the file RESTORED in LETTA_DIR. The backup commands put it into the archive, never into the live folder.
- a counter that goes up by one every minute, in the database and in the file restore-check.json. If the file, or this process, is more
  than five ahead of the database, somebody put the database back.
- `theta deployment mark-restored`.

A stop of more than an hour only gives a warning, unless LETTA_CONFIRM_AFTER_LONG_STOP is on.

Everything that starts or ends a wait holds one lock from its first look until all of it is written: the wait, the batches that end, the
credentials that are revoked, and the event. If one of them fails, none is written.
"""

import asyncio
import hashlib
import json
import os
import sys
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import NamedTuple, Optional

from sqlalchemy import select, update

from letta.log import get_logger
from letta.orm.deployment_state import DeploymentState

logger = get_logger(__name__)

MARKER = "RESTORED"
COUNTER_FILE = "restore-check.json"
MINUTE = 60  # seconds between two counts
JUMP = 1000  # so far each wait moves the counter ahead. If the same database is put back again, it is far behind then.
BEHIND = 5  # a database that's this many minutes behind is a failover, not a restore
LONG_STOP = timedelta(minutes=60)
LONG_STOP_SHOWN = timedelta(days=7)

CODE = "credential_awaiting_confirmation"
COMMAND = "theta deployment confirm-credentials"

# the rows in deployment_state
WAIT = "restore_wait"
COUNTER = "restore_counter"  # {"n": the counter, "at": when it went up}. It always exists, so it's also the lock.
HANDLED = "restore_handled"  # the last marker, for one that can't be deleted
LONG_STOP_SINCE = "restore_long_stop"


class Listed(NamedTuple):
    id: str
    app: str
    organizations: list
    ended: bool  # the app
    prefix: str
    created_at: Optional[datetime]
    last_used_at: Optional[datetime]


def is_a_terminal() -> bool:
    return sys.stdin.isatty()


def ask(question: str) -> str:
    return input(question)


# --- the rows and the lock ---


def _session():
    from letta.server import db

    return db.db_registry.async_session()


async def _get(session, key: str) -> Optional[str]:
    row = await session.get(DeploymentState, key, populate_existing=True)
    return row.value if row else None


async def _put(session, key: str, value: Optional[str]) -> None:
    """None removes the row."""
    row = await session.get(DeploymentState, key)
    if value is None:
        if row:
            await session.delete(row)
    elif row:
        row.value, row.updated_at = value, datetime.now(timezone.utc)
    else:
        session.add(DeploymentState(key=key, value=value))
    await session.flush()


@asynccontextmanager
async def _locked():
    """A session that holds the lock until everything is written."""
    async with _session() as session:
        if session.bind.dialect.name == "postgresql":
            from sqlalchemy.dialects.postgresql import insert
        else:
            from sqlalchemy.dialects.sqlite import insert  # its first write locks the whole file
        await session.execute(insert(DeploymentState).values(key=COUNTER, value="{}").on_conflict_do_nothing(index_elements=["key"]))
        await session.execute(select(DeploymentState.key).where(DeploymentState.key == COUNTER).with_for_update())
        yield session


def _read(value: Optional[str]) -> dict:
    try:
        found = json.loads(value or "{}")
    except ValueError:
        return {}
    return found if isinstance(found, dict) else {}


class Count(NamedTuple):
    number: int
    at: Optional[datetime]


async def _count(session) -> Count:
    """Anything that can't be read counts as missing."""
    found = _read(await _get(session, COUNTER))
    number = found.get("n")
    try:
        at = datetime.fromisoformat(found.get("at"))
    except (TypeError, ValueError):
        at = None
    return Count(number if type(number) is int else 0, at if at and at.tzinfo else None)


async def _put_count(session, number: int, at: Optional[datetime]) -> None:
    await _put(session, COUNTER, json.dumps({"n": number, "at": at.isoformat() if at else None}))


# --- the wait ---


async def current_wait() -> Optional[dict]:
    """None if nobody has to wait. A row that can't be read is a wait too, and a database that doesn't answer is an error."""
    async with _session() as session:
        return _as_wait(await _get(session, WAIT))


def _as_wait(value: Optional[str]) -> Optional[dict]:
    if value is None:
        return None
    found = _read(value)
    if isinstance(found.get("id"), str) and "since" in found and "reason" in found:
        return found
    return {"id": value, "since": None, "reason": "unreadable"}


async def _begin(session, reason: str, now: datetime) -> bool:
    """A wait that's already there is replaced: whoever confirms the old one must not end the new one. False if nobody has to wait."""
    from letta.orm.job import Job
    from letta.orm.llm_batch_job import LLMBatchJob
    from letta.security.audit import AuditLogger, SecurityEventType

    # The results of these batches may have been used already, so they never go on. `completed_at` keeps a later update of the job from
    # calling the callback.
    going = LLMBatchJob.status.in_(["running", "created"])
    jobs = update(Job).where(Job.id.in_(select(LLMBatchJob.letta_batch_job_id).where(going)))
    await session.execute(jobs.values(status="failed", completed_at=now.replace(tzinfo=None)).execution_options(synchronize_session=False))
    ended = await session.execute(update(LLMBatchJob).where(going).values(status="failed").execution_options(synchronize_session=False))
    credentials = len(await _credentials(session))
    if credentials:
        await _put(session, WAIT, json.dumps({"id": uuid.uuid4().hex, "reason": reason, "since": now.isoformat()}))
    await _put(session, LONG_STOP_SINCE, None)
    counter = await _count(session)
    await _put_count(session, counter.number + JUMP, counter.at)
    await AuditLogger().log(
        event_type=SecurityEventType.RESTORE_WAIT_STARTED,
        event_data={"reason": reason, "batches_ended": ended.rowcount, "credentials": credentials},
        scope="deployment",
        principal_scope=None,  # not a request of the API
        session=session,
    )
    logger.warning(f"This server was put back ({reason})." + (f" App credentials wait for `{COMMAND}`." if credentials else ""))
    return bool(credentials)


async def mark_restored() -> bool:
    """False if there's no app credential that has to wait."""
    from letta.settings import settings

    watch = RestoreWatch(settings.letta_dir)
    deployment = await watch.deployment()
    async with _locked() as session:
        waits = await _begin(session, "command", watch.now())
        counter = await _count(session)
    watch.remember(deployment, counter.number)
    return waits


async def long_stop_since() -> Optional[str]:
    async with _session() as session:
        return await _get(session, LONG_STOP_SINCE)


# --- what the server does at its start and every minute ---


class RestoreWatch:
    """One for each process, from its start to its end: it remembers how far the counter was."""

    def __init__(self, folder, now=lambda: datetime.now(timezone.utc)):
        self.folder, self.now, self.seen, self.has_warned = Path(folder), now, 0, False

    async def at_start(self) -> None:
        """Before the first request and before any job. An error here stops the start."""
        from letta.settings import settings

        deployment, marker = await self.deployment(), self._marker()
        async with _locked() as session:
            now, reason = self.now(), None
            counter, ahead = await _count(session), max(self.seen, self._number_in_the_file(deployment))
            if marker is not None and marker != await _get(session, HANDLED):
                reason = "marker"
                await _put(session, HANDLED, marker)
            elif ahead - counter.number > BEHIND:
                reason = "database_went_back"
            elif counter.at and now - counter.at > LONG_STOP:
                if settings.confirm_after_long_stop:
                    reason = "long_stop"
                else:
                    logger.warning(
                        "This server was stopped for more than an hour. If it was put back from a snapshot, run `theta deployment mark-restored` now."
                    )
                    await _put(session, LONG_STOP_SINCE, now.isoformat())
            await _put_count(session, max(counter.number, ahead), now)
            if reason:
                await _begin(session, reason, now)
            counter = await _count(session)
        # only now: if the start had failed before, the next one has to find the marker again
        if marker is not None:
            try:
                (self.folder / MARKER).unlink(missing_ok=True)  # another process may have been faster
            except OSError as e:
                logger.warning(f"The file {MARKER} can't be deleted ({type(e).__name__}). Please delete it.")
        self.remember(deployment, counter.number)

    async def each_minute(self) -> None:
        """Every process does it, but the counter goes up only once a minute."""
        deployment = await self.deployment()
        async with _locked() as session:
            now = self.now()
            counter, ahead = await _count(session), max(self.seen, self._number_in_the_file(deployment))
            if ahead - counter.number > BEHIND:
                await _put_count(session, ahead + 1, now)
                await _begin(session, "database_went_back", now)
            elif not counter.at or not timedelta(0) <= now - counter.at < timedelta(seconds=MINUTE * 0.8):
                await _put_count(session, counter.number + 1, now)
            counter = await _count(session)
            since = await _get(session, LONG_STOP_SINCE)
            if since and now - datetime.fromisoformat(since) > LONG_STOP_SHOWN:
                await _put(session, LONG_STOP_SINCE, None)
        self.remember(deployment, counter.number)

    def start_counting(self) -> asyncio.Task:
        """A task of its own: the batch scheduler is off by default."""
        return asyncio.create_task(self._keep_counting(), name="restore-watch")

    async def _keep_counting(self) -> None:
        while True:
            await asyncio.sleep(MINUTE)
            try:
                await self.each_minute()
            except Exception as e:
                logger.warning(f"The check for a restored database failed ({type(e).__name__}). It's tried again in a minute.")

    @staticmethod
    async def deployment() -> str:
        from letta.security.app_identity import get_deployment_id_async

        return await get_deployment_id_async()

    def _marker(self) -> Optional[str]:
        """What's in the file and when it came there: the same archive that's unpacked again is another restore, and a file that couldn't be
        deleted isn't. None if there's no file."""
        file = self.folder / MARKER
        try:
            came = file.lstat().st_ctime_ns
        except FileNotFoundError:
            return None
        except OSError:
            return "can't be looked at"
        try:
            content = file.read_bytes()
        except OSError:
            content = b"can't be read"
        return f"{hashlib.sha256(content).hexdigest()} {came}"

    def _number_in_the_file(self, deployment: str) -> int:
        """0 if it says nothing about this deployment."""
        try:
            found = _read((self.folder / COUNTER_FILE).read_text())
        except (OSError, UnicodeDecodeError):
            return 0
        number = found.get("counter")
        return number if found.get("deployment_id") == deployment and type(number) is int else 0

    def remember(self, deployment: str, counter: int) -> None:
        self.seen = max(self.seen, counter)
        new = self.folder / f"{COUNTER_FILE}.{os.getpid()}.new"
        try:
            new.write_text(json.dumps({"deployment_id": deployment, "counter": counter}))
            new.replace(self.folder / COUNTER_FILE)
        except OSError as e:
            if self.has_warned:
                return
            self.has_warned = True
            logger.warning(
                f"{COUNTER_FILE} can't be written ({type(e).__name__}). A database that's put back while this server is stopped won't be noticed."
            )


# --- what a person does ---


async def _credentials(session) -> list[Listed]:
    """The ones that aren't revoked."""
    from letta.orm.app_principals import AppCredential, AppOrganization, AppPrincipal

    organizations: dict = {}
    for app, organization in (await session.execute(select(AppOrganization.app_id, AppOrganization.organization_id))).all():
        organizations.setdefault(app, []).append(organization)
    rows = await session.execute(
        select(AppCredential, AppPrincipal)
        .join(AppPrincipal, AppPrincipal.id == AppCredential.app_id)
        .where(AppCredential.revoked_at.is_(None))
        .order_by(AppPrincipal.name, AppCredential.created_at)
    )
    return [
        Listed(c.id, app.name, organizations.get(app.id, []), app.status != "active", c.display_prefix, c.created_at, c.last_used_at)
        for c, app in rows.all()
    ]


async def credentials() -> list[Listed]:
    async with _session() as session:
        return await _credentials(session)


def name_of(wait: dict) -> str:
    """A short name for the list of this wait, for a person to type."""
    return hashlib.sha256(wait["id"].encode()).hexdigest()[:6]


async def confirm(list_name: str, keep: set, revoke: set) -> list[str]:
    """Ends the wait that this list belongs to, and no other. Gives what was wrong; then nothing was changed."""
    from letta.orm.app_security_managers import AppCredentialManager
    from letta.security.audit import AuditLogger, SecurityEventType

    async with _locked() as session:
        now = _as_wait(await _get(session, WAIT))
        if now is None or name_of(now) != list_name:
            return ["This is an old list: the server was put back again, or somebody else has confirmed. Please look at the list again."]
        valid = {c.id for c in await _credentials(session)}
        wrong = [f"not named: {i}" for i in sorted(valid - keep - revoke)]
        wrong += [f"unknown or already revoked: {plain(i)}" for i in sorted((keep | revoke) - valid)]
        wrong += [f"named for both: {i}" for i in sorted(keep & revoke)]
        if wrong:
            return wrong
        for credential in sorted(revoke):
            await AppCredentialManager().revoke(credential, session=session)
        await _put(session, WAIT, None)
        await AuditLogger().log(
            event_type=SecurityEventType.RESTORE_WAIT_ENDED,
            event_data={"kept": sorted(keep), "revoked": sorted(revoke)},
            scope="deployment",
            principal_scope=None,
            session=session,
        )
    return []


def plain(text) -> str:
    """A name can't write on the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))

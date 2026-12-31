"""What a turn does if the database can't say whether it was stopped, and what a failed migration may say."""

import types

import pytest
from sqlalchemy.exc import TimeoutError as PoolTimeout

from letta.errors import LettaServiceUnavailableError
from letta.schemas.enums import RunStatus
from tests.security.test_canary_order import _make_v3_agent


# what comes if the database doesn't answer: from the pool, from asyncpg itself, and from our own code around it
@pytest.mark.parametrize(
    "error", [PoolTimeout("no connection is free"), RuntimeError("generator didn't stop"), LettaServiceUnavailableError("away")]
)
@pytest.mark.parametrize(
    "failures, status, expected", [(1, RunStatus.cancelled, True), (1, RunStatus.running, False), (2, None, "an error")]
)
async def test_a_run_goes_on_only_if_it_is_known_not_to_be_stopped(monkeypatch, failures, status, expected, error):
    from letta.agents import letta_agent_v2
    from letta.security import principal_resume

    async def _at_once(seconds):
        pass

    async def _allowed(principal, organization):
        return True

    asked = []

    async def _the_run(run_id, actor):
        asked.append(run_id)
        if len(asked) <= failures:
            raise error
        return types.SimpleNamespace(status=status, principal_id=None)

    monkeypatch.setattr(letta_agent_v2.asyncio, "sleep", _at_once)
    monkeypatch.setattr(principal_resume, "principal_allowed", _allowed)
    agent = _make_v3_agent()
    agent.run_manager = types.SimpleNamespace(get_run_by_id=_the_run)
    if expected == "an error":
        with pytest.raises(type(error)):
            await agent._check_run_cancellation("run-1")
    else:
        assert await agent._check_run_cancellation("run-1") is expected
    assert len(asked) == 2


@pytest.mark.parametrize(
    "said",
    [
        "(pg8000.dbapi.ProgrammingError) {'S': 'ERROR', 'V': 'ERROR', 'C': '23514', 'M': 'check constraint \"c\" of relation \"t\" is violated by some row', "
        "'D': 'Failing row contains (a stored secret, null).', 't': 't', 'n': 'c', 'F': 'tablecmds.c'}",
        '(psycopg2.errors.CheckViolation) check constraint "c" of relation "t" is violated by some row\nDETAIL:  Failing row contains (a stored secret, null).\n',
        "(pg8000.dbapi.ProgrammingError) {'S': 'ERROR', 'D': 'a stored secret', cut off",
        "(pg8000.dbapi.DataError) {'S': 'ERROR', 'C': '22P02', 'M': 'invalid input syntax for type integer: \"a stored secret\"'}",
    ],
)
def test_a_failed_migration_names_the_reason_and_no_row(said):
    from letta.cli.migrate_cli import the_reason

    text = the_reason(
        f"Traceback (most recent call last):\n  File x\n{said}\n[SQL: ALTER TABLE t ADD CONSTRAINT c]\n(Background on this error)\n"
    )
    assert "a stored secret" not in text and text
    assert "check constraint" in text or "cut off" in said or "22P02" in text


async def test_a_session_is_given_out_once(monkeypatch):
    """The connection is made at the first question. If that fails, the caller gets one clear error, and no second session."""
    from letta.server.db import DatabaseRegistry

    with pytest.raises(LettaServiceUnavailableError):
        async with DatabaseRegistry().async_session():
            raise ConnectionRefusedError("the database is away")

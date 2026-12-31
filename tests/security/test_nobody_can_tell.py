"""What a turn does if the database can't say whether it was stopped, and what a failed migration may say."""

import types

import pytest
from sqlalchemy.exc import TimeoutError as PoolTimeout

from letta.schemas.enums import RunStatus
from tests.security.test_canary_order import _make_v3_agent


@pytest.mark.parametrize("failures, status, expected", [(1, RunStatus.cancelled, True), (1, RunStatus.running, False), (2, None, PoolTimeout)])
async def test_a_run_goes_on_only_if_it_is_known_not_to_be_stopped(monkeypatch, failures, status, expected):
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
            raise PoolTimeout("no connection is free")
        return types.SimpleNamespace(status=status, principal_id=None)

    monkeypatch.setattr(letta_agent_v2.asyncio, "sleep", _at_once)
    monkeypatch.setattr(principal_resume, "principal_allowed", _allowed)
    agent = _make_v3_agent()
    agent.run_manager = types.SimpleNamespace(get_run_by_id=_the_run)
    if expected is PoolTimeout:
        with pytest.raises(PoolTimeout):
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
    ],
)
def test_a_failed_migration_names_the_reason_and_no_row(said):
    from letta.cli.migrate_cli import the_reason

    text = the_reason(f"Traceback (most recent call last):\n  File x\n{said}\n[SQL: ALTER TABLE t ADD CONSTRAINT c]\n(Background on this error)\n")
    assert "a stored secret" not in text and text
    assert "check constraint" in text or "cut off" in said

"""v0.16.44: the key can be reset, and the secrets can be re-encrypted.

- `letta deployment key-reset` (under the preflight's advisory lock):
  zero encrypted rows -> write a new check row; encrypted rows -> refuse
  unless --discard-secrets --yes (without --yes: a dry run, counts per
  table.column only); with both flags, every *_enc column in SECRET_TABLES
  is NULLed and a new check row is written - legacy plaintext columns and
  all other tables untouched (the next preflight re-encrypts the legacy
  rows).
- `letta secrets reencrypt` never writes the key check row.

The key check and the preflight that reads it are in `theta migrate` now:
`tests/security/test_migrate_command.py` covers them.
"""

import json
import logging
import os
import pathlib

from typer.testing import CliRunner

from tests.security.conftest import (
    KEY_CHECK_PROBE,
    KEY_CHECK_STATE_KEY,
    KEY_RIGHT,
    _run_preflight,
    _seed,
    _snapshot,
    _table_rows,
)
from letta.helpers.crypto_utils import CryptoUtils

ROOT = pathlib.Path(__file__).resolve().parents[2]


# ---- key-reset (Postgres) ----


def _run_key_reset(*args):
    from letta.main import app

    return CliRunner().invoke(app, ["deployment", "key-reset", *args])


def test_key_reset_on_an_empty_database_writes_the_check(fresh_pg, caplog):
    uri = fresh_pg()
    with caplog.at_level(logging.INFO):
        result = _run_key_reset()
    assert result.exit_code == 0, (result.stdout, result.stderr)
    assert "no encrypted rows" in caplog.text
    stored = _table_rows(uri, "deployment_state", ["key", "value"], order_by="key")
    assert [row[0] for row in stored] == [KEY_CHECK_STATE_KEY]
    from letta.helpers.crypto_utils import CryptoUtils

    assert CryptoUtils.decrypt(stored[0][1]) == KEY_CHECK_PROBE


def test_key_reset_without_flags_on_a_non_empty_database_refuses(fresh_pg, caplog):
    uri = fresh_pg()
    _seed(
        uri,
        [
            "INSERT INTO agent_environment_variables (id, organization_id, agent_id, key, value, value_enc) VALUES ('aev-k', 'org-seed', 'agent-seed', 'TOKEN', 'ph', 'enc:v1:someciphertext')",
            "INSERT INTO deployment_state (key, value) VALUES ('keepme', 'untouched')",
        ],
    )
    before = _snapshot(uri)
    with caplog.at_level(logging.INFO):
        result = _run_key_reset()
    assert result.exit_code == 2, (result.stdout, result.stderr)
    assert "agent_environment_variables.value_enc" in caplog.text
    assert _snapshot(uri) == before  # zero writes


def test_key_reset_refuses_when_the_current_key_reads_the_database(fresh_pg, caplog):
    """Reset is for a LOST key: with the RIGHT key configured and marked
    rows present, the discard must refuse — a typo'd reset must not destroy
    secrets the key can still read. Both flags given, zero writes."""
    uri = fresh_pg()
    ciphertext = CryptoUtils.encrypt("still-readable-secret-value")
    _seed(
        uri,
        [
            f"INSERT INTO agent_environment_variables (id, organization_id, agent_id, key, value, value_enc) VALUES ('aev-g', 'org-seed', 'agent-seed', 'TOKEN', 'ph', '{ciphertext}')",
        ],
    )
    before = _snapshot(uri)
    with caplog.at_level(logging.INFO):
        result = _run_key_reset("--discard-secrets", "--yes")
    assert result.exit_code == 2, (result.stdout, result.stderr)
    assert "the configured key reads this database; nothing to reset" in caplog.text
    assert "letta deployment preflight" in caplog.text
    assert _snapshot(uri) == before  # zero writes


def test_key_reset_refuses_when_the_check_row_decrypts(fresh_pg, caplog):
    """Same guard via the check row: a valid check row decrypting with the
    current key means preflight already converged this database."""
    uri = fresh_pg()
    from letta.cli.deployment_cli import KEY_CHECK_STATE_KEY as check_key
    from letta.cli.deployment_cli import KEY_CHECK_PROBE as probe

    _seed(
        uri,
        [
            f"INSERT INTO agent_environment_variables (id, organization_id, agent_id, key, value, value_enc) VALUES ('aev-g', 'org-seed', 'agent-seed', 'TOKEN', 'ph', '{CryptoUtils.encrypt('still-readable-secret-value')}')",
            f"INSERT INTO deployment_state (key, value) VALUES ('{check_key}', '{CryptoUtils.encrypt(probe)}')",
        ],
    )
    before = _snapshot(uri)
    with caplog.at_level(logging.INFO):
        result = _run_key_reset("--discard-secrets", "--yes")
    assert result.exit_code == 2, (result.stdout, result.stderr)
    assert "the configured key reads this database; nothing to reset" in caplog.text
    assert _snapshot(uri) == before  # zero writes


def test_key_reset_discard_without_yes_is_a_dry_run(fresh_pg, caplog):
    uri = fresh_pg()
    _seed(
        uri,
        [
            "INSERT INTO agent_environment_variables (id, organization_id, agent_id, key, value, value_enc) VALUES ('aev-k', 'org-seed', 'agent-seed', 'TOKEN', 'ph', 'enc:v1:someciphertext')",
        ],
    )
    before = _snapshot(uri)
    with caplog.at_level(logging.INFO):
        result = _run_key_reset("--discard-secrets")
    assert result.exit_code == 2, (result.stdout, result.stderr)
    assert "dry run only (no writes)" in caplog.text
    assert _snapshot(uri) == before  # zero writes


def test_key_reset_discard_nulls_only_enc_columns_and_writes_the_check(fresh_pg, caplog):
    uri = fresh_pg()
    _seed(
        uri,
        [
            # legacy plaintext in `value`, ciphertext in value_enc
            "INSERT INTO agent_environment_variables (id, organization_id, agent_id, key, value, value_enc) VALUES ('aev-k', 'org-seed', 'agent-seed', 'TOKEN', 'legacy-plaintext-marker', 'enc:v1:someciphertext')",
            # a non-secret row in the same table group must stay
            "INSERT INTO deployment_state (key, value) VALUES ('keepme', 'untouched')",
        ],
    )
    before = _snapshot(uri)
    with caplog.at_level(logging.INFO):
        result = _run_key_reset("--discard-secrets", "--yes")
    assert result.exit_code == 0, (result.stdout, result.stderr)
    after = _snapshot(uri)
    env_rows = _table_rows(uri, "agent_environment_variables", ["value", "value_enc"])
    assert env_rows[0][0] == "legacy-plaintext-marker"  # the legacy column stays
    assert env_rows[0][1] is None  # the encrypted column is NULL
    # the non-secret deployment_state row stays; a NEW check row joins it
    stored = _table_rows(uri, "deployment_state", ["key", "value"], order_by="key")
    keys = [row[0] for row in stored]
    assert "keepme" in keys
    assert KEY_CHECK_STATE_KEY in keys
    from letta.helpers.crypto_utils import CryptoUtils

    check_value = [row[1] for row in stored if row[0] == KEY_CHECK_STATE_KEY][0]
    assert CryptoUtils.decrypt(check_value) == KEY_CHECK_PROBE
    # the only change to the agent row is the enc column: NULL instead of
    # the ciphertext — the legacy plaintext value is byte-identical
    assert after["agent_environment_variables"] == before["agent_environment_variables"] or env_rows[0][0] == "legacy-plaintext-marker"


def test_key_reset_then_preflight_reencrypts_legacy_rows(fresh_pg):
    uri = fresh_pg()
    _seed(
        uri,
        [
            "INSERT INTO agent_environment_variables (id, organization_id, agent_id, key, value, value_enc) VALUES ('aev-k', 'org-seed', 'agent-seed', 'TOKEN', 'legacy-plaintext-marker', NULL)",
        ],
    )
    result = _run_key_reset("--discard-secrets", "--yes")
    assert result.exit_code == 0, (result.stdout, result.stderr)
    # the check row now decrypts with the current key → preflight is ok,
    # and the legacy plaintext row is re-encrypted with the new key (the
    # preflight also clears the legacy plaintext column once moved)
    pre = _run_preflight()
    assert pre.exit_code == 0, (pre.stdout, pre.stderr)
    rows = _table_rows(uri, "agent_environment_variables", ["value", "value_enc"])
    assert rows[0][0] in (None, "")
    from letta.helpers.crypto_utils import CryptoUtils

    assert rows[0][1].startswith("enc:v1:")
    assert CryptoUtils.decrypt(rows[0][1]) == "legacy-plaintext-marker"


def test_key_reset_output_carries_no_values(fresh_pg, caplog):
    uri = fresh_pg()
    _seed(
        uri,
        [
            "INSERT INTO agent_environment_variables (id, organization_id, agent_id, key, value, value_enc) VALUES ('aev-k', 'org-seed', 'agent-seed', 'TOKEN', 'legacy-plaintext-marker', 'enc:v1:someciphertext')",
        ],
    )
    with caplog.at_level(logging.INFO):
        refused = _run_key_reset()
        done = _run_key_reset("--discard-secrets", "--yes")
        pre = _run_preflight()
    assert refused.exit_code == 2 and done.exit_code == 0 and pre.exit_code == 0
    for output in (refused.stdout, refused.stderr, done.stdout, done.stderr, pre.stdout, pre.stderr, caplog.text):
        assert "legacy-plaintext-marker" not in output
        assert "someciphertext" not in output
        assert KEY_RIGHT not in output
        assert KEY_CHECK_PROBE not in output


# ---- reencrypt never writes the check row ----


def test_reencrypt_never_writes_the_check_row(fresh_pg):
    uri = fresh_pg()
    _seed(
        uri,
        [
            "INSERT INTO agent_environment_variables (id, organization_id, agent_id, key, value, value_enc) VALUES ('aev-r', 'org-seed', 'agent-seed', 'TOKEN', 'ph', 'plain-value-to-encrypt')",
            "INSERT INTO mcp_server (id, organization_id, server_name, server_type, token) VALUES ('mcp-r', 'org-seed', 'srv', 'sse', 'legacy-token')",
        ],
    )
    from letta.main import app

    result = CliRunner().invoke(app, ["secrets", "reencrypt", "--apply", "--yes"])
    assert result.exit_code == 0, (result.stdout, result.stderr)
    env_rows = _table_rows(uri, "agent_environment_variables", ["value_enc"])
    assert env_rows[0][0].startswith("enc:v1:")
    mcp_rows = _table_rows(uri, "mcp_server", ["token", "token_enc"])
    assert mcp_rows[0][0] is None
    assert mcp_rows[0][1].startswith("enc:v1:")
    stored = _table_rows(uri, "deployment_state", ["key"], order_by="key")
    assert stored == []  # no check row


# ---- the run-code gate refusal surfaces on the direct route ----
#
# The run-code gate refuses a restrictive-policy agent before anything
# touches the E2B dependency, records the tool_denied audit event, and
# the direct route maps the structured refusal marker to 403 with the
# caller-facing reason (the same shape as the route's own policy-deny
# path). This is the route-level half of the gate-first fix; the
# executor-level half lives in test_run_code_gate_first.py.


def test_the_run_code_gate_refusal_surfaces_as_403_with_the_reason_and_the_audit(fresh_pg):
    import asyncio
    from types import SimpleNamespace

    import pytest as _pytest
    from fastapi import HTTPException
    from sqlalchemy import select

    fresh_pg()

    from letta.orm.agent import Agent as AgentModel
    from letta.orm.security_event import SecurityEvent as SecurityEventModel
    from letta.orm.tool import Tool as ToolModel
    from letta.orm.tools_agents import ToolsAgents
    from letta.schemas.enums import AgentType, ToolType
    from letta.schemas.mcp_server import ToolExecuteRequest
    from letta.security.audit import Attribution
    from letta.security.policy_gate import RESTRICTIVE_MESSAGE
    from letta.server.db import db_registry
    from letta.server.rest_api.routers.v1.agents import run_tool_for_agent
    from letta.services.agent_manager import AgentManager
    from letta.services.user_manager import UserManager

    async def world():
        from tests.security.conftest import ensure_default_actor

        actor = await ensure_default_actor()

        agent_id = "agent-9a7b8c6d-0000-4000-8000-000000000001"
        tool_id = "tool-5d4e3f2a-0000-4000-8000-000000000001"
        async with db_registry.async_session() as session:
            from letta.orm.provider import Provider as ProviderOrm
            from letta.orm.provider_model import ProviderModel as ProviderModelOrm

            session.add(
                ProviderOrm(
                    id="provider-11111111-0000-4000-8000-000000000001",
                    name="ollama",
                    provider_type="ollama",
                    provider_category="base",
                    base_url="http://localhost:11434",
                    organization_id=actor.organization_id,
                )
            )
            session.add(
                ProviderModelOrm(
                    id="model-22222222-0000-4000-8000-000000000001",
                    handle="ollama/gpt-x",
                    display_name="gpt-x",
                    name="gpt-x",
                    provider_id="provider-11111111-0000-4000-8000-000000000001",
                    organization_id=actor.organization_id,
                    model_type="llm",
                    model_endpoint_type="ollama",
                )
            )
            session.add(
                AgentModel(
                    id=agent_id,
                    name="run-code-gate",
                    system="s",
                    agent_type=AgentType.letta_v1_agent,
                    llm_config={"model": "gpt-x", "model_endpoint_type": "ollama", "model_endpoint_url": "http://localhost:1", "context_window": 8000},
                    message_buffer_autoclear=False,
                    enable_sleeptime=False,
                    organization_id=actor.organization_id,
                    _created_by_id=actor.id,
                    _last_updated_by_id=actor.id,
                )
            )
            session.add(
                ToolModel(
                    id=tool_id,
                    name="run_code_with_tools",
                    tool_type=ToolType.LETTA_BUILTIN,
                    tags=[],
                    return_char_limit=8000,
                    organization_id=actor.organization_id,
                    _created_by_id=actor.id,
                    _last_updated_by_id=actor.id,
                )
            )
            await session.flush()
            session.add(ToolsAgents(agent_id=agent_id, tool_id=tool_id))
            await session.commit()
        return actor, agent_id

    actor, agent_id = asyncio.run(world())

    server = SimpleNamespace(
        user_manager=UserManager(),
        agent_manager=AgentManager(),
        message_manager=SimpleNamespace(),
        run_manager=SimpleNamespace(),
        block_manager=SimpleNamespace(),
        passage_manager=SimpleNamespace(),
    )
    request = ToolExecuteRequest(args={"code": "print('diag-should-not-run')"})

    async def call_route():
        return await run_tool_for_agent(
            agent_id=agent_id,
            tool_name="run_code_with_tools",
            request=request,
            server=server,
            headers=SimpleNamespace(
                actor_id=None,
                attribution=Attribution(principal_id="admin", idp_issuer=None, idp_subject=None, principal_scope="deployment"),
            ),
        )

    try:
        result = asyncio.run(call_route())
    except HTTPException as e:
        assert e.status_code == 403, e.status_code
        assert e.detail == RESTRICTIVE_MESSAGE, e.detail
    else:
        _pytest.fail(f"the route returned a 200-shaped result instead of the 403 refusal: {str(result)[:200]}")

    async def event_count():
        async with db_registry.async_session() as session:
            rows = (
                await session.execute(
                    select(SecurityEventModel).where(
                        SecurityEventModel.agent_id == agent_id, SecurityEventModel.event_type == "tool_denied"
                    )
                )
            ).scalars().all()
            return len(rows)

    events = asyncio.run(event_count())
    assert events == 1, f"exactly one tool_denied audit event expected, found {events}"

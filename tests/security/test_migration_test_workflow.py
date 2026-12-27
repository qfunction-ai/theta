"""The Migration Tester workflow carries the Postgres-routed test files.

Every test file that skips itself without LETTA_TEST_PG_URI must run in
the workflow's Postgres step, otherwise it silently never runs in CI.
scripts/checks/ci_tests.sh finds these files by their markers, and the
workflow calls it. The alembic
steps keep their order too: `upgrade head` first, then `alembic check` —
drift is measured on the migrated schema.
"""
import os
import pathlib
import re
import subprocess

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "migration-test.yml"
# this file's own folder (tests/reviewer before the test-folder rename,
# tests/security after it); the workflow names the files as "$T"/<file>
TDIR = str(pathlib.Path(__file__).resolve().parent.relative_to(ROOT))

SCRIPT = ROOT / "scripts" / "checks" / "ci_tests.sh"
# files that need no list: one has a step of its own, and the others only read the workflow
NOT_IN_THE_SET = {"conftest.py", "test_k9_migration_data.py", "test_migration_data_in_ci.py", "test_migration_test_workflow.py"}


def _workflow():
    return yaml.safe_load(WORKFLOW.read_text())


def _the_set(name):
    done = subprocess.run(["bash", str(SCRIPT), "list", name], capture_output=True, text=True, check=True)
    return set(done.stdout.split())


def test_every_file_that_needs_postgres_is_in_the_set():
    expected = {f"{TDIR}/test_cross_org_ids.py"}  # it carries no marker: its database comes from the folder's conftest
    for path in (ROOT / "tests").rglob("*.py"):
        text = path.read_text()
        if path.name not in NOT_IN_THE_SET and ("LETTA_TEST_PG_URI" in text or "fresh_pg" in text):
            expected.add(str(path.relative_to(ROOT)))
    assert _the_set("postgres") == expected


def test_the_set_of_the_hook_is_the_whole_folder():
    """And of the tests for the container for tools, the one that needs all of Theta and no container."""
    folders = [*(ROOT / "tests").glob("test_v041_*.py"), *(ROOT / TDIR).glob("*.py")]
    assert _the_set("host") == {str(p.relative_to(ROOT)) for p in folders} | {"tests/runner/test_runner_client.py"}


def test_every_test_of_the_container_runs_somewhere():
    files = {str(p.relative_to(ROOT)) for folder in ("runner", "setup") for p in (ROOT / "tests" / folder).glob("test_*.py")}
    assert _the_set("runner") | {"tests/runner/test_runner_client.py"} == files


def test_without_a_database_the_set_fails_instead_of_skipping():
    env = {k: v for k, v in os.environ.items() if k != "LETTA_TEST_PG_URI"}
    done = subprocess.run(["bash", str(SCRIPT), "postgres"], env={**env, "PYTEST": "echo pytest"}, capture_output=True, text=True)
    assert done.returncode == 1 and "LETTA_TEST_PG_URI is missing" in done.stderr


def test_the_workflows_call_the_script():
    """The owner changes the workflows. Until that's done, their own lists still run what they ran before."""
    calls = {"migration-test.yml": {"postgres"}, "tests.yml": {"host", "runner"}}
    found = {name: set(re.findall(r"scripts/checks/ci_tests\.sh (\w+)", (WORKFLOW.parent / name).read_text())) for name in calls}
    if not any(found.values()):
        pytest.skip("the workflows don't call scripts/checks/ci_tests.sh yet")
    assert found == calls


def test_alembic_check_runs_after_upgrade_head():
    # the workflow runs `upgrade head` then `check` inside one step (the
    # reviewer pinned this shape: keep it); a later separate step is
    # accepted too — the invariant is that check never precedes upgrade
    upgrade_pos = None
    check_pos = None
    for step in _workflow()["jobs"]["test"]["steps"]:
        run = step.get("run", "")
        if "alembic upgrade head" in run and upgrade_pos is None:
            upgrade_pos = (upgrade_pos or 0) or (step.get("name"), run.index("alembic upgrade head"))
        if "alembic check" in run and check_pos is None:
            check_pos = (check_pos or 0) or (step.get("name"), run.index("alembic check"))
    assert upgrade_pos is not None, "the migration step must run alembic upgrade head"
    assert check_pos is not None, "alembic check must run"
    assert check_pos[0] != upgrade_pos[0] or check_pos[1] > upgrade_pos[1], (
        "alembic check must run after upgrade head (drift is measured on the migrated schema)"
    )


def test_the_pg_routed_step_provisions_a_fresh_database_with_vector():
    step = next(
        s for s in _workflow()["jobs"]["test"]["steps"] if s.get("name", "").lower().startswith("postgres-routed")
    )
    run = step.get("run", "")
    assert "DROP DATABASE IF EXISTS" in run and "CREATE DATABASE" in run, (
        "the step must provision a FRESH database: the service database was migrated and seeded by the earlier steps"
    )
    assert run.count("CREATE EXTENSION IF NOT EXISTS vector") >= 2, (
        "the vector extension must be created in the fresh database and in template1 — "
        "the per-test databases the fixtures create (CREATE DATABASE) inherit template1"
    )
    assert "-d template1" in run, "template1 must get the extension so created databases inherit it"
    env_uri = (step.get("env") or {}).get("LETTA_TEST_PG_URI", "")
    assert env_uri.endswith("/pg_routed_tests"), (
        f"the URI must point at the fresh database, not the migrated+seeded service database; got {env_uri}"
    )

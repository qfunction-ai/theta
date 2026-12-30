"""There's one way to run Theta in containers: `Dockerfile` and `deploy/compose.yaml`. The single container that ran everything as root is gone, with
its start script, its Compose files and its database scripts."""

import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
GONE = """Dockerfile.containers letta-entrypoint.sh gosu-shim.sh compose.yaml dev-compose.yaml development.compose.yml docker-compose-vllm.yaml nginx.conf
init.sql otel db scripts/docker-compose.yml scripts/pack_docker.sh scripts/wait_for_service.sh letta/server/startup.sh letta/server/encryption_key.sh
letta/server/maintenance.py scripts/smoke/docker-compose.smoke.yml scripts/smoke/docker-compose.e1-override.yml
scripts/smoke/docker-compose.k8-override.yml scripts/smoke/upg_witness.sh scripts/smoke/pg15_upgrade_witness.sh scripts/smoke/pg_password_witness.sh
scripts/smoke/backup_witness.sh scripts/smoke/e1_secrets_witness.sh scripts/witness/v041_pg_upgrade.sh""".split()
# notes about older versions, and an export of an agent that quotes a list of files
OLD_TEXTS = ("plans/", "tests/test_agent_files/")


def files():
    listed = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout.split("\n")
    return [name for name in listed if name and not name.startswith(OLD_TEXTS) and (ROOT / name).is_file()]


@pytest.mark.parametrize("name", GONE)
def test_it_is_gone(name):
    assert not (ROOT / name).exists()


def test_nobody_names_a_file_that_is_gone():
    """Neither the code, nor the documents, nor a comment. `compose.yaml` alone is a name that others have, too."""
    names = [name for name in GONE if name not in ("compose.yaml", "db", "otel")] + ["otel-collector-config", "start-otel-collector"]
    pattern = re.compile("|".join(re.escape(name) for name in names) + r"|(?<![\w/.-])startup\.sh|(?<![\w/])encryption_key\.sh")
    found = {}
    for name in files():
        if Path(name) == Path(__file__).relative_to(ROOT):
            continue
        try:
            text = (ROOT / name).read_text()
        except UnicodeDecodeError:
            continue
        if hits := sorted(set(pattern.findall(text))):
            found[name] = hits
    assert not found, found


def test_the_image_is_the_one_with_a_user_for_each_job():
    text = (ROOT / "Dockerfile").read_text()
    assert "theta-server" in text and "theta-tools" in text
    assert not re.search(r"postgresql-|redis-server|otelcol|gosu|nodejs", text), "each of them is a container of its own, or gone"
    assert "/data/letta" not in text


def test_each_script_that_a_workflow_runs_is_there():
    for workflow in (ROOT / ".github/workflows").glob("*.yml"):
        for name in re.findall(r"(?<![\w/])scripts/[\w./-]+\.(?:sh|py)", workflow.read_text()):
            assert (ROOT / name).is_file(), f"{workflow.name} runs {name}"


def test_no_other_compose_file_starts_theta():
    for name in files():
        if not name.endswith((".yml", ".yaml")) or name.startswith((".github/", "deploy/")):
            continue
        try:
            content = yaml.safe_load((ROOT / name).read_text())
        except yaml.YAMLError:
            continue
        for service in ((content or {}).get("services") or {}).values() if isinstance(content, dict) else ():
            image = str((service or {}).get("image", ""))
            assert not re.search(r"qfunction-ai/(theta|letta-local)|SMOKE_IMAGE", image), name


@pytest.mark.parametrize("name", ["README.md", "docs/backup-restore.md", "CONTRIBUTING.md"])
def test_the_documents_describe_the_new_containers(name):
    text = (ROOT / name).read_text()
    assert not re.search(r"docker run[^\n]*(\\\n[^\n]*)*ghcr\.io/qfunction-ai/theta", text), "the single container"
    assert "single-container" not in text and "single container" not in text
    if name != "CONTRIBUTING.md":
        assert "deploy/compose.yaml" in text


def test_the_quick_start_is_two_commands():
    """No password to make up, nothing to set: the first container makes what's needed."""
    text = (ROOT / "README.md").read_text()
    assert re.search(r"docker compose -f deploy/compose\.yaml -f deploy/compose\.override\.yaml up -d --wait", text)
    assert re.search(r"exec (-T )?theta-server cat /secrets/admin", text), "how to get the password"


def test_the_first_lines_of_a_quick_start_warn_about_nothing_old():
    text = (ROOT / "README.md").read_text()
    assert not re.search(r"-v [\w-]+:/data/letta\b", text)


def test_the_postgres_for_the_tests_is_the_one_of_the_containers():
    """scripts/checks/with_postgres.sh reads its image from the Compose file. A program in the place of Docker shows which one it takes."""
    import os
    import subprocess
    import tempfile

    import yaml

    image = yaml.safe_load((ROOT / "deploy/compose.yaml").read_text())["services"]["theta-db"]["image"]
    with tempfile.TemporaryDirectory() as folder:
        docker = Path(folder) / "docker"
        docker.write_text('#!/bin/sh\nfor last; do :; done\n[ "$1" != run ] || { echo "$last" > "$0.said"; exit 7; }\n')
        docker.chmod(0o755)
        env = {"PATH": f"{folder}:{os.environ['PATH']}"}
        done = subprocess.run(
            ["bash", str(ROOT / "scripts/checks/with_postgres.sh"), "true"], env=env, capture_output=True, text=True, timeout=30
        )
        assert done.returncode == 7 and (Path(folder) / "docker.said").read_text().strip() == image, done.stderr

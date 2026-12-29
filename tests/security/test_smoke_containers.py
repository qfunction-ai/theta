"""The smoke test runs against the containers that a product gets: the same Compose file, with nothing about its safety changed."""

import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
SMOKE = ROOT / "scripts/smoke/smoke_test.sh"
SECOND = ROOT / "scripts/smoke/containers.smoke.yaml"
# what the smoke test may add to the product's file: an address on this machine, and settings of the server
MAY_ADD = {"ports", "environment", "extra_hosts"}
MAY_SET = {"LETTA_ADMIN_DATA_PLANE", "VLLM_API_BASE", "VLLM_API_KEY", "OLLAMA_BASE_URL", "LETTA_LANDLOCK_TCP_CONNECT_PORTS"}
# 32 looked at a program that the new image doesn't have
GONE = {"32"}
CHECKS = """1 2 3 4 4.5 4.7 4.9 4.95 5 6a 6b 6c 7 7b 8 16 17 18 19 20 20a 21 23 23b 24 25 26 26d 27.0 27.1 27.2 27.3 27.4 27.5 28a 28b 28c 29 30
31a 31b 33 34 35.0 35.1 35.2 35.3 35.4 35.5 35.6 36.1 36.2 36.3 36.4 36.4b 36.5 36.6 36.7 37 38""".split()


def script():
    return SMOKE.read_text()


def code():
    """Without the lines that are only a comment."""
    return "\n".join(line for line in script().splitlines() if not line.lstrip().startswith("#"))


def test_it_starts_the_file_that_a_product_gets():
    assert "deploy/compose.yaml" in code() and "containers.smoke.yaml" in code()
    assert "docker-compose.smoke.yml" not in script(), "that's the old container"


def test_the_second_file_changes_nothing_about_the_safety():
    services = yaml.safe_load(SECOND.read_text())
    assert set(services) <= {"services"}, "no networks, volumes or secrets of its own"
    assert set(services["services"]) == {"theta-server"}, "the other containers run as a product gets them"
    server = services["services"]["theta-server"]
    assert set(server) <= MAY_ADD, set(server) - MAY_ADD
    environment = server.get("environment", {})
    names = set(environment) if isinstance(environment, dict) else {entry.split("=", 1)[0] for entry in environment}
    assert names <= MAY_SET, names - MAY_SET
    for port in server["ports"]:
        assert isinstance(port, str) and port.startswith("127.0.0.1:") and port.endswith(":8283"), port


@pytest.mark.parametrize(
    "old",
    [
        r"exec -T (-e \S+ )*letta\b",
        r"logs [^|\n]*\bletta\b",
        r"ps -a?q letta\b",
        r"force-recreate letta\b",
        r"port letta\b",
        r"/data/letta",
        r"pg_password",
        r"psql -h localhost",
        r"printenv LETTA_SERVER_PASSWORD",
        r"otelcol",
        r"startup\.sh",
        r"smoke-test-password",
    ],
)
def test_nothing_of_the_old_container_is_left(old):
    found = [line.strip()[:120] for line in code().splitlines() if re.search(old, line)]
    assert not found, found


def test_no_check_disappears():
    text = code()
    lost = [
        number
        for number in CHECKS
        if not re.search(rf'\b(ok|bad|mark_invalid|skip) "(check )?{re.escape(number)}(?![\w])', text) and f'"{number}' not in text
    ]
    assert not lost, f"these checks have no verdict any more: {lost}"
    assert not re.search(r'\b(ok|bad) "32(?![\w.])', text)


def test_it_asks_the_check_of_the_containers():
    lines = [line for line in code().splitlines() if "scripts/checks/containers.py" in line or "/checks/containers.py" in line]
    assert any("--project" in line for line in lines), "containers.py has to look at the containers of the smoke test"


def test_it_waits_until_every_container_is_healthy():
    assert re.search(r"up (-d )?.*--wait\b", code()), "compose up --wait ends when all are healthy, or fails"


def test_no_password_is_an_argument():
    for line in code().splitlines():
        assert not re.search(r"(-e|--env) \w*(PASSWORD|SECRET|_KEY)\w*=", line), line.strip()[:120]
        assert not re.search(r"PGPASSWORD=\S", line), line.strip()[:120]


def test_it_removes_its_own_containers_only():
    text = code()
    assert not re.search(r"docker (system|volume|image|builder|network|container) prune", text)
    downs = [line for line in text.splitlines() if re.search(r"\bdown\b.*(-v|--volumes)", line)]
    assert downs, "it has to clean up after itself"
    project = re.search(r"-p[ =]\"?(\$\{?\w+\}?|[\w-]+)", text)
    assert project, "a project of its own, with a fixed name"


def test_it_refuses_when_its_project_exists_already():
    """Somebody could have started one by hand: it's not the script's to delete."""
    assert re.search(r"docker (compose ls|ps -a|container ls -a)", code())


def test_its_own_test_passes_without_docker():
    done = subprocess.run(
        ["bash", str(SMOKE)],
        capture_output=True,
        text=True,
        timeout=300,
        cwd=ROOT,
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "SMOKE_SELF_TEST": "1", "HOME": "/tmp"},
    )
    assert done.returncode == 0, done.stdout[-1500:] + done.stderr[-500:]


def test_the_script_is_correct_bash():
    done = subprocess.run(["bash", "-n", str(SMOKE)], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_each_question_goes_to_the_server_that_runs():
    """The first one has ended when the second one starts. A question to the wrong one fails, or worse, is answered by nobody and counts as fine."""
    text = script()
    start = text.index("# 36.3-36.5: the app-principal sample")
    functions = text.index("# v0.16.38: the smoke server runs in SECURE mode")
    before, after = text[functions:start], text[start:]
    assert not re.search(r"deny_compose|deny_ask_db|DENY_BASE", before)
    after = after[after.index("\ncompose down -v") + len("\ncompose down -v") :]
    for line in after.splitlines():
        if line.lstrip().startswith("#"):
            continue
        assert not re.search(r"(?<![\w-])(compose|in_server|in_tools|server_log|ask_db) |\$\{BASE\}", line), line.strip()[:120]
        if "DENY_BASE}" in line and "curl" in line:
            assert "command curl" in line, f"the function `curl` adds the password of the first server: {line.strip()[:100]}"

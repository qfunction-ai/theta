"""`deploy/compose.yaml`: the containers of Theta, who they are, what they may do, and whom they can reach.

A product runs this file unchanged, beside its own or included in it. So whatever may differ comes from outside, and nothing in it has a name that
another file could use, too. That the containers really run like this is checked by scripts/checks/containers.py on the running ones.
"""

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parents[2]
FILE = ROOT / "deploy" / "compose.yaml"
OVERRIDE = FILE.with_name("compose.override.yaml")
ONCE = {"theta-setup", "theta-migrate"}
ALWAYS = {"theta-db", "theta-redis", "theta-server", "theta-tools", "theta-audit"}
USERS = {
    "theta-setup": 0,
    "theta-tools": 0,
    "theta-server": 21001,
    "theta-audit": 21002,
    "theta-migrate": 21003,
    "theta-db": 999,
    "theta-redis": 999,
}
RIGHTS = {"theta-setup": {"CHOWN"}, "theta-tools": {"SETUID", "SETGID"}}
NETWORKS = {
    "theta-setup": set(),
    "theta-db": {"theta-data"},
    "theta-redis": {"theta-data"},
    "theta-migrate": {"theta-data"},
    "theta-audit": {"theta-data"},
    "theta-server": {"theta-data", "theta-api", "theta-out"},
    "theta-tools": {"theta-tools"},
}
# volume: {service: may it write?}
VOLUMES = {
    "theta-keys": {"theta-setup": True},
    "theta-secrets-server": {"theta-setup": True, "theta-server": False},
    "theta-secrets-migrate": {"theta-setup": True, "theta-migrate": False},
    "theta-secrets-audit": {"theta-setup": True, "theta-audit": False},
    "theta-secrets-database": {"theta-setup": True, "theta-db": False},
    "theta-secrets-redis": {"theta-setup": True, "theta-redis": False},
    "theta-database": {"theta-db": True},
    "theta-state": {"theta-server": True},
    "theta-agent-files": {"theta-server": True, "theta-tools": False},
    "theta-tools-socket": {"theta-server": False, "theta-tools": True},
    "theta-audit-state": {"theta-audit": True},
}


def filled(text, env=None):
    """What Compose makes of ${NAME}, ${NAME:-default} and ${NAME:?message}"""
    env = env or {}

    def one(match):
        name, kind, rest = match[1], match[2], match[3]
        if env.get(name):
            return env[name]
        assert kind != ":?", f"{name} has to be set, so the file doesn't start by itself"
        return filled(rest or "", env)

    before = None
    while before != text:
        before, text = text, re.sub(r"\$\{(\w+)(?:(:-|:\?|-)((?:[^{}]|\{[^{}]*\})*))?\}", one, text)
    return text


@pytest.fixture(scope="module")
def compose():
    return yaml.safe_load(filled(FILE.read_text()))


@pytest.fixture(scope="module")
def services(compose):
    return compose["services"]


def env_of(service):
    env = service.get("environment") or {}
    return dict(e.split("=", 1) if "=" in e else (e, None) for e in env) if isinstance(env, list) else env


def mounts_of(service):
    """{volume: (path, may it write?)}"""
    found = {}
    for mount in service.get("volumes") or []:
        if isinstance(mount, str):
            source, target, *mode = mount.split(":")
            found[source] = (target, "ro" not in (mode or [""])[0].split(","))
        else:
            assert mount["type"] == "volume", mount
            found[mount["source"]] = (mount["target"], not mount.get("read_only"))
    return found


each = pytest.mark.parametrize("name", sorted(ONCE | ALWAYS))


# --- names ---------------------------------------------------------------------------------------------------------------------


def test_the_containers(services):
    assert set(services) == ONCE | ALWAYS


def test_no_name_that_another_file_could_have(compose):
    """A product's file with a service `db` or a network `data` would be mixed with ours without a word."""
    assert "name" not in compose
    for kind in ("services", "networks", "volumes"):
        assert all(name.startswith("theta-") for name in compose[kind])
    assert not [s for s in compose["services"].values() if {"container_name", "hostname"} & set(s)], "two products can run on one machine"
    for kind in ("networks", "volumes"):
        assert not [n for n, v in compose[kind].items() if v and ("name" in v or v.get("external"))]


def test_nothing_has_to_be_set():
    """`docker compose up` works at once. Passwords and keys are made by the first container."""
    filled(FILE.read_text())


# --- what each of them may do --------------------------------------------------------------------------------------------------------


@each
def test_the_user(services, name):
    user = str(services[name]["user"]).split(":")[0]
    assert user == str(USERS[name]), "a number, and in the file: it can be checked, and nobody has to trust an image"


@each
def test_rights(services, name):
    s = services[name]
    assert s["cap_drop"] == ["ALL"] and set(s.get("cap_add") or []) == RIGHTS.get(name, set())
    assert s["read_only"] is True and "no-new-privileges:true" in s["security_opt"]
    assert not [o for o in s["security_opt"] if "unconfined" in o]
    open_doors = {
        "privileged",
        "devices",
        "pid",
        "ipc",
        "userns_mode",
        "cgroup",
        "cgroup_parent",
        "device_cgroup_rules",
        "sysctls",
        "volumes_from",
        "links",
        "extra_hosts",
        "group_add",
        "runtime",
    }
    assert not open_doors & set(s), "tell me why, and it becomes an exception with a reason"
    assert s.get("network_mode") in ((None,) if NETWORKS[name] else ("none",))


@each
def test_limits(services, name):
    s = services[name]
    assert s["mem_limit"] and int(s["pids_limit"]) >= 32
    options = s["logging"]["options"]
    assert options["max-size"] and int(options["max-file"]) >= 2, "or the logs fill the machine one day"
    for tmpfs in [s["tmpfs"]] if isinstance(s.get("tmpfs"), str) else s.get("tmpfs") or []:
        assert re.search(r"[:,]size=\d", tmpfs), tmpfs


@each
def test_it_starts_again_or_only_once(services, name):
    assert services[name]["restart"] == ("no" if name in ONCE else "unless-stopped")


def test_the_places_for_tools(services):
    """The runner shares its limit of processes out, and refuses to start if it's too small."""
    s = services["theta-tools"]
    env, places = env_of(s), int(env_of(s)["THETA_TOOLS_AT_ONCE"])
    assert int(s["pids_limit"]) >= 1 + 2 * places + 64 + 40 * places
    first = int(env["THETA_TOOLS_UID"])
    disks = dict(t.split(":", 1) for t in s["tmpfs"] if t.startswith(env["THETA_TOOLS_WORK"]))
    assert set(disks) == {f"{env['THETA_TOOLS_WORK']}/{user}" for user in range(first, first + places)}, (
        "a disk for each: one tool that fills a common one stops the tools of all others"
    )
    for options in disks.values():
        assert re.search(r"\bsize=\d+m\b", options) and "nr_inodes=" in options, "a tool could use up the names of files, too"
        assert "mode=1733" in options and "uid=" not in options, "the tool may not close its own disk for the next one"
    megabytes = sum(int(re.search(r"size=(\d+)m", options)[1]) for options in disks.values())
    assert megabytes * 2 <= 4096 == int(re.search(r":-(\d+)g", RAW_TOOLS_MEMORY)[1]) * 1024, "what lies on them counts as memory"
    assert first >= 10_000, "a user of the machine with the same number would share the limit of processes with a tool"
    assert str(env["THETA_TOOLS_CALLER_UID"]) == "21001" and not {*range(first, first + places)} & set(USERS.values())


# --- whom they can reach ---------------------------------------------------------------------------------------------------------------


@each
def test_networks(services, name):
    networks = services[name].get("networks") or []
    assert set(networks) == NETWORKS[name]


def test_the_networks_themselves(compose):
    networks = compose["networks"]
    assert set(networks) == {"theta-data", "theta-api", "theta-out", "theta-tools"}
    data = networks["theta-data"]
    assert data["internal"] is True and data["driver_opts"]["com.docker.network.bridge.gateway_mode_ipv4"] == "isolated", (
        "internal alone still reaches the machine"
    )
    api = networks["theta-api"]
    assert api["internal"] is True and api["driver_opts"] == data["driver_opts"], (
        "it's the way for a product to the server, and for nothing else"
    )


def test_no_open_port(services):
    """A product joins the network `theta-api`. compose.override.yaml opens the port for somebody who tries Theta, on this machine only."""
    assert not [n for n, s in services.items() if s.get("ports") or s.get("expose")]
    more = yaml.safe_load(filled(OVERRIDE.read_text()))
    assert set(more) == {"services"} and set(more["services"]) == {"theta-server"} and set(more["services"]["theta-server"]) == {"ports"}
    assert more["services"]["theta-server"]["ports"] == ["127.0.0.1:8283:8283"]


# --- what they hold --------------------------------------------------------------------------------------------------------------------------


def test_volumes(compose, services):
    found = {}
    for name, service in services.items():
        for volume, (_, writes) in mounts_of(service).items():
            found.setdefault(volume, {})[name] = writes
    assert found == VOLUMES and set(compose["volumes"]) == set(VOLUMES), (
        "no folder of the machine, no socket of Docker, and no secret for one who doesn't need it"
    )


SECRET = re.compile(r"PASSWORD|SECRET(?!S$)|_KEY|TOKEN|CREDENTIAL")
# not the keys of other providers: a product often has OPENAI_API_KEY in its `.env`, for itself. Who wants Theta to have it says so in a second file
FROM_OUTSIDE = {"theta-server": {"VLLM_API_KEY"}}
RAW_TOOLS_MEMORY = re.search(r"mem_limit: (\$\{THETA_TOOLS_MEMORY:-\d+g\})", FILE.read_text())[1]


@each
def test_no_secret_in_a_variable(services, name):
    """`docker inspect` shows every variable. Each secret is a file, in a folder that only its reader gets."""
    paths = [path for path, _ in mounts_of(services[name]).values()]
    for key, value in env_of(services[name]).items():
        if SECRET.search(key) and key not in FROM_OUTSIDE.get(name, set()):
            assert key.endswith("_FILE") and any(str(value).startswith(path + "/") for path in paths), key
        elif key in FROM_OUTSIDE.get(name, set()):
            assert not value, "empty, unless somebody sets it"


def test_the_tools_hold_nothing(services):
    s = services["theta-tools"]
    assert not [k for k in env_of(s) if SECRET.search(k)] and not {"env_file", "secrets", "configs"} & set(s)
    assert {k.split("_")[0] for k in env_of(s)} <= {"THETA", "LETTA"}


def test_the_redis_saves_nothing(services):
    """Its data is a cache: it is not worth keeping, and nothing of it is kept."""
    s = services["theta-redis"]
    command = " ".join(s["command"])
    assert 'save ""' in command, "the database of the cache is never written to disk"
    # the only volume it has is the one with its password
    assert set(mounts_of(s)) == {"theta-secrets-redis"}


def test_who_reads_which_secret(services):
    def files(name):
        return {k: Path(v).name for k, v in env_of(services[name]).items() if k.endswith("_FILE")}

    server, migrate, audit = files("theta-server"), files("theta-migrate"), files("theta-audit")
    assert server == {
        "LETTA_PG_PASSWORD_FILE": "database_server",
        "LETTA_REDIS_PASSWORD_FILE": "redis",
        "LETTA_ENCRYPTION_KEY_FILE": "encryption_key",
        "LETTA_SERVER_PASSWORD_FILE": "admin",
    }
    assert migrate == {
        "LETTA_PG_PASSWORD_FILE": "database_owner", "LETTA_ENCRYPTION_KEY_FILE": "encryption_key", "LETTA_PG_SERVER_PASSWORD_FILE": "database_server", "LETTA_PG_AUDIT_PASSWORD_FILE": "database_audit",
    }  # fmt: skip
    assert audit == {"LETTA_PG_PASSWORD_FILE": "database_audit"}
    logins = {n: env_of(services[n]) for n in ("theta-server", "theta-migrate", "theta-audit")}
    database = env_of(services["theta-db"])["POSTGRES_DB"]
    assert {e["LETTA_PG_DB"] for e in logins.values()} == {database} and {e["LETTA_PG_HOST"] for e in logins.values()} == {"theta-db"}
    assert {n: e["LETTA_PG_USER"] for n, e in logins.items()} == {
        "theta-server": f"theta_server_{database}",  # `theta migrate` makes these two, and names them after the database
        "theta-audit": f"theta_audit_{database}",
        "theta-migrate": env_of(services["theta-db"])["POSTGRES_USER"],
    }


def test_what_each_one_runs(services):
    def command(name):
        given = services[name]["command"]
        return given if isinstance(given, str) else " ".join(given)

    assert command("theta-setup").endswith("/app/letta/bin/setup_secrets.py")
    assert command("theta-migrate") == "theta migrate"
    assert command("theta-tools").endswith("/app/letta/bin/tools_runner.py")
    assert command("theta-audit").endswith("-m letta.database.audit_log")
    folder = env_of(services["theta-audit"])["THETA_AUDIT_FOLDER"]
    assert folder == mounts_of(services["theta-audit"])["theta-audit-state"][0]
    assert f"{folder}/last.json" in " ".join(services["theta-audit"]["healthcheck"]["test"]), (
        "it's written anew at each round, so its age says whether the process works"
    )


def test_what_comes_from_outside_has_a_name_that_is_ours():
    """Compose also reads the variables of the shell and of a product's `.env`. A `POSTGRES_USER` there is meant for another database."""
    names = set(re.findall(r"\$\{(\w+)", FILE.read_text()))
    others = {"VLLM_API_BASE", "OLLAMA_BASE_URL"} | FROM_OUTSIDE["theta-server"]
    assert not {n for n in names if not n.startswith(("THETA_", "LETTA_"))} - others
    assert others <= names, "without its address, nobody reaches the model server"


def test_the_operator_can_accept_an_older_kernel(services):
    """The server says it in its report, and the container of the tools decides."""
    for name in ("theta-server", "theta-tools"):
        assert "LETTA_ALLOW_LANDLOCK_ABI_BELOW_3" in env_of(services[name]), name


def test_the_server_comes_before_the_tools(services):
    assert services["theta-tools"]["cpu_shares"] < 1024 and "cpu_shares" not in services["theta-server"]


def test_the_file_says_what_it_needs():
    assert "Docker 28" in FILE.read_text()[:600]


def test_each_variable_is_one_that_the_code_reads(services):
    """A name with a mistake in it is no error for anybody: the setting just doesn't work."""
    from pydantic_settings import BaseSettings

    import letta.settings  # noqa: F401

    def all_of(kind):
        return {kind, *(k for direct in kind.__subclasses__() for k in all_of(direct))}

    known = {f"{k.model_config.get('env_prefix', '')}{field}".upper() for k in all_of(BaseSettings) for field in k.model_fields}
    code = "\n".join(p.read_text(errors="replace") for p in (ROOT / "letta").rglob("*.py"))
    for name in ONCE | ALWAYS - {"theta-db", "theta-redis"}:
        assert not [k for k in env_of(services[name]) if k not in known and k not in code], name
    files = mounts_of(services["theta-server"])["theta-agent-files"][0]
    assert env_of(services["theta-server"])["LETTA_FILE_PERSISTENCE_AGENT_FILES_DIR"] == files, "or the tools look for them in vain"


def test_no_password_in_a_command(services):
    """`ps` on the machine shows each command, with what stood in for $(...)."""
    for name, service in services.items():
        given = [*(service.get("command") or []), *(service.get("entrypoint") or []), *service.get("healthcheck", {}).get("test", [])]
        words = " ".join(given)
        assert not re.search(r"(--requirepass|-a|--pass|-p)\s+\S*\$\$?\(", words), name


def test_the_setup_knows_the_same_users(services):
    uids = json.loads(env_of(services["theta-setup"])["THETA_UIDS"])
    assert uids == {"server": 21001, "audit": 21002, "migrate": 21003, "database": 999, "redis": 999}
    base = env_of(services["theta-setup"])["THETA_SETUP_FOLDER"]
    assert {v: p for v, (p, _) in mounts_of(services["theta-setup"]).items()} == {
        "theta-keys": f"{base}/keys", **{f"theta-secrets-{n}": f"{base}/{n}" for n in ("server", "migrate", "audit", "database", "redis")}
    }  # fmt: skip


def test_the_server_and_the_tools_agree(services):
    """The same list of ports on both sides, and the same socket."""
    server, tools = env_of(services["theta-server"]), env_of(services["theta-tools"])
    assert server["THETA_TOOLS_SOCKET"].startswith(mounts_of(services["theta-server"])["theta-tools-socket"][0] + "/")
    assert tools["THETA_TOOLS_SOCKET"].startswith(mounts_of(services["theta-tools"])["theta-tools-socket"][0] + "/")
    text = yaml.safe_load(FILE.read_text())["services"]
    name = "LETTA_LANDLOCK_TCP_CONNECT_PORTS"
    assert env_of(text["theta-server"])[name] == env_of(text["theta-tools"])[name] and "${" in env_of(text["theta-tools"])[name]
    assert (
        str(tools["THETA_API_PORT"]) == "8283" and tools["THETA_AGENT_FILES"] == mounts_of(services["theta-tools"])["theta-agent-files"][0]
    )


# --- the order ---------------------------------------------------------------------------------------------------------------------------------


def test_the_order(services):
    def waits(name):
        return {other: how["condition"] for other, how in (services[name].get("depends_on") or {}).items()}

    done, healthy = "service_completed_successfully", "service_healthy"
    assert waits("theta-setup") == {} and waits("theta-tools") == {}
    assert waits("theta-db") == waits("theta-redis") == {"theta-setup": done}
    assert waits("theta-migrate") == {"theta-setup": done, "theta-db": healthy}
    assert waits("theta-server") == {"theta-migrate": done, "theta-redis": healthy}, (
        "without the tools' container it starts, and tools answer with a clear error"
    )
    assert waits("theta-audit") == {"theta-migrate": done}


@pytest.mark.parametrize("name", sorted(ALWAYS))
def test_health(services, name):
    """A product's installer asks all of them from outside with `docker compose ps`."""
    check = services[name]["healthcheck"]
    assert check["test"][0] in ("CMD", "CMD-SHELL") and "start_period" in check
    assert name != "theta-server" or "/v1/health/" in " ".join(check["test"]), "only the server itself knows whether it answers"
    assert "secrets" not in " ".join(check["test"][1:]) or name in ("theta-redis",), (
        "a password in a command shows in the list of processes"
    )


def test_the_tools_can_be_left_out():
    """A product whose tools all run in its own program doesn't need the container that is root."""
    text = FILE.read_text()
    tools = yaml.safe_load(filled(text, {"THETA_TOOLS_CONTAINERS": "0"}))["services"]["theta-tools"]
    assert str(tools["scale"]) == "0" and str(yaml.safe_load(filled(text))["services"]["theta-tools"]["scale"]) == "1"


# --- the images ------------------------------------------------------------------------------------------------------------------------------------


def test_images(services):
    version = re.search(r'^version = "(.+)"', (ROOT / "pyproject.toml").read_text(), re.M)[1]
    ours = {n: s["image"] for n, s in services.items() if n not in ("theta-db", "theta-redis")}
    assert len(set(ours.values())) == 1 and next(iter(ours.values())).endswith(f":{version}"), "one image for all of ours"
    for name in ("theta-db", "theta-redis"):
        assert re.fullmatch(r"[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}", services[name]["image"]), name
    other = "example.org/theta@sha256:" + "a" * 64
    changed = yaml.safe_load(filled(FILE.read_text(), {"THETA_IMAGE": other}))["services"]
    assert {s["image"] for n, s in changed.items() if n in ours} == {other}, "an installer without the internet names its own"
    assert not [n for n, s in services.items() if "build" in s or s.get("pull_policy") == "always"]


# --- as Compose reads it ---------------------------------------------------------------------------------------------------------------------------------

has_compose = pytest.mark.skipif(
    not shutil.which("docker") or subprocess.run(["docker", "compose", "version"], capture_output=True).returncode != 0,
    reason="needs docker compose (no running Docker)",
)


def config(*files, folder, **env):
    command = ["docker", "compose", *(x for f in files for x in ("-f", str(f))), "config", "--format", "json"]
    done = subprocess.run(
        command,
        capture_output=True,
        text=True,
        cwd=folder,
        env={"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/"), **env},
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert "warn" not in done.stderr.lower(), done.stderr
    return json.loads(done.stdout)


@has_compose
def test_compose_accepts_it(tmp_path):
    assert set(config(FILE, folder=tmp_path)["services"]) == ONCE | ALWAYS
    ports = config(FILE, OVERRIDE, folder=tmp_path)["services"]["theta-server"]["ports"]
    assert [(p["host_ip"], p["published"], p["target"]) for p in ports] == [("127.0.0.1", "8283", 8283)]


PRODUCT = """
include:
  - {file}
services:
  db: {{image: "postgres:17", networks: [data]}}
  app: {{image: "example.org/app", networks: [data, theta-api]}}
networks: {{data: {{}}}}
"""


@has_compose
def test_a_product_includes_it_and_has_a_db_of_its_own(tmp_path):
    (tmp_path / "compose.yaml").write_text(PRODUCT.format(file=FILE))
    got = config(tmp_path / "compose.yaml", folder=tmp_path)
    assert set(got["services"]) == ONCE | ALWAYS | {"db", "app"} and set(got["services"]["theta-db"]["networks"]) == {"theta-data"}
    who = {n: {s for s, v in got["services"].items() if n in (v.get("networks") or {})} for n in got["networks"]}
    assert who["theta-api"] == {"app", "theta-server"} and who["theta-data"] == {
        "theta-db",
        "theta-redis",
        "theta-migrate",
        "theta-server",
        "theta-audit",
    }


SUBNETS = """
networks:
  theta-data: {ipam: {config: [{subnet: 10.99.1.0/24}]}}
  theta-api: {ipam: {config: [{subnet: 10.99.2.0/24}]}}
  theta-out: {ipam: {config: [{subnet: 10.99.3.0/24}]}}
  theta-tools: {ipam: {config: [{subnet: 10.99.4.0/24}]}}
services:
  theta-server: {mem_limit: 9g}
"""


@has_compose
def test_a_second_file_changes_addresses_and_limits(tmp_path):
    """Companies often use the ranges that Docker picks by itself."""
    (tmp_path / "ours.yaml").write_text(SUBNETS)
    got = config(FILE, tmp_path / "ours.yaml", folder=tmp_path)
    assert (
        got["networks"]["theta-data"]["ipam"]["config"][0]["subnet"] == "10.99.1.0/24" and got["networks"]["theta-data"]["internal"] is True
    )
    assert int(got["services"]["theta-server"]["mem_limit"]) == 9 << 30

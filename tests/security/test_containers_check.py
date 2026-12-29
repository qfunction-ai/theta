"""`scripts/checks/containers.py` looks at the running containers, and not at the file that they should come from. It fails for each one that may do more
than it needs, and names the exceptions with their reasons. It runs in the smoke test and before each release.

Here `docker` is a small program that knows one good installation. Each case makes one thing in it wrong.
"""

import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

PROGRAM = Path(__file__).parents[2] / "scripts" / "checks" / "containers.py"
USERS = {
    "theta-setup": 0,
    "theta-tools": 0,
    "theta-server": 21001,
    "theta-audit": 21002,
    "theta-migrate": 21003,
    "theta-db": 999,
    "theta-redis": 999,
}
NETWORKS = {
    "theta-setup": [],
    "theta-db": ["theta-data"],
    "theta-redis": ["theta-data"],
    "theta-migrate": ["theta-data"],
    "theta-audit": ["theta-data"],
    "theta-server": ["theta-data", "theta-api", "theta-out"],
    "theta-tools": ["theta-tools"],
}
RIGHTS = {"theta-setup": ["CHOWN"], "theta-tools": ["SETUID", "SETGID"]}
ONCE = ("theta-setup", "theta-migrate")
SECRETS = ("server", "migrate", "audit", "database", "redis")
# volume: may it write there?
VOLUMES = {
    "theta-setup": {"theta-keys": True, **{f"theta-secrets-{s}": True for s in SECRETS}},
    "theta-db": {"theta-database": True, "theta-secrets-database": False},
    "theta-redis": {"theta-secrets-redis": False},
    "theta-migrate": {"theta-secrets-migrate": False},
    "theta-server": {"theta-secrets-server": False, "theta-state": True, "theta-agent-files": True, "theta-tools-socket": False},
    "theta-tools": {"theta-agent-files": False, "theta-tools-socket": True},
    "theta-audit": {"theta-secrets-audit": False, "theta-audit-state": True},
}
NOT_SHOWN = "do-not-print"


def a_variable(name, value=NOT_SHOWN):
    """As `docker inspect` lists it."""
    return f"{name}={value}"


DOCKER = """#!{python}
import json, sys
state = json.load(open({state!r}))
args = [a for a in sys.argv[1:]]
def of(ref): return [c for c in state["containers"] if ref in (c["Id"], c["Id"][:12], c["Name"], c["Name"].strip("/"))]
if args[0] == "ps":
    assert "-a" in args or "--all" in args or any(a.startswith("-a") for a in args), "also those that have ended"
    print("\\n".join(c["Id"] for c in state["containers"]))
elif args[0] == "inspect":
    print(json.dumps([c for a in args[1:] for c in of(a)]))
elif args[:2] == ["network", "inspect"]:
    print(json.dumps([n for n in state["networks"] if n["Name"] in args or n["Id"] in args]))
elif args[:2] == ["network", "ls"]:
    print("\\n".join(n["Id"] for n in state["networks"]))
elif args[0] == "exec":
    c = [c for a in args for c in of(a)][0]
    if c["State"]["Status"] != "running": sys.exit("Error: container is not running")
    print(state["processes"][c["Config"]["Labels"]["com.docker.compose.service"]])
else: sys.exit("this docker knows ps, inspect, network and exec: " + " ".join(args))
"""


def status(uid, caps=0, name="python", uids=None):
    real = "\t".join(map(str, uids or [uid] * 4))
    return f"Name:\t{name}\nPid:\t7\nUid:\t{real}\nGid:\t{real}\nCapInh:\t{0:016x}\nCapPrm:\t{caps:016x}\nCapEff:\t{caps:016x}\nCapBnd:\t{caps:016x}\nCapAmb:\t{0:016x}\nNoNewPrivs:\t1\nSeccomp:\t2\n"


def good():
    containers = []
    for i, (name, uid) in enumerate(USERS.items()):
        networks = NETWORKS[name]
        containers.append(
            {
                "Id": f"{i:x}" * 64,
                "Name": f"/shop-{name}-1",
                "State": {"Status": "exited", "ExitCode": 0} if name in ONCE else {"Status": "running", "Health": {"Status": "healthy"}},
                "Config": {
                    "User": f"{uid}:{uid}",
                    "Image": "x",
                    "Env": ["PATH=/usr/bin", a_variable("LETTA_PG_PASSWORD_FILE", "/secrets/a"), a_variable("OPENAI_API_KEY", "")],
                    "Labels": {"com.docker.compose.project": "shop", "com.docker.compose.service": name},
                },
                "HostConfig": {
                    "Privileged": False,
                    "ReadonlyRootfs": True,
                    "CapDrop": ["ALL"],
                    "CapAdd": [f"CAP_{c}" for c in RIGHTS.get(name, [])] or None,
                    "SecurityOpt": ["no-new-privileges:true"],
                    "Devices": None,
                    "NetworkMode": f"shop_{networks[0]}" if networks else "none",
                    "PidMode": "",
                    "IpcMode": "private",
                    "UsernsMode": "",
                    "Memory": 1 << 30,
                    "PidsLimit": 512,
                    "Binds": [],
                    "PortBindings": {},
                    "LogConfig": {"Type": "json-file", "Config": {"max-size": "20m", "max-file": "5"}},
                },
                "Mounts": [{"Type": "volume", "Name": f"shop_{v}", "Destination": f"/{v}", "RW": rw} for v, rw in VOLUMES[name].items()],
                "NetworkSettings": {"Networks": {f"shop_{n}": {"NetworkID": n} for n in networks}},
            }
        )
    networks = [
        {"Id": n, "Name": f"shop_{n}", "Internal": n in ("theta-data", "theta-api"), "Options": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"} if n in ("theta-data", "theta-api") else {}, "Labels": {"com.docker.compose.project": "shop", "com.docker.compose.network": n}}
        for n in ("theta-data", "theta-api", "theta-out", "theta-tools")
    ]  # fmt: skip
    processes = {n: status(u) for n, u in USERS.items()}
    processes["theta-tools"] = status(0, 0xC0) + status(0, 0xC0, uids=[0, 22000, 0, 0]) + status(22003)
    return {"containers": containers, "networks": networks, "processes": processes}


@pytest.fixture
def check(tmp_path):
    def run(state, *more):
        (tmp_path / "bin").mkdir(exist_ok=True)
        docker = tmp_path / "bin" / "docker"
        docker.write_text(DOCKER.format(python=sys.executable, state=str(tmp_path / "state")))
        docker.chmod(0o755)
        (tmp_path / "state").write_text(json.dumps(state))
        env = {"PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}"}
        done = subprocess.run(
            [sys.executable, "-I", str(PROGRAM), *(more or ["--project", "shop"])], env=env, capture_output=True, text=True, timeout=30
        )
        assert "Traceback" not in done.stderr, done.stderr
        return done.returncode, done.stdout + done.stderr

    return run


def container(state, name):
    return next(c for c in state["containers"] if c["Config"]["Labels"]["com.docker.compose.service"] == name)


def test_a_good_installation(check):
    code, text = check(good())
    assert code == 0, text
    exceptions = [line for line in text.splitlines() if "exception" in line.lower()]
    assert (
        len(exceptions) == 2
        and any("theta-setup" in e and "CHOWN" in e for e in exceptions)
        and any("theta-tools" in e and "SETUID" in e for e in exceptions)
    ), "with its reason"


def test_it_works_without_the_tools(check):
    state = good()
    state["containers"].remove(container(state, "theta-tools"))
    code, text = check(state)
    assert code == 0 and "theta-tools" in text, "it says that they're left out"


def host(**more):
    return lambda c: c["HostConfig"].update(more)


WRONG = {
    "another user": ("theta-server", lambda c: c["Config"].update(User="0"), "user"),
    "no user": ("theta-audit", lambda c: c["Config"].update(User=""), "user"),
    "a name as user": ("theta-db", lambda c: c["Config"].update(User="postgres"), "user"),
    "one more right": ("theta-server", host(CapAdd=["CAP_NET_ADMIN"]), "NET_ADMIN"),
    "one more right for an exception": ("theta-tools", host(CapAdd=["SETUID", "SETGID", "SYS_ADMIN"]), "SYS_ADMIN"),
    "all rights": ("theta-tools", host(CapAdd=["ALL"]), "ALL"),
    "rights not dropped": ("theta-redis", host(CapDrop=None), "dropped"),
    "some dropped": ("theta-redis", host(CapDrop=["CHOWN"]), "dropped"),
    "it can write": ("theta-server", host(ReadonlyRootfs=False), "read-only"),
    "new privileges": ("theta-server", host(SecurityOpt=None), "no-new-privileges"),
    "new privileges, switched off": ("theta-server", host(SecurityOpt=["no-new-privileges:false"]), "no-new-privileges"),
    "no filter": ("theta-tools", host(SecurityOpt=["no-new-privileges:true", "seccomp=unconfined"]), "seccomp"),
    "no apparmor": ("theta-tools", host(SecurityOpt=["no-new-privileges", "apparmor=unconfined"]), "apparmor"),
    "privileged": ("theta-tools", host(Privileged=True), "privileged"),
    "a device": ("theta-server", host(Devices=[{"PathOnHost": "/dev/kvm"}]), "device"),
    "the machine's network": ("theta-server", host(NetworkMode="host"), "network"),
    "another container's network": ("theta-tools", host(NetworkMode="container:abc"), "network"),
    "the machine's processes": ("theta-tools", host(PidMode="host"), "pid"),
    "another container's processes": ("theta-tools", host(PidMode="container:abc"), "pid"),
    "the machine's memory": ("theta-server", host(IpcMode="host"), "ipc"),
    "the machine's users": ("theta-server", host(UsernsMode="host"), "userns"),
    "no limit for memory": ("theta-tools", host(Memory=0), "memory"),
    "no limit for processes": ("theta-tools", host(PidsLimit=None), "processes"),
    "endless processes": ("theta-tools", host(PidsLimit=-1), "processes"),
    "endless logs": ("theta-audit", host(LogConfig={"Type": "json-file", "Config": {}}), "log"),
    "Docker's socket": (
        "theta-server",
        lambda c: c["Mounts"].append({"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/s"}),
        "docker.sock",
    ),
    "a folder of the machine": (
        "theta-server",
        lambda c: c["Mounts"].append({"Type": "bind", "Source": "/home/x", "Destination": "/s"}),
        "/home/x",
    ),
    "an open port": ("theta-server", host(PortBindings={"8283/tcp": [{"HostIp": "", "HostPort": "8283"}]}), "8283"),
    "an open port with zeros": ("theta-server", host(PortBindings={"8283/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8283"}]}), "8283"),
    "a port of the database": ("theta-db", host(PortBindings={"5432/tcp": [{"HostIp": "127.0.0.1", "HostPort": "5432"}]}), "5432"),
    "one network more": ("theta-tools", lambda c: c["NetworkSettings"]["Networks"].update({"shop_theta-data": {}}), "theta-data"),
    "a strange network": ("theta-db", lambda c: c["NetworkSettings"]["Networks"].update({"bridge": {}}), "bridge"),
    "a password": ("theta-server", lambda c: c["Config"]["Env"].append(a_variable("LETTA_PG_PASSWORD")), "LETTA_PG_PASSWORD"),
    "a password in an address": (
        "theta-migrate",
        lambda c: c["Config"]["Env"].append(a_variable("LETTA_PG_URI", "postgresql://a:" + NOT_SHOWN + "@db/x")),
        "LETTA_PG_URI",
    ),
    "a key for the tools": ("theta-tools", lambda c: c["Config"]["Env"].append(a_variable("OPENAI_API_KEY")), "OPENAI_API_KEY"),
    "the first one failed": ("theta-migrate", lambda c: c["State"].update(ExitCode=3), "ended"),
    "one that isn't well": ("theta-server", lambda c: c["State"].update(Health={"Status": "unhealthy"}), "healthy"),
    "one that nobody knows about": ("theta-server", lambda c: c["State"].update(Health={"Status": "starting"}), "healthy"),
    "one without a check": ("theta-audit", lambda c: c["State"].pop("Health"), "healthy"),
    "somebody else's secret": (
        "theta-tools",
        lambda c: c["Mounts"].append({"Type": "volume", "Name": "shop_theta-keys", "Destination": "/k", "RW": False}),
        "theta-keys",
    ),
    "a place where it may write": ("theta-tools", lambda c: c["Mounts"][0].update(RW=True), "theta-agent-files"),
    "one that should run": ("theta-audit", lambda c: c["State"].update(Status="exited"), "running"),
    "one that starts again and again": ("theta-server", lambda c: c["State"].update(Status="restarting"), "running"),
}


@pytest.mark.parametrize("what", WRONG)
def test_one_thing_is_wrong(check, what):
    name, change, word = WRONG[what]
    state = good()
    change(container(state, name))
    code, text = check(state)
    lines = [line for line in text.splitlines() if name in line and word.lower() in line.lower() and "exception" not in line.lower()]
    assert code == 1 and lines, text
    assert "do-not-print" not in text


def test_a_project_with_a_long_name(check):
    state = json.loads(json.dumps(good()).replace("shop", "my_shop_theta-1"))
    code, text = check(state, "--project", "my_shop_theta-1")
    assert code == 0, text


def test_a_second_process_with_another_user(check):
    """The first process is what it should be. That says nothing about the others."""
    state = good()
    state["processes"]["theta-server"] += status(0, name="sh")
    code, text = check(state)
    assert code == 1 and "theta-server" in text


def test_a_key_for_the_model_server_is_fine(check):
    """It comes from outside, and only the server has it."""
    state = good()
    container(state, "theta-server")["Config"]["Env"].append(a_variable("VLLM_API_KEY"))
    code, text = check(state)
    assert code == 0 and "do-not-print" not in text


def test_the_port_on_this_machine_is_fine(check):
    state = good()
    container(state, "theta-server")["HostConfig"]["PortBindings"] = {"8283/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8283"}]}
    assert check(state)[0] == 0


@pytest.mark.parametrize("name", [n for n in USERS if n != "theta-tools"])
def test_one_is_missing(check, name):
    state = good()
    state["containers"].remove(container(state, name))
    code, text = check(state)
    assert code == 1 and name in text


def test_one_too_many(check):
    """In a project of its own, there's nothing beside Theta. A product that includes the file says which services are its own."""
    state = good()
    more = copy.deepcopy(container(state, "theta-server"))
    more["Id"], more["Name"] = "f" * 64, "/shop-app-1"
    more["Config"]["Labels"]["com.docker.compose.service"] = "app"
    state["containers"].append(more)
    code, text = check(state)
    assert code == 1 and "app" in text
    code, text = check(state, "--project", "shop", "--beside", "app")
    assert code == 0, text


PROCESSES = {
    "root in the server": ("theta-server", status(21001) + status(0)),
    "root comes back": ("theta-server", status(21001, uids=[21001, 21001, 0, 21001])),
    "a right in the server": ("theta-server", status(21001, 1 << 21)),
    "somebody else in the database": ("theta-db", status(999) + status(1000)),
    "a third right for the keeper": ("theta-tools", status(0, 0xC0 | 1 << 21)),
    "a tool with a right": ("theta-tools", status(0, 0xC0) + status(22001, 0xC0)),
    "a tool as the server": ("theta-tools", status(0, 0xC0) + status(21001)),
    "no filter": ("theta-tools", status(0, 0xC0) + status(22001).replace("Seccomp:\t2", "Seccomp:\t0")),
    "nothing to see": ("theta-server", ""),
}


@pytest.mark.parametrize("what", PROCESSES)
def test_the_processes_themselves(check, what):
    """What was asked for is one thing. What really runs is in /proc, and `docker exec` reads it there."""
    name, text = PROCESSES[what]
    state = good()
    state["processes"][name] = text
    code, said = check(state)
    assert code == 1 and name in said


@pytest.mark.parametrize("change", [{"Internal": False}, {"Options": {}}], ids=str)
def test_the_network_of_the_database(check, change):
    state = good()
    state["networks"][0].update(change)
    code, text = check(state)
    assert code == 1 and "theta-data" in text


def test_nothing_runs(check):
    code, text = check({"containers": [], "networks": [], "processes": {}})
    assert code == 1 and "shop" in text


def test_no_docker(tmp_path):
    done = subprocess.run(
        [sys.executable, "-I", str(PROGRAM), "--project", "shop"], env={"PATH": str(tmp_path)}, capture_output=True, text=True, timeout=30
    )
    assert done.returncode == 1 and "docker" in done.stderr.lower() and "Traceback" not in done.stderr

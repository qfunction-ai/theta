"""Looks at the running containers of a project, and not at the file that they should come from.

It asks Docker about the containers that are running, about their networks
and about the processes inside them, and it says for each one whether it
is really like that. The two exceptions - the container that makes the
passwords and the container that runs the tools - are named with their
reason, because they are root and they need it.

    python scripts/checks/containers.py --project NAME [--beside SERVICE]

It ends with 1 when anything is wrong. Only the standard library.
"""

import json
import subprocess
import sys

# The user of each container: a number, because it can be checked.
USERS = {
    "theta-setup": 0,
    "theta-tools": 0,
    "theta-server": 21001,
    "theta-audit": 21002,
    "theta-migrate": 21003,
    "theta-db": 999,
    "theta-redis": 999,
}
# The networks of each container.
NETWORKS = {
    "theta-setup": [],
    "theta-db": ["theta-data"],
    "theta-redis": ["theta-data"],
    "theta-migrate": ["theta-data"],
    "theta-audit": ["theta-data"],
    "theta-server": ["theta-data", "theta-api", "theta-out"],
    "theta-tools": ["theta-tools"],
}
# The rights of each container beyond "none at all".
RIGHTS = {"theta-setup": ["CHOWN"], "theta-tools": ["SETUID", "SETGID"]}
# The containers that run once and end.
ONCE = ("theta-setup", "theta-migrate")
# The containers that run and stay.
ALWAYS_ONES = ("theta-db", "theta-redis", "theta-server", "theta-tools", "theta-audit")
# The volumes of each container, and whether it may write there. One more could be somebody else's secret.
VOLUMES = {
    "theta-setup": {"theta-keys": True, **{f"theta-secrets-{who}": True for who in ("server", "migrate", "audit", "database", "redis")}},
    "theta-db": {"theta-database": True, "theta-secrets-database": False},
    "theta-redis": {"theta-secrets-redis": False},
    "theta-migrate": {"theta-secrets-migrate": False},
    "theta-server": {"theta-secrets-server": False, "theta-state": True, "theta-agent-files": True, "theta-tools-socket": False},
    "theta-tools": {"theta-agent-files": False, "theta-tools-socket": True},
    "theta-audit": {"theta-secrets-audit": False, "theta-audit-state": True},
}
# The users of the tools: 22000 and up.
TOOLS_UIDS = set(range(22000, 22008))
# The networks that may not be reached from outside.
ISOLATED = ("theta-data", "theta-api")
# A secret in a variable: `docker inspect` shows every variable.
SECRET = ("PASSWORD", "SECRET", "_KEY", "TOKEN", "CREDENTIAL")
# The keys that may come from outside, and only to the server.
FROM_OUTSIDE = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "VLLM_API_KEY")


def say(text):
    print(text, flush=True)


def docker(*arguments, timeout=60):
    """What Docker says. The answer is the standard output."""
    try:
        done = subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=timeout)
    except OSError as error:
        print(f"containers: docker cannot be run: {error.strerror}", file=sys.stderr, flush=True)
        raise SystemExit(1)
    except subprocess.TimeoutExpired:
        print("containers: docker did not answer in time.", file=sys.stderr, flush=True)
        raise SystemExit(1)
    if done.returncode != 0:
        print(f"containers: docker said: {done.stderr.strip()[:300]}", file=sys.stderr, flush=True)
        raise SystemExit(1)
    return done.stdout


def the_containers(project):
    """The containers of the project, and what Docker says about them."""
    ids = [
        line.strip()
        for line in docker("ps", "-a", "--format", "{{.ID}}", "--filter", f"label=com.docker.compose.project={project}").splitlines()
        if line.strip()
    ]
    if not ids:
        return []
    return json.loads(docker("inspect", *ids))


def the_networks(project):
    """The networks of the project, and what Docker says about them."""
    names = [
        line.strip()
        for line in docker("network", "ls", "--format", "{{.Name}}", "--filter", f"label=com.docker.compose.project={project}").splitlines()
        if line.strip()
    ]
    if not names:
        return []
    return json.loads(docker("network", "inspect", *names))


def the_processes(container):
    """What really runs in the container, read from /proc there.

    There may be more than one process, and each of them has its own
    user and its own rights. A container that is not running has
    nothing to read, and that is no error here: the state of the
    container is judged on its own.
    """
    try:
        done = subprocess.run(
            ["docker", "exec", container["Id"], "sh", "-c", "cat /proc/[0-9]*/status"], capture_output=True, text=True, timeout=30
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if done.returncode != 0:
        return []
    found = []
    one = {}
    for line in done.stdout.splitlines():
        if line.startswith("Name:"):
            if one:
                found.append(one)
            one = {"name": line.split(":", 1)[1].strip()}
        elif line.startswith("Uid:"):
            one["uid"] = [int(number) for number in line.split()[1:]]
        elif line.startswith("Gid:"):
            one["gid"] = [int(number) for number in line.split()[1:]]
        elif line.startswith("CapEff:"):
            one["caps"] = int(line.split()[1], 16)
        elif line.startswith("NoNewPrivs:"):
            one["new_privs"] = int(line.split()[1])
        elif line.startswith("Seccomp:"):
            one["seccomp"] = int(line.split()[1])
    if one:
        found.append(one)
    return found


def the_user_of(container):
    """The user of the container, as the file says it."""
    given = (container["Config"].get("User") or "").strip()
    if not given:
        return None
    return given.split(":")[0]


def without_the_project(name, project):
    """Compose puts the name of the project before each network and each volume."""
    return name.removeprefix(f"{project}_")


def the_networks_of(container, project):
    """The networks of the container, without the name of the project.

    A container with no network has one called `none`: that is what
    Docker calls it.
    """
    found = []
    for name in container.get("NetworkSettings", {}).get("Networks") or {}:
        if name == "none":
            continue
        found.append(without_the_project(name, project))
    return sorted(found)


def the_mounts(container):
    """The places that are mounted into the container."""
    return container.get("Mounts") or []


def the_ports(container):
    """The ports that are open on the machine."""
    return container.get("HostConfig", {}).get("PortBindings") or {}


def check_user(container, name, wrong):
    """The container runs as the user it should."""
    given = the_user_of(container)
    if given is None:
        wrong(f"{name}: it has no user")
    elif not given.isdigit():
        wrong(f"{name}: its user is the name {given!r}, and not a number")
    elif int(given) != USERS[name]:
        wrong(f"{name}: it runs as the user {given}, and not as {USERS[name]}")


def check_rights(container, name, wrong):
    """The container has no rights beyond the ones it needs."""
    host = container.get("HostConfig", {})
    dropped = host.get("CapDrop")
    if not dropped or "ALL" not in dropped:
        wrong(f"{name}: its rights are not all dropped")
    added = set(host.get("CapAdd") or [])
    allowed = set(RIGHTS.get(name, ()))
    for one in added:
        if one == "ALL" or one.removeprefix("CAP_") not in allowed:
            wrong(f"{name}: it has the right {one}")
    if not host.get("ReadonlyRootfs"):
        wrong(f"{name}: its filesystem is not read-only")
    options = " ".join(host.get("SecurityOpt") or [])
    if "no-new-privileges:true" not in options:
        wrong(f"{name}: it has no-new-privileges not switched on")
    if "unconfined" in options:
        wrong(f"{name}: its seccomp or apparmor filter is unconfined")
    if host.get("Privileged"):
        wrong(f"{name}: it is privileged")
    if host.get("Devices"):
        wrong(f"{name}: it has a device")
    if not host.get("Memory"):
        wrong(f"{name}: it has no limit for memory")
    if not host.get("PidsLimit") or host["PidsLimit"] < 0:
        wrong(f"{name}: it has no limit for processes")
    if host.get("UsernsMode"):
        wrong(f"{name}: it has the userns of the machine")
    if host.get("PidMode"):
        wrong(f"{name}: it has the pid of the machine")
    if host.get("IpcMode") == "host":
        wrong(f"{name}: it has the ipc of the machine")
    mode = host.get("NetworkMode") or ""
    if mode.startswith("host"):
        wrong(f"{name}: it has the network of the machine")
    elif mode.startswith("container:"):
        wrong(f"{name}: it has the network of another container")
    logs = host.get("LogConfig") or {}
    if not (logs.get("Config") or {}).get("max-size") or not (logs.get("Config") or {}).get("max-file"):
        wrong(f"{name}: its logs are endless")


def check_mounts(container, name, project, wrong):
    """Its own volumes and nothing else: nothing of the machine, no socket of Docker, nobody else's secrets."""
    for mount in the_mounts(container):
        source = mount.get("Source") or ""
        destination = mount.get("Destination") or ""
        if "docker.sock" in source or "docker.sock" in destination:
            wrong(f"{name}: it has the socket of Docker, docker.sock")
        elif mount.get("Type") == "bind":
            wrong(f"{name}: it has the folder of the machine {source}")
        elif mount.get("Type") == "volume":
            volume = without_the_project(mount.get("Name") or "", project)
            if volume not in VOLUMES[name]:
                wrong(f"{name}: it has the volume {volume}")
            elif mount.get("RW") and not VOLUMES[name][volume]:
                wrong(f"{name}: it can write in the volume {volume}")


def check_ports(container, name, wrong):
    """No port of the machine is open, unless it is the one of the server on this machine."""
    for port, bindings in the_ports(container).items():
        for binding in bindings:
            address = binding.get("HostIp") or ""
            if name == "theta-server" and port.startswith("8283/") and address == "127.0.0.1":
                continue
            wrong(f"{name}: the port {port.split('/')[0]} is open on the machine")


def check_secrets(container, name, wrong):
    """No secret in a variable: `docker inspect` shows every variable.

    A variable whose name ends in `_FILE` holds the place of a secret,
    not the secret itself: that is the way the secrets are given. The
    tools hold nothing at all.
    """
    for entry in container["Config"].get("Env") or []:
        key, _, value = entry.partition("=")
        if not value:
            continue
        if name == "theta-tools":
            # the tools hold no key of their own: a place of a secret is
            # not a secret
            if not key.endswith("_FILE") and (any(word in key for word in SECRET) or key in FROM_OUTSIDE):
                wrong(f"{name}: the variable {key} holds a secret")
            continue
        if key in FROM_OUTSIDE:
            continue
        if key.endswith("_FILE") or key == "THETA_SECRETS":  # places
            continue
        if any(word in key for word in SECRET):
            wrong(f"{name}: the variable {key} holds a secret")
        elif "://" in value and "@" in value and ":" in value.split("://", 1)[1].split("@", 1)[0]:
            wrong(f"{name}: the variable {key} holds an address with a password in it")


def check_state(container, name, wrong):
    """The container runs, or it is one that runs once and ended well."""
    state = container.get("State", {})
    status = state.get("Status")
    if name in ONCE:
        if status == "exited" and state.get("ExitCode") not in (0, None):
            wrong(f"{name}: it ended with the code {state.get('ExitCode')}")
        return
    if status != "running":
        return wrong(f"{name}: it is not running (it is {status})")
    health = (state.get("Health") or {}).get("Status")
    if health != "healthy":
        wrong(f"{name}: it runs, but it is not healthy ({health or 'nobody checks it'})")


def check_processes(container, name, wrong):
    """What really runs is what was asked for.

    The keeper of the tools is root with two rights, and it starts the
    tools as the users 22000 and up. Every other container runs as its
    own user and nobody else.
    """
    processes = the_processes(container)
    if not processes:
        if name in ALWAYS_ONES:
            wrong(f"{name}: nothing to see")
        return
    if name == "theta-tools":
        check_the_tools(processes, wrong)
        return
    for one in processes:
        uid = one.get("uid") or []
        if 0 in uid:
            wrong(f"{name}: root is in it")
        if name in ("theta-db", "theta-redis") and any(number != USERS[name] for number in uid):
            wrong(f"{name}: somebody else is in it")
        if one.get("new_privs") != 1:
            wrong(f"{name}: it has no-new-privileges not switched on")
        if one.get("seccomp") == 0:
            wrong(f"{name}: it has no filter")
        if one.get("caps"):
            wrong(f"{name}: a process has the rights {one['caps']:x}")


def check_the_tools(processes, wrong):
    """The keeper of the tools is root with two rights, and the tools
    themselves run as the users of the tools and nobody else."""
    for one in processes:
        uid = one.get("uid") or []
        caps = one.get("caps") or 0
        if one.get("new_privs") != 1:
            wrong("theta-tools: it has no-new-privileges not switched on")
        if one.get("seccomp") == 0:
            wrong("theta-tools: it has no filter")
        if 0 in uid:
            # the keeper: it has two rights and no more
            if caps & ~0xC0:
                wrong(f"theta-tools: the keeper has the rights {caps:x}")
        else:
            # a tool: it has no rights at all
            if caps:
                wrong(f"theta-tools: a tool has the rights {caps:x}")
            if not (TOOLS_UIDS & set(uid)):
                wrong(f"theta-tools: a process runs as {uid[0]}, and it is not one of the users of the tools")


def check_network(network, project, wrong):
    """The network of the database may not be reached from the machine."""
    name = without_the_project(network.get("Name") or "", project)
    if name in ISOLATED:
        if not network.get("Internal"):
            wrong(f"{name}: it is not internal")
        if name == "theta-data" and (network.get("Options") or {}).get("com.docker.network.bridge.gateway_mode_ipv4") != "isolated":
            wrong(f"{name}: it reaches the machine")


def the_exception(name, rights):
    """The two that are root, and why: the rights they need and nothing more."""
    return f"exception: {name} is root, and it may only have the rights {', '.join(rights)}"


def main():
    project = None
    beside = []
    arguments = sys.argv[1:]
    while arguments:
        one = arguments.pop(0)
        if one == "--project" and arguments:
            project = arguments.pop(0)
        elif one == "--beside" and arguments:
            beside.append(arguments.pop(0))
        elif one in ("-h", "--help"):
            print(__doc__)
            return 0
        else:
            print(f"containers: {one} is not an argument I know.", file=sys.stderr, flush=True)
            return 1
    if not project:
        print("containers: --project NAME is needed.", file=sys.stderr, flush=True)
        return 1

    wrong = []

    def complain(text):
        wrong.append(text)

    containers = the_containers(project)
    networks = the_networks(project)
    if not containers:
        print(f"containers: the project {project} has no containers.", file=sys.stderr, flush=True)
        return 1

    ours = {}
    for container in containers:
        service = (container.get("Config", {}).get("Labels") or {}).get("com.docker.compose.service") or container.get("Name", "")
        ours.setdefault(service, []).append(container)

    for name in sorted(USERS):
        found = ours.get(name) or []
        if not found:
            if name == "theta-tools":
                say("theta-tools: it is left out")
            else:
                complain(f"{name}: it is not there")
            continue
        for container in found:
            say(f"{name}: the container {container.get('Name', '')}")
            check_user(container, name, complain)
            check_rights(container, name, complain)
            check_mounts(container, name, project, complain)
            check_ports(container, name, complain)
            check_secrets(container, name, complain)
            check_state(container, name, complain)
            check_processes(container, name, complain)
            got = the_networks_of(container, project)
            wanted = sorted(NETWORKS[name])
            if got != wanted:
                complain(f"{name}: it has the networks {', '.join(got) or 'none'}, and not {', '.join(wanted) or 'none'}")

    for service in sorted(ours):
        if service in USERS:
            continue
        if service in beside:
            continue
        complain(f"{service}: it is not one of ours, and not named as one of the product's")

    for network in networks:
        check_network(network, project, complain)

    if "theta-tools" in ours:
        say(the_exception("theta-setup", ["CHOWN"]))
        say(the_exception("theta-tools", ["SETUID", "SETGID"]))

    for text in wrong:
        print(f"WRONG  {text}", flush=True)
    print(f"{len(wrong)} wrong", flush=True)
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())

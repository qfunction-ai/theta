"""What the runner starts for each tool: already as the tool's user, in the tool's folder, with the request on its input. The tool is a script, or
with the argument "read-a-file" the program that reads an uploaded file.

It checks the request and starts the Landlock wrapper with it. The server decides how much time, memory and network a tool gets. Which paths it
sees, which ports exist at all and whether it may run without the sandbox is decided here and by the runner's own settings, and a request that asks
for such a thing is refused by its name.
"""

import ctypes
import importlib.util
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# Python itself needs the last one, if it was built for an old C library: without random numbers, it doesn't even start
MAY_READ = ["/usr", "/lib", "/lib64", "/etc", "/app", "/extra-packages", "/dev/urandom"]
MAY_EXECUTE = ["/usr/bin", "/usr/local/bin", "/lib", "/app/.venv/bin"]
for python in {sys.prefix, sys.base_prefix} - {"/usr", "/usr/local", "/app/.venv"}:  # outside the image, for example in a test
    MAY_READ.append(python)
    MAY_EXECUTE.append(f"{python}/bin")
FIELDS = {
    "script": (str, None),
    "env": (dict, {}),
    "agent": (str, None),
    "network": (bool, False),
    "ports": (list, None),
    "block_fork": (bool, True),
    "blocked_syscalls": (list, []),
    "limits": (dict, {}),
}
# name in the request: name for the wrapper, value if the request doesn't say anything
LIMITS = {
    "core": ("rlimit_core", 0),
    "nofile": ("rlimit_nofile", 256),
    "fsize": ("rlimit_fsize", 64 << 20),
    "cpu": ("rlimit_cpu_seconds", 185),
    "as": ("rlimit_as_bytes", None),
}


class ToolsRequestError(Exception):
    pass


# --- the request ----------------------------------------------------------------------------------------------------------------


def read_request(data):
    def once(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ToolsRequestError("a name stands there twice")
        return dict(pairs)

    try:
        given = json.loads(data.decode("utf-8"), object_pairs_hook=once)
    except (ValueError, RecursionError):
        raise ToolsRequestError("the request isn't JSON") from None
    if type(given) is not dict:
        raise ToolsRequestError("the request isn't an object")
    unknown = [name[:40] for name in given if name not in FIELDS]
    if unknown:
        raise ToolsRequestError(f"unknown fields: {', '.join(unknown[:5])}")
    for name, value in given.items():
        if type(value) is not FIELDS[name][0]:
            raise ToolsRequestError(f"{name} has the wrong type")
    request = {name: given.get(name, default) for name, (_, default) in FIELDS.items()}
    check_values(request)
    return request


def is_text(value):
    """Half of a pair of surrogates is allowed in JSON, but nothing can write it."""
    return value == value.encode("utf-8", "replace").decode("utf-8")


def check_values(request):
    if request["script"] is None or not is_text(request["script"]):
        raise ToolsRequestError("script is missing, or isn't text")
    for name, value in request["env"].items():
        if type(value) is not str or not name or "=" in name or "\0" in name + value or not is_text(name + value):
            raise ToolsRequestError("env has to be names with texts")
    if request["agent"] is not None and not re.fullmatch(r"agent-[0-9a-f-]{8,64}", request["agent"]):
        raise ToolsRequestError("agent isn't the id of an agent")
    for name in request["blocked_syscalls"]:
        if type(name) is not str or not re.fullmatch(r"[a-z0-9_]{1,40}", name):
            raise ToolsRequestError("blocked_syscalls has to be a list of names")
    for name, value in request["limits"].items():
        if name not in LIMITS or type(value) is not int or not (name == "as") <= value < 2**63:
            raise ToolsRequestError(f"limits has to be numbers for {', '.join(LIMITS)}")


def allowed_ports(request):
    """The operator's ports, or those of them that the request names. The port of the API is never one."""
    rules = module_of_theta("net_ports")
    settings = {name: value for name, value in os.environ.items() if name.startswith("LETTA_LANDLOCK_")}
    if os.environ.get("THETA_API_PORT"):
        settings["PORT"] = os.environ["THETA_API_PORT"]
    try:
        allowed = rules.operator_connect_ports(settings)
        if request["ports"] is None:
            return allowed
        return rules.check_within_operator_ports(rules.validate_connect_ports(request["ports"], settings), settings)
    except ValueError as error:
        raise ToolsRequestError(str(error)) from None


def module_of_theta(name):
    """By its path: `import letta` would load all of Theta for each call of a tool."""
    path = os.path.join(HERE, "..", "services", "tool_sandbox", f"{name}.py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- the wrapper -------------------------------------------------------------------------------------------------------------------


def config_of(request, folder, agent_files):
    def is_on(name):  # the operator's opt-ins for weaker isolation: never from a request
        return "true" if os.environ.get(name, "").strip().lower() in ("1", "true", "yes") else ""

    config = {
        "allowed_read_paths": [path for path in (*MAY_READ, folder, agent_files) if path and os.path.exists(path)],
        "allowed_write_paths": [folder],
        "allowed_execute_paths": [path for path in MAY_EXECUTE if os.path.exists(path)],
        "allow_tcp_connect": request["network"],
        "allow_tcp_bind": False,
        "block_fork": request["block_fork"],
        "blocked_syscalls": request["blocked_syscalls"],
        "allow_unsandboxed": is_on("LETTA_ALLOW_UNSANDBOXED"),
        "allow_landlock_abi_below_3": is_on("LETTA_ALLOW_LANDLOCK_ABI_BELOW_3"),
        "env_from_stdin": True,
    }
    if request["network"]:
        config["allowed_tcp_connect_ports"] = allowed_ports(request)
    for name, (for_the_wrapper, default) in LIMITS.items():
        config[for_the_wrapper] = request["limits"].get(name, default)
    return config


def environment_of(request, folder, agent_files):
    ours = {
        "HOME": folder,
        "TMPDIR": folder,
        "NO_COLOR": "1",
        "TERM": "dumb",
        "OPENBLAS_NUM_THREADS": "1",
        "OMP_NUM_THREADS": "1",
        "LETTA_SANDBOXED_TOOL_EXECUTION": "1",
        "LETTA_STAGING_DIR": f"{folder}/staging",
    }
    if agent_files:
        ours["LETTA_AGENT_FILES_DIR"] = agent_files
    return {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"} | request["env"] | ours


def start(config, variables, program):
    """Becomes the wrapper, which closes the sandbox and becomes the program. The variables go to the wrapper through its input, and it sets them
    only then. So a request can't reach the wrapper itself through LD_PRELOAD or the like."""
    # not `os.memfd_create`: Python has it only if it was built for a new enough C library, and the one in our image wasn't
    pipe = ctypes.CDLL(None, use_errno=True).memfd_create(b"variables", 1)  # 1: only the copy stays open
    if pipe < 0:
        raise OSError(ctypes.get_errno(), "no place in memory for the variables")
    with open(pipe, "wb", closefd=False) as file:
        file.write(json.dumps(variables).encode())
    os.lseek(pipe, 0, os.SEEK_SET)
    os.dup2(pipe, 0)
    wrapper = [sys.executable, "-I", os.path.join(HERE, "letta_landlock_wrapper.py"), "--config", json.dumps(config), "--"]
    os.execve(sys.executable, [*wrapper, sys.executable, "-I", *program], {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})


def run_a_script(folder, data):
    request = read_request(data)
    root = os.environ.get("THETA_AGENT_FILES")
    agent_files = os.path.join(root, request["agent"]) if root and request["agent"] else None
    if agent_files and os.path.islink(agent_files):
        raise ToolsRequestError("the folder of the agent is a link")
    config = config_of(request, folder, agent_files)
    with open("script.py", "w", encoding="utf-8") as file:
        file.write(request["script"])
    start(config, environment_of(request, folder, agent_files), ["-u", "-W", "ignore", f"{folder}/script.py"])


def read_a_file(folder, data):
    """The request is one line of JSON, and then the file. Its text comes back as the file "text"."""
    line, _, content = data.partition(b"\n")
    try:
        given = json.loads(line)
        ending, megabytes, seconds = given.pop("ending"), given.pop("megabytes"), given.pop("seconds")
    except (ValueError, KeyError, AttributeError, TypeError, RecursionError):
        raise ToolsRequestError("ending, megabytes and seconds are missing") from None
    if given or type(ending) is not str or not re.fullmatch(r"\.[a-z]{1,5}", ending):
        raise ToolsRequestError("ending has to be the ending of a file, and nothing else may be asked for")
    if type(megabytes) is not int or type(seconds) is not int or not 1 <= megabytes < 2**20 or not 1 <= seconds <= 3600:
        raise ToolsRequestError("megabytes and seconds have to be numbers")
    with open(f"file{ending}", "wb") as file:
        file.write(content)
    request = {name: default for name, (_, default) in FIELDS.items()} | {"block_fork": False, "limits": {"cpu": seconds}}
    reader = os.path.join(HERE, "..", "services", "file_processor", "parser", "read_one_file.py")
    variables = environment_of(request, folder, None) | {"MALLOC_ARENA_MAX": "2"}
    config = config_of(request, folder, None)
    # onnxruntime ends the process if it can't see the processor
    config["allowed_read_paths"] += [os.path.dirname(reader), "/proc/cpuinfo", "/sys/devices/system/cpu"]
    start(config, variables, [reader, f"file{ending}", "staging/text", str(megabytes), str(seconds)])


if __name__ == "__main__":
    try:
        work = read_a_file if sys.argv[1:] == ["read-a-file"] else run_a_script
        work(os.getcwd(), sys.stdin.buffer.read())
    except ToolsRequestError as error:
        sys.exit(f"ToolsRequestError: {error}")
    except OSError as error:
        sys.exit(f"ToolsFolderError: the tool could not be started ({error.strerror})")

"""What the runner starts for a tool: it opens the request as the tool's user, and puts the tool behind Landlock and seccomp.

The real wrapper runs here, so the kernel has to have Landlock.
"""

import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from rig import ENDED, ROOT, RUNNER, TOOLS, Runner

HAS_LANDLOCK = (
    subprocess.run(
        [
            sys.executable,
            "-c",
            "import ctypes; l = ctypes.CDLL(None); raise SystemExit(not (l.syscall(444, None, 0, 1) >= 4 and ctypes.CDLL('libseccomp.so.2')))",
        ],
        capture_output=True,
    ).returncode
    == 0
)
pytestmark = pytest.mark.skipif(not HAS_LANDLOCK, reason="this kernel has no Landlock with rules for the network, or libseccomp is missing")


class Real(Runner):
    """With its own list of programs."""

    def command(self):
        return [sys.executable, "-I", str(RUNNER)]

    def tool(self, script, seconds=20, most_files=1_000_000, **request):
        got = self.ask(json.dumps({"script": script, **request}), seconds=seconds, most_files=most_files)
        assert got is not None and got[0] == ENDED, (got, self.text())
        return got[1], got[2].decode(), got[3].decode()


AGENT, OTHER_AGENT = "agent-11111111-2222-4333-8444-555555555555", "agent-99999999-2222-4333-8444-555555555555"


@pytest.fixture
def files(tmp_path):
    root = tmp_path / "agents"
    for agent in (AGENT, OTHER_AGENT):
        (root / agent).mkdir(parents=True)
        (root / agent / "note.txt").write_text(f"of {agent}")
    (root / "secret.txt").write_text("of nobody")
    return root


@pytest.fixture
def real(make, files):
    return make(Real, THETA_AGENT_FILES=files, LETTA_LANDLOCK_TCP_CONNECT_PORTS="53,443,18555", THETA_API_PORT="18556")


def test_a_tool_runs_with_its_own_surroundings(real):
    code, out, err = real.tool("import os, sys; print(sorted(os.environ), os.getcwd() == os.environ['HOME'] == os.environ['TMPDIR'], sys.flags.isolated, sys.argv[1:])\nprint(os.environ['MINE'], file=sys.stderr)", env={"MINE": "ü", "HOME": "/root", "TMPDIR": "/tmp"})  # fmt: skip
    assert code == 0 and err == "ü\n" and out.rstrip().endswith("True 1 []")
    names = out.split("]")[0]
    assert "'MINE'" in names and "THETA" not in names and "LETTA_LANDLOCK" not in names and "'LETTA_SANDBOXED_TOOL_EXECUTION'" in names


def test_the_answer_of_a_large_tool(real):
    code, out, _err = real.tool("print('x' * 90000)\n#" + "y" * 2_000_000)
    assert code == 0 and len(out) == 90001


def test_it_starts_quickly(real):
    """Each call of a tool waits for this. The wrapper needs two small modules of Theta, and not all of it."""
    real.tool("pass")
    started = time.monotonic()
    for _ in range(3):
        real.tool("pass")
    assert (time.monotonic() - started) / 3 < 0.7


# --- what it can read and write -------------------------------------------------------------------------------------

TRY = """
import os
def can(name, f):
    try: f(); print(name, 'YES')
    except OSError as e: print(name, 'no')
"""


def _tried(out):
    return dict(line.rsplit(" ", 1) for line in out.splitlines())


def test_what_a_tool_can_read(real, files):
    _code, out, err = real.tool(
        TRY
        + f"""
can('its folder', lambda: os.listdir('.'))
can('the modules', lambda: open(os.__file__).read())
can('the other folders', lambda: os.listdir({str(real.work)!r}))
can('the socket', lambda: os.listdir({str(real.socket.parent)!r}))
can('its files', lambda: open({str(files / AGENT / "note.txt")!r}).read())
can('files of another agent', lambda: open({str(files / OTHER_AGENT / "note.txt")!r}).read())
can('the list of agents', lambda: os.listdir({str(files)!r}))
can('a file beside', lambda: open({str(files / "secret.txt")!r}).read())
can('other processes', lambda: os.listdir('/proc'))
can('PID 1', lambda: open('/proc/1/environ').read())
can('random numbers', lambda: open('/dev/urandom', 'rb').read(8))
can('other devices', lambda: os.listdir('/dev'))
""",
        agent=AGENT,
    )
    assert {k for k, v in _tried(out).items() if v == "YES"} == {"its folder", "the modules", "its files", "random numbers"}, (out, err)


def test_without_an_agent_no_files_at_all(real, files):
    out = real.tool(TRY + f"can('files', lambda: open({str(files / AGENT / 'note.txt')!r}).read())")[1]
    assert _tried(out) == {"files": "no"}


def test_what_a_tool_can_write(real, files):
    _code, out, err = real.tool(
        TRY
        + f"""
can('its folder', lambda: open('x', 'w').write('x'))
can('staging', lambda: open(os.path.join(os.environ['LETTA_STAGING_DIR'], 'new.txt'), 'w').write('new'))
can('its files', lambda: open({str(files / AGENT / "note.txt")!r}, 'w').write('x'))
can('new ones', lambda: open({str(files / AGENT / "new.txt")!r}, 'w').write('x'))
can('tmp', lambda: open('/tmp/of-a-tool', 'w').write('x'))
can('the work folder', lambda: os.mkdir({str(real.work / "mine")!r}))
print(os.environ['LETTA_AGENT_FILES_DIR'] == {str(files / AGENT)!r}, 'YES')
""",
        agent=AGENT,
    )
    assert {k for k, v in _tried(out).items() if v == "YES"} == {"its folder", "staging", "True"}, (out, err)
    assert Runner.files == {b"new.txt": b"new"} and (files / AGENT / "note.txt").read_text().startswith("of")


@pytest.mark.parametrize(
    "agent", ["..", "agent-1/../agent-2", "/etc", "", ".", "agent-11111111-2222-4333-8444-555555555555/", "agent-x\x00", 7, ["a"]], ids=repr
)
def test_an_agent_is_an_id_and_never_a_path(real, agent):
    code, out, err = real.tool("print('ran')", agent=agent)
    assert code == 1 and out == "" and err.splitlines()[-1].startswith("ToolsRequestError: ") and "agent" in err


# --- the network ----------------------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def listening():
    """Two doors on this machine: one that the operator allows, one that nobody allows, and the server's own."""
    doors = []
    for port in (18555, 18557, 18556):
        s = socket.create_server(("127.0.0.1", port))
        threading.Thread(target=lambda s=s: [s.accept()[0].close() for _ in range(99)], daemon=True).start()
        doors.append(s)
    yield
    [s.close() for s in doors]


CONNECT = (
    TRY + "import socket\nfor port in (18555, 18557, 18556): can(port, lambda: socket.create_connection(('127.0.0.1', port), 3).close())\n"
)


def test_without_a_grant_there_is_no_network(real, listening):
    assert set(_tried(real.tool(CONNECT)[1]).values()) == {"no"}
    out = real.tool(
        TRY
        + "import socket\ncan('udp', lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))\ncan('unix', lambda: socket.socket(socket.AF_UNIX))"
    )[1]
    assert set(_tried(out).values()) == {"no"}


def test_with_a_grant_only_the_allowed_ports(real, listening):
    assert _tried(real.tool(CONNECT, network=True)[1]) == {"18555": "YES", "18557": "no", "18556": "no"}
    assert _tried(real.tool(CONNECT, network=True, ports=[443])[1]) == {"18555": "no", "18557": "no", "18556": "no"}, (
        "a request can make it narrower"
    )


@pytest.mark.parametrize("ports", [[18557], [18555, 18557], [8283], [5432], [0], [70000], ["443"], [True], []], ids=str)
def test_a_request_can_not_open_a_port(real, listening, ports):
    code, out, err = real.tool(CONNECT, network=True, ports=ports)
    assert code == 1 and out == "" and err.splitlines()[-1].startswith("ToolsRequestError: ")


def test_the_port_of_the_api_is_closed_even_if_the_operator_lists_it(make, files, listening):
    real = make(Real, THETA_AGENT_FILES=files, LETTA_LANDLOCK_TCP_CONNECT_PORTS="443,18556", THETA_API_PORT="18556")
    code, out, err = real.tool(CONNECT, network=True)
    assert code == 1 and out == "" and "18556" in err


# --- the request itself -------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "wrong",
    [
        "[]", "null", "{}", '{"script": 1}', '{"script": "print(1)", "env": []}', '{"script": "print(1)", "env": {"A": 1}}', '{"script": "print(1)", "env": {"A=B": "x"}}',
        '{"script": "print(1)", "env": {"A": "x\\u0000"}}', '{"script": "print(1)", "network": "yes"}', '{"script": "print(1)", "limits": {"nofile": "many"}}', '{"script": "print(1)", "limits": {"nofile": -1}}',
        '{"script": "print(1)", "limits": {"unknown": 1}}', '{"script": "print(1)", "limits": {"as": 0}}', '{"script": "print(1) # \\ud800"}', '{"script": "print(1)", "env": {"A": "\\udc00"}}', '{"script": "print(1)", "block_fork": 0}', '{"script": "print(1)", "blocked_syscalls": "all"}', '{"script": "print(1)"', "\xff",
        '{"script": "print(1)", "script": "print(2)"}', "[" * 100_000,
    ],
    ids=lambda x: x[:60],
)  # fmt: skip
def test_a_request_that_is_wrong_runs_nothing(real, wrong):
    why, code, out, err = real.ask(wrong.encode("latin-1"))
    last = err.decode().splitlines()[-1]
    assert (why, code, out) == (ENDED, 1, b"") and last.startswith("ToolsRequestError: ") and "print(" not in last


@pytest.mark.parametrize(
    "field",
    [
        "allow_unsandboxed",
        "allow_landlock_abi_below_3",
        "allowed_read_paths",
        "allowed_write_paths",
        "allowed_execute_paths",
        "allow_tcp_bind",
        "python",
        "reduced_isolation",
        "something",
    ],
)
def test_what_a_request_may_not_even_ask_for(real, field):
    """The two opt-ins belong to the operator and stand in the runner's own settings. Paths are fixed."""
    code, out, err = real.tool("print('ran')", **{field: "true"})
    assert code == 1 and out == "" and field in err


def test_the_limits_arrive(real):
    body = "import resource as r; print([r.getrlimit(x)[0] for x in (r.RLIMIT_CORE, r.RLIMIT_NOFILE, r.RLIMIT_FSIZE, r.RLIMIT_CPU)])"
    assert real.tool(body, limits={"core": 0, "nofile": 99, "fsize": 12345, "cpu": 7})[1] == "[0, 99, 12345, 7]\n"
    assert real.tool(body)[1] == "[0, 256, 67108864, 185]\n", "the same as today if nothing is said"


def test_forking_is_closed_unless_the_request_opens_it(real):
    body = "import os\ntry:\n  p = os.fork()\n  if p == 0: os._exit(5)\n  print(os.waitpid(p, 0)[1] >> 8)\nexcept OSError: print('no')"
    assert real.tool(body)[1] == "no\n" and real.tool(body, block_fork=False)[1] == "5\n"


def test_dangerous_calls_stay_closed_whatever_the_request_says(real):
    body = "import ctypes, os\nl = ctypes.CDLL(None, use_errno=True)\nfor n in (101, 165, 425, 161): print(l.syscall(n, 0, 0, 0, 0, 0), ctypes.get_errno())"
    if not Path("/lib64/ld-linux-x86-64.so.2").exists():
        pytest.skip("the numbers are those of x86-64")
    assert set(real.tool(body, blocked_syscalls=[])[1].splitlines()) <= {"-1 1", "-1 13", "-1 38"}


def test_no_memory_that_belongs_to_nobody(real):
    """If memory runs out, the kernel ends the process with the most. What lies in a memfd counts for none, so it would end another one's tool."""
    assert real.tool("import os\ntry: os.memfd_create('x'); print('YES')\nexcept (OSError, AttributeError): print('no')")[1] == "no\n"
    numbers = {"x86_64": (319, 447), "aarch64": (279, 447)}[os.uname().machine]
    body = f"import ctypes\nl = ctypes.CDLL(None)\nfor n in {numbers}: print(l.syscall(n, b'x', 0))"
    assert real.tool(body)[1] == "-1\n-1\n"


def test_sending_makes_no_connection(listening):
    """Landlock's rules for ports are at connect(). Some kernels don't look at a connection that is made while sending, so the filter has to refuse it:
    here it stands alone."""
    code = f"""
import ctypes, importlib.util, os, socket, struct
spec = importlib.util.spec_from_file_location("rules", {str(RUNNER.parents[1] / "services/tool_sandbox/_landlock_ctypes.py")!r})
rules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rules)
rules.prctl_set_no_new_privs()
rules.apply_seccomp_filter([], block_fork=True, allow_network=True, tool_pid=os.getpid())
at, l = ("127.0.0.1", 18557), ctypes.CDLL(None, use_errno=True)
def attempt(send):
    try:
        with socket.socket() as s:
            send(s)
            return "YES"
    except OSError as error:
        return error.errno
print(attempt(lambda s: s.sendto(b"x", 0x20000000, at)), attempt(lambda s: s.sendmsg([b"x"], [], 0x20000000 | 0x4000, at)))
print(l.sendmmsg(0, None, 0, 0x20000000), ctypes.get_errno())
print(attempt(lambda s: (s.connect(at), s.send(b"x"), s.sendmsg([b"x"]))))
"""
    done = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)
    assert done.stdout.splitlines() == ["13 13", "-1 13", "YES"], done.stdout + done.stderr


def test_a_tool_can_not_signal_anybody(real):
    out = real.tool(
        TRY + "can('its keeper', lambda: os.kill(os.getppid(), 0))\ncan('PID 1', lambda: os.kill(1, 0))\ncan('all', lambda: os.kill(-1, 0))"
    )[1]
    assert set(_tried(out).values()) == {"no"}


OTHERS = (
    TRY
    + """
import ctypes, fcntl, resource
libc = ctypes.CDLL(None, use_errno=True)
def call(number, *arguments):
    if libc.syscall(number, *(ctypes.c_long(a) for a in arguments)) < 0: raise OSError(ctypes.get_errno(), '')
other = os.fork()  # a process of the same user
if not other:
    import time; time.sleep(1); os._exit(0)
can('limits', lambda: resource.prlimit(other, resource.RLIMIT_NOFILE))
can('its own limits', lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (50, 50)))
can('priority', lambda: os.setpriority(os.PRIO_PROCESS, other, 5))
can('processor', lambda: os.sched_setaffinity(other, {0}))
can('its own processor', lambda: os.sched_setaffinity(0, os.sched_getaffinity(0)))
can('scheduler', lambda: os.sched_setscheduler(other, os.SCHED_BATCH, os.sched_param(0)))
r, w = os.pipe()
can('owner', lambda: fcntl.fcntl(r, fcntl.F_SETOWN, other))
can('signal', lambda: fcntl.fcntl(r, fcntl.F_SETSIG, 9))
if os.uname().machine == 'x86_64':
    can('owner by a longer number', lambda: call(72, r, fcntl.F_SETOWN | 1 << 32, other))
    can('ioctl', lambda: call(16, r, 0x8901, 0))
can('flags', lambda: fcntl.fcntl(r, fcntl.F_SETFL, os.O_NONBLOCK))
"""
)


def test_a_tool_can_not_change_another_process(real):
    """Neither its limits, nor when it runs, nor a signal by way of a file. The filter is the one of all sandboxes, also without this container."""
    out = _tried(real.tool(OTHERS, block_fork=False)[1])
    assert {k for k, v in out.items() if v == "YES"} == {"its own limits", "its own processor", "flags"}, out


def test_a_link_in_the_place_of_the_agents_folder(real, files):
    other = "agent-77777777-2222-4333-8444-555555555555"
    (files / other).symlink_to("/")
    code, out, err = real.tool("print('ran')", agent=other)
    assert code == 1 and out == "" and "link" in err


def test_the_user_of_the_tool(real):
    out = real.tool("import os; print(os.getuid(), os.getgroups())")[1]
    assert out == (f"{TOOLS} []\n" if ROOT else out)


def test_modules_of_a_tool_can_not_shadow_the_wrapper(real):
    """The request can't put anything on the way of what runs before the sandbox is closed."""
    code, out, err = real.tool("print('ran')", env={"PYTHONPATH": "/tmp", "LD_PRELOAD": "/tmp/x.so", "PYTHONSTARTUP": "/tmp/x.py"})
    assert "ran" in out or code != 0
    assert "Traceback" not in err
    assert err.count("ld.so") <= 1, "only the tool itself gets them, when the sandbox is closed"


def test_the_log_stays_empty(real):
    real.tool("raise SystemExit('SECRET')  # SECRET", env={"A": "SECRET"})
    real.ask('{"script": 1, "SECRET": 1}')
    assert "SECRET" not in real.text()


def test_the_log_says_what_the_kernel_enforces(real):
    """The server can't know: another kernel may run this container. So the server's own line sends the operator here."""
    line = real.text().splitlines()[0]
    assert line.startswith("Tool sandbox: executor landlock, Landlock ABI ") and "Tools: run sandboxed." in line
    assert "TCP connect to ports 53, 443, 18555 only" in line

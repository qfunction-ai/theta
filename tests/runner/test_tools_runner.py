"""The runner starts tools in a container of its own. It's the only process of Theta that keeps rights of root.

These tests start the real program and talk to it through its socket. As root (in a container, see scripts/checks/runner_tests.sh)
tools get their own user. Without root the same tests run with one user, and those about users are skipped.
"""

import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from rig import (
    ANSWER,
    BUSY,
    ENDED,
    MAGIC,
    OTHER,
    REFUSED,
    REQUEST,
    ROOT,
    RUNNER,
    SERVER,
    TIME,
    TOO_MUCH,
    TOOL,
    TOOLS,
    TWO_RIGHTS,
    Runner,
    needs_root,
)

# --- an ordinary tool -----------------------------------------------------------------------------------------------


def test_the_two_outputs_and_the_code_come_back_apart(runner):
    why, code, out, err = runner.ask("import sys; print('out'); print('err', file=sys.stderr); sys.exit(7)")
    assert (why, code, out, err) == (ENDED, 7, b"out\n", b"err\n")
    assert runner.is_clean()


def test_bytes_stay_as_they_are(runner):
    body = "import os; os.write(1, bytes(range(256)) * 300)"
    assert runner.ask(body)[2] == bytes(range(256)) * 300


def test_a_signal_is_a_negative_code(runner):
    assert runner.ask("import os; os.kill(os.getpid(), 9)")[:2] == (ENDED, -9)


def test_the_surroundings_of_a_tool(runner):
    body = """
import os, resource
print(sorted(os.environ), os.getcwd(), sorted(os.listdir('.')))
print(sorted(int(x) for x in os.listdir('/proc/self/fd'))[:3], len(os.listdir('/proc/self/fd')))
print(os.getsid(0) == os.getpid(), oct(os.umask(0)), open('/proc/self/oom_score_adj').read().strip())
status = open('/proc/self/status').read()
print([line.split()[1] for line in status.splitlines() if line.startswith('NoNewPrivs')])
"""
    first, fds, session, rights = runner.ask(body)[2].decode().splitlines()
    assert "A_SECRET" not in first and "THETA" not in first and "[]" in first, "an empty folder, and only the fixed environment"
    assert str(runner.work) in first
    assert fds == "[0, 1, 2] 4", "nothing of the runner stays open (the fourth is the list itself)"
    assert session.split() == ["True", "0o77", "1000"] and rights == "['1']"


@needs_root
def test_a_tool_inherits_nothing_open(runner):
    """No socket of the runner, and no other tool's pipe."""
    assert runner.ask("import os; print(sorted(os.listdir('/proc/self/fd'), key=int)[:-1])")[2] == b"['0', '1', '2']\n"


def test_a_tool_is_its_own_user_for_good(runner):
    body = """
import os
print(os.getresuid(), os.getresgid(), os.getgroups())
print([l.split()[1] for l in open('/proc/self/status') if l.startswith('Cap')])
for f in (lambda: os.setuid(0), lambda: os.setuid(21001), lambda: os.setgroups([0]), lambda: open('/proc/%d/environ' % os.getppid()).read(), lambda: os.kill(os.getppid(), 9)):
    try: f(); print('COULD')
    except OSError: print('no')
"""
    lines = runner.ask(body)[2].decode().splitlines()
    assert lines[0] == f"({TOOLS}, {TOOLS}, {TOOLS}) ({TOOLS}, {TOOLS}, {TOOLS}) []"
    assert lines[2:] == ["no"] * 5
    effective, permitted = eval(lines[1])[2], eval(lines[1])[1]
    assert int(effective, 16) == int(permitted, 16) == 0


def test_each_tool_has_a_folder_of_its_own(runner):
    places = {runner.ask("import os; print(os.getcwd()); open('x', 'w').write('x')")[2] for _ in range(5)}
    assert len(places) == 5 and runner.is_clean()


# --- who may ask --------------------------------------------------------------------------------------------------


def test_a_tool_does_not_see_the_names_of_the_others(runner):
    body = f"import os\ntry: print(os.listdir({str(runner.work)!r}))\nexcept OSError: print('no')"
    assert runner.ask(body)[2] == b"no\n"


@needs_root
@pytest.mark.parametrize("uid", [TOOLS, OTHER, 0])
def test_only_the_server_may_ask(runner, uid):
    assert runner.ask("print(1)", uid=uid) is None
    assert runner.ask("print(1)")[0] == ENDED


@needs_root
def test_a_tool_that_finds_the_socket_gets_nothing(runner):
    body = f"""
import socket, struct
s = socket.socket(socket.AF_UNIX); s.connect({str(runner.socket)!r})
try:
    s.sendall(struct.pack('>4sBIIIII', b'THR1', 1, 1000, 99, 99, 0, 8) + b'print(1)'); print(s.recv(99))
except OSError: print(b'')
"""
    assert runner.ask(body)[2] == b"b''\n"


# --- requests that are wrong --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "wrong",
    [
        {"magic": b"GET "},
        {"kind": 0},
        {"kind": 99},
        {"length": 0},
        {"length": 2**32 - 1},
        {"length": 16 * 1024 * 1024 + 1},
        {"seconds": 0},
        {"seconds": 4_000_000},
        {"most": 2**32 - 1},
        {"most_errors": 2**32 - 1},
        {"most_files": 2**32 - 1},
    ],
    ids=str,
)
def test_a_wrong_header_is_refused_and_the_next_one_works(runner, wrong):
    started = time.monotonic()
    answer = runner.ask("print(1)", **wrong)
    assert answer is not None and answer[0] == REFUSED and answer[2:] == (b"", b""), wrong
    assert time.monotonic() - started < 2, "it doesn't wait for a body that it won't take"
    assert runner.ask("print(1)")[2] == b"1\n"


def test_half_a_request_ends_by_itself(runner):
    """5 seconds for the whole request, however it trickles in."""
    slow, started = runner.connect(), time.monotonic()
    whole = REQUEST.pack(MAGIC, TOOL, 1000, 99, 99, 0, 1000) + b"#" * 500
    got = None
    for i in range(0, 200):
        try:
            slow.sendall(whole[i : i + 1])
        except OSError:
            break
        time.sleep(0.05)
    slow.settimeout(1)
    got = runner.answer(slow)
    assert got is None or got[0] == REFUSED
    assert 3 < time.monotonic() - started < 12 and runner.is_clean()


def test_root_does_not_open_the_body(runner):
    """What isn't text isn't the runner's business: only the program of the tool complains."""
    why, code, _out, err = runner.ask(b"\xff\xfe\x00[[[[")
    assert why == ENDED and code == 1 and b"Error" in err
    assert runner.process.poll() is None


def test_many_half_requests_do_not_stop_the_others(make):
    runner = make(THETA_TOOLS_AT_ONCE=4)
    half = [runner.connect() for _ in range(100)]
    for s in half[:50]:
        s.sendall(b"THR1")
    time.sleep(0.3)
    answers = [runner.ask("print(1)") for _ in range(3)]
    assert all(a is None or a[0] in (ENDED, BUSY) for a in answers)
    [s.close() for s in half]
    end = time.monotonic() + 8
    while (a := runner.ask("print(1)")) is None or a[0] != ENDED:
        assert time.monotonic() < end, "it has to work again when they are gone"
        time.sleep(0.1)


# --- limits -------------------------------------------------------------------------------------------------------


def _about(started, seconds):
    took = time.monotonic() - started
    return seconds * 0.8 <= took <= seconds + 1.5


STUBBORN = {
    "it sleeps": "import time; print('first'); time.sleep(60)",
    "it closes its outputs": "import os, time; print('first'); os.close(1); os.close(2); time.sleep(60)",
    "it calculates": "print('first')\nwhile True: pass",
    "it doesn't want to end": "import signal, time\nfor s in range(1, 32):\n  try: signal.signal(s, signal.SIG_IGN)\n  except OSError: pass\nprint('first'); time.sleep(60)",
    "it stopped itself": "import os, signal; print('first'); os.kill(os.getpid(), signal.SIGSTOP)",
}


@pytest.mark.parametrize("how", STUBBORN)
def test_the_time_is_over(runner, how):
    started = time.monotonic()
    why, code, out, err = runner.ask(STUBBORN[how], seconds=1)
    assert why == TIME and out == b"first\n" and _about(started, 1), (why, code, out, err, time.monotonic() - started)
    assert runner.is_clean()


@pytest.mark.parametrize("stream", [1, 2])
def test_too_much_output(runner, stream):
    body = f"import os\nwhile True: os.write({stream}, b'x' * 5000)"
    more = {"most": 30_000, "most_errors": 200_000} if stream == 1 else {"most": 200_000, "most_errors": 30_000}
    why, _code, *both = runner.ask(body, seconds=20, **more)
    assert why == TOO_MUCH and both[stream - 1] == b"x" * 30_000 and both[2 - stream] == b""
    assert runner.is_clean()


def test_output_that_comes_in_pieces(runner):
    """With pauses in between, on both outputs, and more than a pipe holds."""
    body = "import sys, time\nfor i in range(5): sys.stdout.write(str(i) * 40000); sys.stdout.flush(); sys.stderr.write(str(i) * 9000); sys.stderr.flush(); time.sleep(0.15)"
    why, code, out, err = runner.ask(body, most=500_000)
    assert (
        (why, code) == (ENDED, 0)
        and out == b"".join(b"%d" % i * 40_000 for i in range(5))
        and err == b"".join(b"%d" % i * 9_000 for i in range(5))
    )


def test_an_output_that_is_closed_early(runner):
    """The tool goes on, and its time isn't used up."""
    started = time.monotonic()
    body = "import os, time; os.write(1, b'first'); os.close(1); time.sleep(0.5); os.write(2, b'second'); os._exit(4)"
    assert runner.ask(body, seconds=20) == (ENDED, 4, b"first", b"second") and time.monotonic() - started < 3


def test_a_large_request(runner):
    assert runner.ask("print(1)\n#" + "x" * 5_000_000)[:3] == (ENDED, 0, b"1\n")


def test_exactly_as_much_as_allowed_is_fine(runner):
    assert runner.ask("import os; os.write(1, b'x' * 30000)", most=30_000)[::2] == (ENDED, b"x" * 30_000)


def test_no_more_tools_at_once_than_allowed(make):
    runner = make(THETA_TOOLS_AT_ONCE=3)
    going = [runner.send("import time; time.sleep(3); print('done')") for _ in range(3)]
    time.sleep(0.5)
    started = time.monotonic()
    assert runner.ask("print(1)")[0] == BUSY and time.monotonic() - started < 1
    assert [runner.answer(s)[2] for s in going] == [b"done\n"] * 3
    runner._wait(lambda: runner.ask("print(1)")[0] == ENDED, 2)


def test_a_tool_that_can_not_start_says_so(runner):
    """The answer is "busy": nothing has run, so the server may try again. It never looks like a tool that ended well."""
    runner.work.chmod(0o755)
    assert runner.ask("print(1)") == (BUSY, 0, b"", b"")
    runner.work.chmod(0o1733)
    assert runner.ask("print(1)")[2] == b"1\n" and runner.is_clean()


def test_somebody_who_only_connects_takes_no_place(make):
    runner = make(THETA_TOOLS_AT_ONCE=1)
    idle = [runner.connect() for _ in range(5)]
    time.sleep(0.2)
    assert runner.ask("print(1)")[0] == ENDED
    [s.close() for s in idle]


def test_fifty_after_and_beside_each_other(make):
    runner, got = make(THETA_TOOLS_AT_ONCE=64), []
    threads = [threading.Thread(target=lambda i=i: got.append((i, runner.ask(f"print({i})")))) for i in range(50)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(got) == [(i, (ENDED, 0, b"%d\n" % i, b"")) for i in range(50)] and runner.is_clean()


def test_the_last_words_of_a_tool_on_a_busy_machine(monkeypatch):
    """The end of the tool is seen first, and then nothing else runs for longer than the time for the rest."""
    module = {"__file__": str(RUNNER), "__name__": "tools_runner"}
    exec(compile(RUNNER.read_text(), "tools_runner", "exec"), module)
    tool, pipes = object.__new__(module["Tool"]), [os.pipe() for _ in range(4)]
    (tool.stdin, tool.process, tool.stdout, tool.stderr), writers = [read for read, _ in pipes], [write for _, write in pipes]
    tool.ended, tool.got, tool.body = {}, {tool.stdout: bytearray(), tool.stderr: bytearray()}, memoryview(b"")
    here, there = socket.socketpair()
    real, seen = module["select"].select, []

    def only_the_end_at_first(*args):
        seen.append(args)
        if len(seen) > 1:
            return real(*args)
        os.write(writers[2], b"last words")
        return [tool.process], [], []

    monkeypatch.setattr(module["select"], "select", only_the_end_at_first)
    module["REST_SECONDS"] = 0
    how = tool.watch(here, 5, 100, 100)
    assert (how, tool.got[tool.stdout]) == (ENDED, b"last words")
    [os.close(x) for pair in pipes for x in pair]
    there.close()


# --- the files that a tool leaves in the folder "staging" ----------------------------------------------------------------


def test_the_files_come_back(runner):
    body = """
import os
print(sorted(os.listdir('.')))
open('staging/a.txt', 'w').write('A'); os.makedirs('staging/deep/er'); open('staging/deep/er/ü.bin', 'wb').write(bytes(range(256)) * 1000)
open('staging/empty', 'w'); open('not-there', 'w').write('x')
"""
    assert runner.ask(body, most_files=1_000_000)[:3] == (ENDED, 0, b"['staging']\n")
    assert Runner.files == {b"a.txt": b"A", "deep/er/ü.bin".encode(): bytes(range(256)) * 1000, b"empty": b""} and runner.is_clean()


def test_without_the_wish_there_is_no_such_folder(runner):
    assert runner.ask("import os; print(os.listdir('.')); os.mkdir('staging'); open('staging/a', 'w')")[2] == b"[]\n"
    assert Runner.files == {}


def test_only_ordinary_files_come_back(runner, tmp_path):
    """No link to somewhere else, no pipe, no socket, no file with a second name."""
    body = """
import os, socket
os.chdir('staging')
open('good', 'w').write('good'); open('twice', 'w').write('x'); os.link('twice', 'twice2')
os.symlink('/etc/passwd', 'link'); os.symlink('/etc', 'folder'); os.mkfifo('pipe'); s = socket.socket(socket.AF_UNIX); s.bind('sock')
"""
    started = time.monotonic()
    assert runner.ask(body, most_files=1_000_000)[0] == ENDED and time.monotonic() - started < 3
    assert Runner.files == {b"good": b"good"} and runner.is_clean()


def test_a_link_in_the_place_of_the_folder(runner):
    body = "import os; os.rmdir('staging'); os.symlink('/etc', 'staging')"
    assert runner.ask(body, most_files=1_000_000)[0] == ENDED and Runner.files == {}


def test_files_that_are_too_large_are_named(runner):
    body = """
import os
os.chdir('staging'); open('1', 'w').write('x' * 600); open('2', 'w').write('x' * 600); open('3', 'w').write('x' * 100)
f = open('4', 'w'); f.truncate(1 << 30)
"""
    assert runner.ask(body, most_files=1000)[0] == ENDED
    assert Runner.files == {b"1": b"x" * 600, b"2": 600, b"3": b"x" * 100, b"4": 1 << 30}


def test_a_thousand_files_are_the_most(runner):
    assert runner.ask("[open(f'staging/{i:05}', 'w') for i in range(3000)]", most_files=1_000_000)[0] == ENDED
    assert len(Runner.files) == 1000 and runner.is_clean()


def test_modes_do_not_hide_a_file(runner):
    body = "import os; os.mkdir('staging/d'); open('staging/d/f', 'w').write('x'); [os.chmod(p, 0) for p in ('staging/d/f', 'staging/d', 'staging')]"
    assert runner.ask(body, most_files=1000)[0] == ENDED and Runner.files == {b"d/f": b"x"}


@pytest.mark.parametrize("how,why", [("import time; time.sleep(60)", TIME), ("while True: print('x' * 999)", TOO_MUCH)])
def test_a_tool_that_was_stopped_brings_no_files(runner, how, why):
    """They could be half written."""
    assert runner.ask(f"open('staging/a', 'w').write('x')\n{how}", most_files=1000, seconds=1)[0] == why and Runner.files == {}


class LosesFiles(Runner):
    def command(self):
        *python, program = super().command()
        return [*python, program.replace("tools_runner.main()", "tools_runner.pack = lambda *_: 1 / 0\ntools_runner.main()")]


def test_lost_files_are_no_success(make):
    """The helper that packs them can fail, for example without memory. The tool has run, so this isn't "busy" either."""
    runner = make(LosesFiles)
    why, code, out, err = runner.ask("open('staging/a', 'w').write('x'); print('fine')", most_files=1000)
    assert (why, code, out) == (ENDED, 1, b"fine\n") and b"lost" in err and runner.is_clean()
    assert runner.ask("print(1)")[:3] == (ENDED, 0, b"1\n"), "without files nothing is lost"


def test_files_of_a_tool_that_failed_do_come(runner):
    assert runner.ask("open('staging/a', 'w').write('x'); raise SystemExit(3)", most_files=1000)[1] == 3 and Runner.files == {b"a": b"x"}


# --- nothing gets away ------------------------------------------------------------------------------------------------

LEAVES = """
import os, sys, time
for i in range(4):
    if os.fork() == 0:
        os.setsid()
        if os.fork() == 0:
            {close}
            time.sleep(60)
        os._exit(0)
print('done'); sys.stdout.flush()
"""


@pytest.mark.parametrize("close", ["os.closerange(0, 3)", "pass"], ids=["with closed outputs", "with open outputs"])
def test_what_a_tool_leaves_behind_ends_with_it(runner, close):
    """Also what left its group and its parent. If such a one keeps the output open, the answer doesn't wait for it."""
    started = time.monotonic()
    why, code, out, _err = runner.ask(LEAVES.format(close=close), seconds=20)
    assert (why, code, out) == (ENDED, 0, b"done\n") and time.monotonic() - started < 5
    assert runner.is_clean()


def test_a_tool_that_forks_faster_than_anybody_can_kill(runner):
    body = """
import os, resource, time
most = min(x for x in (400, resource.getrlimit(resource.RLIMIT_NPROC)[1]) if x > 0)
resource.setrlimit(resource.RLIMIT_NPROC, (most, most))
while True:
    try:
        if os.fork() == 0: os.setsid()
    except OSError: time.sleep(0.001)
"""
    if not ROOT:
        pytest.skip("the limit would count the processes of this user")
    assert runner.ask(body, seconds=1)[0] == TIME and runner.is_clean()
    assert runner.ask("print(1)")[2] == b"1\n"


def test_the_caller_leaves(runner):
    s = runner.send("import time; time.sleep(60)", seconds=60)
    runner._wait(lambda: runner.left_over()[0])
    s.close()
    assert runner.is_clean()


def test_a_caller_that_does_not_read_does_not_hold_anything(runner):
    s = runner.send("import os; [os.write(1, b'x' * 50000) for _ in range(200)]", most=10_000_000, seconds=2)
    time.sleep(1)
    assert runner.ask("print(1)")[2] == b"1\n"
    end = time.monotonic() + 15
    while runner.left_over() != ([], []) or _children(runner.process.pid):
        assert time.monotonic() < end
        time.sleep(0.1)
    s.close()


@pytest.mark.parametrize("mode", ["0o000", "0o500"])
def test_a_folder_with_odd_modes_is_removed(runner, mode):
    body = f"""
import os
os.makedirs('a/b/c'); open('a/b/c/x', 'w').write('x'); os.symlink('/etc', 'a/link'); os.symlink('nowhere', 'a/gone')
for d in ('a/b/c', 'a/b', 'a', '.'): os.chmod(d, {mode})
"""
    assert runner.ask(body)[0] == ENDED and runner.is_clean()
    assert os.path.exists("/etc/passwd")


DEEP = """
import os
{start}
for i in range(3000):
    os.mkdir('d'); open('f', 'w').write('x'); os.chdir('d')
    if i % 7 == 0: os.chmod('.', 0o300)
"""


def test_a_folder_that_is_deeper_than_a_path_can_be(runner):
    assert runner.ask(DEEP.format(start=""))[0] == ENDED and runner.is_clean()
    assert runner.ask(DEEP.format(start="os.chdir('staging')"), most_files=1_000_000)[0] == ENDED and runner.is_clean()
    assert Runner.files[b"f"] == b"x" == Runner.files[b"d/d/f"] and len(Runner.files) <= 1000
    assert runner.ask("print(1)")[2] == b"1\n" and "could not" not in runner.text()


@needs_root
def test_removing_follows_no_link(runner, tmp_path):
    """A tool can't make the runner touch something outside: it removes as the tool's user, and only what lies in the folder."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("x")
    for p in (outside, outside / "keep"):
        os.chown(p, TOOLS, TOOLS)
        p.chmod(0o600 if p.is_file() else 0o711)
    before = outside.stat().st_mode
    runner.ask(
        f"import os; os.symlink({str(outside)!r}, 'd'); os.symlink({str(outside / 'keep')!r}, 'f'); os.link({str(outside / 'keep')!r}, 'hard')"
    )
    assert runner.is_clean() and (outside / "keep").read_text() == "x" and outside.stat().st_mode == before


# --- the runner itself --------------------------------------------------------------------------------------------------


def _children(pid):
    return [int(p) for t in Path(f"/proc/{pid}/task").iterdir() for p in (t / "children").read_text().split()]


def test_a_keeper_that_is_killed_leaves_nothing(runner):
    """Out of memory, for example."""
    s = runner.send("import time; time.sleep(60)", seconds=60)
    runner._wait(lambda: runner.left_over()[0])
    keepers = _children(runner.process.pid)
    assert keepers
    other = runner.send("import time; time.sleep(2); print('still there')")
    runner._wait(lambda: len(runner.left_over()[0]) == 2)
    for k in keepers:
        os.kill(k, 9)
    runner._wait(lambda: runner.left_over()[1:] and len(runner.left_over()[1]) == 1, 1.5)  # its folder goes while the other tool still runs
    assert runner.answer(other)[2] == b"still there\n"
    assert runner.answer(s) in (None, (BUSY, 0, b"", b"")) and runner.is_clean()
    assert runner.ask("print(1)")[2] == b"1\n"


@pytest.mark.parametrize("sign", [signal.SIGTERM, signal.SIGINT])
def test_the_end_of_the_runner_ends_the_tools(make, sign):
    runner = make()
    s = [runner.send("import signal, time; signal.signal(15, signal.SIG_IGN); time.sleep(60)", seconds=60) for _ in range(3)]
    runner._wait(lambda: len(runner.left_over()[0]) == 3)
    time.sleep(0.3)
    runner.process.send_signal(sign)
    assert runner.process.wait(8) == 0
    assert runner.left_over()[0] == []
    [x.close() for x in s]


def test_an_old_socket_is_no_hindrance(runner):
    """After a power cut, the volume still has it."""
    runner.process.kill()
    runner.process.wait()
    while runner._answers():  # a keeper of the old one may have it open for a moment
        time.sleep(0.01)
    assert runner.socket.exists()
    for name, uid in (("a", TOOLS), ("b", TOOLS + 7)):  # tools that ran at that moment have left their folders, too
        (runner.work / name / "x").mkdir(parents=True)
        for path in (runner.work / name / "x", runner.work / name):
            os.chown(path, uid, TOOLS)
    runner.process = subprocess.Popen(runner.process.args, env=runner_env(runner), stdout=runner.log, stderr=runner.log)
    runner._wait(runner._answers)
    assert os.listdir(runner.work) == []
    assert runner.ask("print(1)")[2] == b"1\n"


def runner_env(runner):
    return {
        "PATH": os.environ["PATH"], "THETA_TOOLS_SOCKET": str(runner.socket), "THETA_TOOLS_WORK": str(runner.work), "THETA_TOOLS_CALLER_UID": str(SERVER),
        "THETA_TOOLS_UID": str(TOOLS), "THETA_TOOLS_GID": str(TOOLS if ROOT else os.getegid()), "THETA_TOOLS_AT_ONCE": "8",
    }  # fmt: skip


@pytest.mark.parametrize(
    "wrong",
    [
        {"THETA_TOOLS_UID": "0"},
        {"THETA_TOOLS_GID": "0"},
        {"THETA_TOOLS_UID": "x"},
        {"THETA_TOOLS_CALLER_UID": ""},
        {"THETA_TOOLS_AT_ONCE": "0"},
        {"THETA_TOOLS_WORK": "/not/there"},
    ],
    ids=str,
)
def test_wrong_settings_stop_the_start(tmp_path, wrong):
    (tmp_path / "work").mkdir()
    env = {"PATH": os.environ["PATH"], "THETA_TOOLS_SOCKET": str(tmp_path / "s"), "THETA_TOOLS_WORK": str(tmp_path / "work"), "THETA_TOOLS_CALLER_UID": "21001", "THETA_TOOLS_UID": "1000", "THETA_TOOLS_GID": "1000", "THETA_TOOLS_AT_ONCE": "8", **wrong}  # fmt: skip
    done = subprocess.run([sys.executable, "-I", str(RUNNER)], env=env, capture_output=True, text=True, timeout=10)
    assert done.returncode == 2 and next(iter(wrong)) in done.stderr and "Traceback" not in done.stderr


@needs_root
def test_the_tools_may_not_be_the_server(tmp_path):
    (tmp_path / "work").mkdir()
    env = {"PATH": os.environ["PATH"], "THETA_TOOLS_SOCKET": str(tmp_path / "s"), "THETA_TOOLS_WORK": str(tmp_path / "work"), "THETA_TOOLS_CALLER_UID": "1000", "THETA_TOOLS_UID": "1000", "THETA_TOOLS_GID": "1000", "THETA_TOOLS_AT_ONCE": "8"}  # fmt: skip
    for caller in ("1000", "1007"):  # with eight places, eight users
        done = subprocess.run(
            [sys.executable, "-I", str(RUNNER)], env={**env, "THETA_TOOLS_CALLER_UID": caller}, capture_output=True, text=True, timeout=10
        )
        assert done.returncode == 2 and "THETA_TOOLS_CALLER_UID" in done.stderr


def test_the_log_holds_no_text_of_a_tool(runner):
    runner.ask("print('SECRET-OUT'); raise SystemExit('SECRET-ERR')  # SECRET-BODY")
    runner.ask("while True: print('SECRET-OUT')", most=10_000)
    runner.ask("SECRET-BODY", magic=b"SECR")
    assert "SECR" not in runner.text()


MEETS = """
import os, resource, sys, time
open({mine!r} + '.tmp', 'w').write(str(os.getpid()) + ' ' + os.getcwd()); os.chmod({mine!r} + '.tmp', 0o644); os.rename({mine!r} + '.tmp', {mine!r})
while not os.path.exists({theirs!r}): time.sleep(0.01)
pid, folder = open({theirs!r}).read().split(' ')
def can(name, f):
    try: f(); print(name)
    except OSError: pass
can('signal', lambda: os.kill(int(pid), 0))
can('limits', lambda: resource.prlimit(int(pid), resource.RLIMIT_NOFILE, (1, 1)))
can('mode', lambda: os.chmod(folder, 0))
can('list', lambda: os.listdir(folder))
can('memory', lambda: open(f'/proc/{{pid}}/environ').read())
can('priority', lambda: os.setpriority(os.PRIO_PROCESS, int(pid), 5))
time.sleep(1); print(os.getuid())
"""


def test_two_tools_at_the_same_time_can_not_touch_each_other(runner, tmp_path):
    """Without the sandbox here, which doesn't cover all of this. Each place has a user of its own."""
    meeting = tmp_path / "meeting"
    meeting.mkdir()
    meeting.chmod(0o1777)
    a, b = str(meeting / "a"), str(meeting / "b")
    both = [runner.send(MEETS.format(mine=m, theirs=t), seconds=10) for m, t in ((a, b), (b, a))]
    outputs = {runner.answer(s)[2:] for s in both}
    assert outputs == {(b"%d\n" % TOOLS, b""), (b"%d\n" % (TOOLS + 1), b"")} and runner.is_clean()


def test_the_containers_limit_is_shared_out(runner):
    """Only in a container with a limit. One tool that forks leaves enough for the others and for the runner."""
    limits = [
        int(p.read_text())
        for p in (Path("/sys/fs/cgroup/pids.max"), Path("/sys/fs/cgroup/pids/pids.max"))
        if p.exists() and p.read_text().strip() != "max"
    ]
    if not limits:
        pytest.skip("there is no such limit here")
    got = int(runner.ask("import resource; print(resource.getrlimit(resource.RLIMIT_NPROC)[1])")[2])
    assert 10 <= got <= (limits[0] - 65) // 8


def test_ended_processes_do_not_pile_up(runner):
    """What a tool starts and leaves behind belongs to the keeper, and it has to collect it while the tool still runs."""
    body = """
import os, time
for i in range(60):
    if os.fork() == 0:
        if os.fork() == 0: os._exit(0)
        os._exit(0)
    os.wait()
print('done', flush=True); time.sleep(4)
"""
    s = runner.send(body, seconds=10)
    time.sleep(2.5)
    ended = [p for p in Path("/proc").iterdir() if p.name.isdigit() and _state(p) == ("Z", str(TOOLS))]
    assert not ended
    assert runner.answer(s)[2] == b"done\n"


def _state(process):
    try:
        text = (process / "status").read_text()
    except OSError:
        return None
    return text.split("State:\t")[1][0], text.split("Uid:\t")[1].split("\t")[0]


def test_not_too_many_wait(make):
    """Each one is a process. More than 64 without a tool are told that it's busy, or the container could be full of them."""
    runner = make(THETA_TOOLS_AT_ONCE=1)
    waiting = [runner.connect() for _ in range(90)]
    time.sleep(1)
    assert len(_children(runner.process.pid)) == 65
    [s.close() for s in waiting]


def test_large_requests_wait_in_no_memory(make):
    """All places are taken: the next ones are told so, and their bodies aren't kept."""
    runner = make(THETA_TOOLS_AT_ONCE=1)
    going = runner.send("import time; time.sleep(4); print('done')", seconds=10)
    runner._wait(lambda: runner.left_over()[0])
    size = 16 << 20
    waiting = [runner.connect() for _ in range(5)]
    for s in waiting:
        s.sendall(REQUEST.pack(MAGIC, TOOL, 1000, 99, 99, 0, size) + b"#" * (size - 100))
    time.sleep(0.3)
    used = [
        int(line.split()[1])
        for k in _children(runner.process.pid)
        for line in Path(f"/proc/{k}/status").read_text().splitlines()
        if line.startswith("RssAnon")
    ]
    assert len(used) == 6 and max(used) < 12_000, used
    for s in waiting:
        s.sendall(b"#" * 100)
        assert runner.answer(s)[0] == BUSY
    assert runner.answer(going)[2] == b"done\n"


def test_a_caller_that_reads_slowly_gets_everything(runner):
    s = runner.send("import os; os.write(1, b'x' * 9_000_000)", most=10_000_000)
    got = b""
    started = time.monotonic()
    while piece := s.recv(1 << 16 if time.monotonic() - started > 6.5 else 1 << 12):
        got += piece
        if time.monotonic() - started < 6.5:
            time.sleep(0.05)
    assert len(got) == ANSWER.size + 9_000_000


@pytest.mark.parametrize("most", ["0", "257", "-1", "1e3"])
def test_a_wrong_number_of_places(tmp_path, most):
    test_wrong_settings_stop_the_start(tmp_path, {"THETA_TOOLS_AT_ONCE": most})


@needs_root
def test_two_rights_are_enough(runner):
    """As the container has it: SETUID and SETGID, and nothing else. All tests of this file run that way if `setpriv` is there."""
    if not TWO_RIGHTS:
        pytest.skip("no setpriv here")
    status = dict(line.split(":\t", 1) for line in Path(f"/proc/{runner.process.pid}/status").read_text().splitlines())
    both = f"{1 << 6 | 1 << 7:016x}"
    assert (status["CapEff"], status["CapPrm"], status["CapBnd"]) == (both, both, both)
    of_the_tool = runner.ask(
        "print([l.split()[1] for l in open('/proc/self/status') if l.startswith(('NoNewPrivs', 'CapAmb', 'CapInh'))])"
    )[2]
    assert of_the_tool == b"['0000000000000000', '0000000000000000', '1']\n"


# --- a disk for each user ------------------------------------------------------------------------------------------------------


class WithDisks(Runner):
    """The Compose file gives each user of a tool a disk of its own, named by its number."""

    missing = 0

    def command(self):
        self.work.chmod(0o751)
        for i in range(8 - self.missing):
            (self.work / str(TOOLS + i)).mkdir()
        return super().command()


class WithOneMissing(WithDisks):
    missing = 1


@pytest.mark.skipif(not ROOT, reason="the tools are other users")
def test_each_user_works_on_its_own_disk(make):
    runner = make(WithDisks)
    body = "import os, time\nopen('left', 'w').write('x')\nos.mkdir('../another')\nprint(os.getuid(), os.path.dirname(os.getcwd()), flush=True)\ntime.sleep(1)"
    waiting = [runner.send(body) for _ in range(3)]
    seen = [runner.answer(s)[2].decode().split() for s in waiting]
    assert len({user for user, _ in seen}) == 3
    assert all(folder == str(runner.work / user) for user, folder in seen)
    assert not [p for disk in runner.work.iterdir() for p in disk.iterdir()], "nothing stays"
    assert all(p.stat().st_mode & 0o7777 == 0o1733 and p.stat().st_uid == 0 for p in runner.work.iterdir()), (
        "root's, so a tool can't close it"
    )
    assert runner.work.stat().st_mode & 0o7777 == 0o751, (
        "the folder around them belongs to the image, which is read-only: a change there fails"
    )


@pytest.mark.skipif(not ROOT, reason="the tools are other users")
def test_a_disk_that_is_missing_is_a_mistake(tmp_path):
    with pytest.raises(AssertionError, match="for some of the users only"):
        WithOneMissing(tmp_path)

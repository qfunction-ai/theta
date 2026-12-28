"""Starts the real runner and talks to it through its socket. Shared by the tests in this folder."""

import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

RUNNER = Path(__file__).resolve().parents[2] / "letta" / "bin" / "tools_runner.py"
ROOT = os.geteuid() == 0
# High numbers, as in the containers of Theta: the kernel counts the processes of a number for the whole machine, so with 1001 those of an
# ordinary user outside of the container would count against a tool's limit, and it couldn't start
SERVER, TOOLS, OTHER = (21001, 22000, 4242) if ROOT else (os.geteuid(),) * 3
_ONE_USER = threading.Lock()
# exactly what the container has. These tests need more themselves: they look at processes of other users and give files away
TWO_RIGHTS = ["setpriv", "--bounding-set", "-all,+setuid,+setgid", "--inh-caps", "-all"] if ROOT and shutil.which("setpriv") else []
needs_root = pytest.mark.skipif(not ROOT, reason="needs root, so that users can be different")

# request: magic, kind, milliseconds, most output, most error output, most bytes of files, length of the body. All big-endian
# answer: magic, how it ended, exit code, then the lengths of the output, the error output and the files, which follow
REQUEST, ANSWER = struct.Struct(">4sBIIIII"), struct.Struct(">4sBiIII")
# a file: 1 if its content follows and 0 if it was too large, length of its path, its size
FILE = struct.Struct(">BHI")
MAGIC = b"THR1"
ENDED, TIME, TOO_MUCH, BUSY, REFUSED = range(1, 6)
TOOL = 1
# in these tests, the fixed program runs the body as Python. The real one is the Landlock wrapper
START = """
import sys
sys.path.insert(0, {folder!r})
import tools_runner
tools_runner.PROGRAMS = {{1: [sys.executable, "-I", "-u", "-c", "import sys; exec(sys.stdin.read())"]}}
tools_runner.main()
"""


class Runner:
    def __init__(self, folder, **settings):
        self.work, self.socket = folder / "work", folder / "run" / "tools.sock"
        self.work.mkdir()
        self.socket.parent.mkdir()
        for path in (*list(folder.parents)[:3], folder, self.socket.parent):
            if ROOT and path.stat().st_mode & 0o55 != 0o55:  # pytest keeps its folders closed, and tools are another user here
                path.chmod(path.stat().st_mode | 0o55)
        env = {
            "PATH": os.environ["PATH"],
            "THETA_TOOLS_SOCKET": str(self.socket),
            "THETA_TOOLS_WORK": str(self.work),
            "THETA_TOOLS_CALLER_UID": str(SERVER),
            "THETA_TOOLS_UID": str(TOOLS),
            "THETA_TOOLS_GID": str(TOOLS if ROOT else os.getegid()),
            "THETA_TOOLS_AT_ONCE": "8",
            "A_SECRET_OF_THE_RUNNER": "nobody-sees-this",
            **{k: str(v) for k, v in settings.items()},
        }
        self.log = open(folder / "log", "w+")
        self.process = subprocess.Popen(
            [*TWO_RIGHTS, *self.command()], env=env, stdout=self.log, stderr=self.log, **({"extra_groups": [0, OTHER]} if ROOT else {})
        )
        self._wait(lambda: self.socket.exists() and self._answers())

    def command(self):
        return [sys.executable, "-I", "-c", START.format(folder=str(RUNNER.parent))]

    def _answers(self):
        try:
            self.connect().close()
            return True
        except OSError:
            return False

    def _wait(self, condition, seconds=10):
        end = time.monotonic() + seconds
        while not condition():
            assert self.process.poll() is None and time.monotonic() < end, self.text()
            time.sleep(0.01)

    def text(self):
        self.log.flush()
        return Path(self.log.name).read_text()

    def connect(self, uid=SERVER):
        """As another user: a socket keeps the identity of the moment when it connected. The user is one for all threads."""
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(30)
        with _ONE_USER:
            if ROOT:
                os.setresuid(-1, uid, 0)
            try:
                s.connect(str(self.socket))
            finally:
                if ROOT:
                    os.setresuid(0, 0, 0)
        return s

    def send(self, body, seconds=5.0, most=100_000, most_errors=100_000, most_files=0, kind=TOOL, magic=MAGIC, length=None, uid=SERVER):
        s, body = self.connect(uid), body if isinstance(body, bytes) else body.encode()
        try:
            s.sendall(
                REQUEST.pack(magic, kind, int(seconds * 1000), most, most_errors, most_files, len(body) if length is None else length)
                + body
            )
        except (BrokenPipeError, ConnectionResetError):
            pass  # it has answered and closed already
        return s

    @staticmethod
    def answer(s):
        """(how it ended, exit code, output, error output), or None if nothing came. The files are in `answer.files`."""
        data = b""
        try:
            while piece := s.recv(1 << 16):
                data += piece
        except ConnectionResetError:
            pass
        s.close()
        if not data:
            return None
        magic, why, code, out, err, files = ANSWER.unpack(data[: ANSWER.size])
        rest = data[ANSWER.size :]
        assert magic == MAGIC and len(rest) == out + err + files, data[:80]
        Runner.files, at = {}, out + err
        while at < len(rest):
            is_here, name, size = FILE.unpack_from(rest, at)
            at += FILE.size
            path, at = rest[at : at + name], at + name
            Runner.files[path] = rest[at : at + size] if is_here else size
            at += size if is_here else 0
        assert at == len(rest)
        return why, code, rest[:out], rest[out : out + err]

    def ask(self, body, **more):
        return self.answer(self.send(body, **more))

    def left_over(self):
        """Processes of tools, and folders in the work folder."""
        of_tools = []
        for p in Path("/proc").iterdir():
            try:
                if p.name.isdigit() and str(self.work) in os.readlink(p / "cwd"):
                    of_tools.append(int(p.name))
            except OSError:
                pass
        return of_tools, os.listdir(self.work)

    def is_clean(self):
        self._wait(lambda: self.left_over() == ([], []), 5)
        return True

    def end(self):
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            try:
                self.process.wait(10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                raise AssertionError("it didn't stop")
        self.log.close()

"""Runs tools for the server, in a container of their own.

There are two kinds of tools: a script, and the reading of an uploaded file, which nobody should open beside the server's secrets either.

This is the only part of Theta that is root. It needs two rights, SETUID and SETGID, because each tool runs as another user. It holds no secret,
imports nothing but the standard library, and never looks into a request: it reads a header of fixed length and hands the rest on.

    server --(Unix socket)--> runner --> keeper --> the program in PROGRAMS, as the tool's user

The **runner** accepts connections from one user only. For each it starts a **keeper**, which reads the request, starts the tool in a new folder,
holds the clock, and answers. Everything that a tool starts stays below its keeper, however often it forks or leaves its group.

Each **place** for a tool has a user of its own, so two tools at the same time can't touch each other: with one user for all, a tool could change
the limits of another one's processes and the mode of its files, and no sandbox forbids that.

request: magic, kind, milliseconds, most output, most error output, most bytes of files, length of the body. All big-endian
answer:  magic, how it ended, exit code, then the lengths of the output, the error output and the files, which follow
a file:  1 if its content follows and 0 if it was too large, length of its path, its size

A caller that closes its side of the connection has gone, and its tool ends. Of the files, only ordinary ones with one name come back, at most a
thousand, and none from more than fifty folders deep.
"""

import ctypes
import fcntl
import os
import resource
import select
import signal
import socket
import stat
import struct
import sys
import tempfile
import time
import types
from collections import namedtuple

REQUEST, ANSWER, FILE = struct.Struct(">4sBIIIII"), struct.Struct(">4sBiIII"), struct.Struct(">BHI")
MAGIC = b"THR1"
ENDED, TIME, TOO_MUCH, BUSY, REFUSED = range(1, 6)

HERE = os.path.dirname(os.path.abspath(__file__))
CHILD = [sys.executable, "-I", os.path.join(HERE, "tools_child.py")]
PROGRAMS = {1: CHILD, 2: [*CHILD, "read-a-file"]}
MOST_BODY = {1: 16 << 20, 2: 64 << 20}

# what the program gets of the runner's own settings
PASSED_ON = (
    "THETA_AGENT_FILES",
    "THETA_API_PORT",
    "LETTA_LANDLOCK_TCP_CONNECT_PORTS",
    "LETTA_ALLOW_UNSANDBOXED",
    "LETTA_ALLOW_LANDLOCK_ABI_BELOW_3",
)

MOST_ANSWER = 64 << 20  # for each of the two outputs, and for the files
MOST_TIME = 3_600_000
MOST_FILES = 1000
MOST_WAITING = 64  # connections without a tool
REQUEST_SECONDS = 5  # for the whole request, however it trickles in
ANSWER_SECONDS = 5  # for a caller that stops reading
REST_SECONDS = 0.2  # when the tool has ended, but something that it left behind holds its outputs open

PR_SET_CHILD_SUBREAPER, PR_SET_NO_NEW_PRIVS = 36, 38
libc = ctypes.CDLL(None, use_errno=True)
PIDFD_OPEN, CLOSE_ON_EXEC = 434, 1  # the number of the system call is the same on each kind of processor


# `os` has these two only if Python was built for a new enough C library, and the one in our image wasn't.
def memfd_create(name):
    return _or_error(libc.memfd_create(name.encode(), CLOSE_ON_EXEC))


def pidfd_open(pid):
    return _or_error(libc.syscall(PIDFD_OPEN, pid, 0))


def _or_error(result):
    if result < 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))
    return result


def say(text):
    """The log. It never holds anything that comes from a tool or a request."""
    print(text, flush=True)


def stop(text):
    print(text, file=sys.stderr)
    sys.exit(2)


# --- settings and users -------------------------------------------------------------------------------------------------------


User = namedtuple("User", "uid gid")


class Settings:
    def __init__(self, env):
        def number(name, most=2**31 - 1):
            value = env.get(name, "")
            if not value.isascii() or not value.isdigit() or not 1 <= int(value) <= most:
                stop(f"{name} has to be a number from 1 to {most}")
            return int(value)

        self.caller = number("THETA_TOOLS_CALLER_UID")
        first, group = number("THETA_TOOLS_UID"), number("THETA_TOOLS_GID")
        self.at_once = number("THETA_TOOLS_AT_ONCE", 256)
        self.work, self.socket = env.get("THETA_TOOLS_WORK", ""), env.get("THETA_TOOLS_SOCKET", "")
        # THETA_TOOLS_UID is the first one, and the others follow it. All have the same group: it may read the agents' files
        self.users = [User(first + i, group) for i in range(self.at_once)]
        self.processes = most_processes(self.at_once)
        if not os.path.isdir(self.work):
            stop("THETA_TOOLS_WORK has to be a folder")
        # each user can have a disk of its own there, named by its number: then a tool that fills it is in nobody's way
        own = [os.path.join(self.work, str(user.uid)) for user in self.users]
        there = [os.path.isdir(folder) for folder in own]
        if any(there) and not all(there):
            stop(f"THETA_TOOLS_WORK has folders for some of the users only: {first} to {first + self.at_once - 1} are needed, or none")
        self.places = dict(zip(self.users, own if all(there) else [self.work] * self.at_once))
        if not self.socket:
            stop("THETA_TOOLS_SOCKET is missing")
        if first <= self.caller < first + self.at_once:
            stop(f"THETA_TOOLS_CALLER_UID can't be one of the users for tools, {first} to {first + self.at_once - 1}")
        if os.geteuid() != 0:
            stop("the runner has to be root, with the rights SETUID and SETGID")
        if not os.path.exists(f"/proc/self/task/{os.getpid()}/children"):
            stop("this kernel doesn't tell which processes a tool has started (CONFIG_PROC_CHILDREN), so nobody could end them all")
        if not env.get("THETA_API_PORT", "0").isdigit():
            stop("THETA_API_PORT has to be a number")


def most_processes(at_once):
    """For each tool. The container's limit is shared out, and a part of it stays for the keepers and their helpers: or a tool that forks could keep
    the others from being ended and cleaned up. None without such a limit."""
    limit = None
    for path in ("/sys/fs/cgroup/pids.max", "/sys/fs/cgroup/pids/pids.max"):  # the second one on older systems
        try:
            with open(path) as file:
                limit = int(file.read())
        except (OSError, ValueError):  # not there, or "max"
            pass
    if limit is None:
        return None
    ours = 1 + 2 * at_once + MOST_WAITING
    if limit < ours + 10 * at_once:
        stop(f"the container needs a limit of at least {ours + 10 * at_once} processes for THETA_TOOLS_AT_ONCE={at_once}")
    return (limit - ours) // at_once


def become(user):
    """For good. If any step fails, the process ends before it does anything as the wrong user."""
    os.setgroups([])
    os.setresgid(user.gid, user.gid, user.gid)
    os.setresuid(user.uid, user.uid, user.uid)
    if os.getresuid() != (user.uid,) * 3 or os.getresgid() != (user.gid,) * 3 or os.getgroups():
        raise PermissionError("still another user")
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0):
        raise PermissionError("no_new_privs")


# --- ending processes -----------------------------------------------------------------------------------------------------------


def children_of(pid):
    found = []
    try:
        for thread in os.listdir(f"/proc/{pid}/task"):
            with open(f"/proc/{pid}/task/{thread}/children") as file:
                found += map(int, file.read().split())
    except OSError:
        pass  # it has ended meanwhile
    return found


def everything_below(pid, spare):
    found, to_look = [], [pid]
    while to_look:
        new = [child for child in children_of(to_look.pop()) if child not in spare]
        found += new
        to_look += new
    return found


def send(sign, pids, users):
    """Root without the right KILL can't signal another user's process, but with that user as its effective one it can. A tool can't answer in kind:
    that would need the real or the saved user of the runner, and both stay root."""
    for user in users:
        os.setresuid(0, user.uid, 0)
        for pid in pids:
            try:
                os.kill(pid, sign)
            except OSError:
                pass  # it has ended meanwhile, or belongs to another one of the users
        os.setresuid(0, 0, 0)


def end_everything(users, spare=()):
    """Ends all processes below this one, except those in `spare` and what's below them. Gives back how each child ended.

    First nobody moves any more, because who forks faster than this can kill would win otherwise. Then kill and collect until nobody is left:
    a process that ended keeps its number until its parent collects it. When one ends, its children move up to here (subreaper)."""
    stopped, ended = set(), {}
    for _ in range(200):
        new = set(everything_below(os.getpid(), spare)) - stopped
        if not new:
            break
        send(signal.SIGSTOP, new, users)
        stopped |= new
    empty = 0
    while empty < 2:  # the list of children can miss one that moves up at this moment
        nobody = collect(ended)
        left = [child for child in children_of(os.getpid()) if child not in spare]
        send(signal.SIGKILL, left, users)
        empty = 2 if nobody else 0 if left else empty + 1
        time.sleep(0.002)
    return ended


def collect(ended):
    """Everything that has ended, without waiting. True if there's no child at all."""
    while True:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return True
        if not pid:
            return False
        ended[pid] = os.waitstatus_to_exitcode(status)


# --- the folder of a tool ------------------------------------------------------------------------------------------------------


def as_the_tool(user, folder, work, *args):
    """Runs `work(*args)` in `folder`, in a process of its own and as the tool's user: root never touches what a tool has written, and has no right to. What
    `work` writes to its first argument, a pipe, comes back. None if it failed."""
    read, write = os.pipe()
    try:
        pid = fork()
    except OSError:
        os.close(read)
        os.close(write)
        return None
    if pid == 0:
        code = 1
        try:
            become(user)
            os.chdir(folder)
            with open(write, "wb") as pipe:
                work(pipe, *args)
            code = 0
        finally:
            os._exit(code)
    os.close(write)
    with open(read, "rb") as pipe:
        data = pipe.read()
    return data if os.waitpid(pid, 0)[1] == 0 else None


def fork():
    """The container has a limit for processes, and others may use it up for a moment."""
    for _ in range(100):
        try:
            return os.fork()
        except BlockingIOError:
            time.sleep(0.02)
    return os.fork()


def open_folder(name, inside=None):
    """Never through a link, and also if the tool took its own rights away."""
    if stat.S_ISDIR(os.stat(name, dir_fd=inside, follow_symlinks=False).st_mode):
        os.chmod(name, 0o700, dir_fd=inside)
    return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=inside)


def remove(_pipe, name):
    """Folders inside move up to the first level before they're emptied, so it doesn't matter how deep a tool has built them."""
    if not stat.S_ISDIR(os.lstat(name).st_mode):
        return os.unlink(name)
    top, number, new_name = open_folder(name), 0, os.urandom(8).hex()  # a name that the tool can't have taken
    while entries := list(os.scandir(top)):
        for entry in entries:
            if not entry.is_dir(follow_symlinks=False):
                os.unlink(entry.name, dir_fd=top)
                continue
            folder = open_folder(entry.name, top)
            for inner in list(os.scandir(folder)):
                if inner.is_dir(follow_symlinks=False):
                    os.close(open_folder(inner.name, folder))  # a folder without rights can't be moved
                    number += 1
                    os.rename(inner.name, f"{new_name}-{number}", src_dir_fd=folder, dst_dir_fd=top)
                else:
                    os.unlink(inner.name, dir_fd=folder)
            os.close(folder)
            os.rmdir(entry.name, dir_fd=top)
    os.close(top)
    os.rmdir(name)


def pack(pipe, name, most):
    """The ordinary files in the folder "staging", in the order of their names. One that doesn't fit any more is only named."""
    left, count = most, 0

    def go(folder, path):
        nonlocal left, count
        for name in sorted(os.listdir(folder)):
            if count == MOST_FILES:
                return
            found, whole = os.stat(name, dir_fd=folder, follow_symlinks=False), os.fsencode(path + name)
            if stat.S_ISDIR(found.st_mode) and path.count("/") < 50:
                inner = open_folder(name, folder)
                go(inner, f"{path}{name}/")
                os.close(inner)
            elif stat.S_ISREG(found.st_mode) and found.st_nlink == 1 and len(whole) < 2**16:
                count += 1
                if found.st_size > left:
                    pipe.write(FILE.pack(0, len(whole), min(found.st_size, 2**32 - 1)) + whole)
                    continue
                os.chmod(name, 0o600, dir_fd=folder)
                with open(os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=folder), "rb") as file:
                    content = file.read()
                left -= len(content)
                pipe.write(FILE.pack(1, len(whole), len(content)) + whole + content)

    os.close(open_folder(name))
    try:
        staging = open_folder(f"{name}/staging")
    except OSError:
        return  # the tool has removed it, or put something else in its place
    go(staging, "")


def clean_up(settings, user):
    """Everything that this user has in the work folder. The caller has the user's place, so nobody else is that user now. False if something is
    left: the next tool in this place tries again."""
    is_clean, place = True, settings.places[user]
    for name in os.listdir(place):
        try:
            if os.stat(os.path.join(place, name), follow_symlinks=False).st_uid != user.uid:
                continue
        except FileNotFoundError:
            continue
        if as_the_tool(user, place, remove, name) is None:
            say("something that a tool has left could not be removed")
            is_clean = False
    return is_clean


# --- the keeper: one request, one tool ----------------------------------------------------------------------------------------------


def receive(connection, length, end, keep_it=True):
    data, got = bytearray(), 0
    while got < length:
        connection.settimeout(max(0.001, end - time.monotonic()))
        piece = connection.recv(min(1 << 16, length - got))
        if not piece or time.monotonic() > end:
            raise EOFError
        got += len(piece)
        if keep_it:
            data += piece
    return data


def answer(connection, how, code=0, output=b"", errors=b"", files=b""):
    connection.settimeout(ANSWER_SECONDS)
    try:
        for part in (ANSWER.pack(MAGIC, how, code, len(output), len(errors), len(files)), output, errors, files):
            left = memoryview(part)
            while left:
                left = left[connection.send(left[: 1 << 20]) :]
    except OSError:
        pass  # the caller has gone


def take_a_place(places):
    """The lock ends with this process, however it ends. So nobody has to give a place back."""
    for number, place in enumerate(places):
        if lock_of(place) is not None:
            return number
    return None


def lock_of(place):
    mine = os.open(f"/proc/self/fd/{place}", os.O_RDWR)
    try:
        fcntl.flock(mine, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return mine
    except BlockingIOError:
        os.close(mine)
        return None


def keep(settings, connection, places):
    end = time.monotonic() + REQUEST_SECONDS
    try:
        magic, kind, milliseconds, *most, length = REQUEST.unpack(receive(connection, REQUEST.size, end))
        if (
            magic != MAGIC
            or kind not in PROGRAMS
            or not 1 <= length <= MOST_BODY[kind]
            or not 1 <= milliseconds <= MOST_TIME
            or max(most) > MOST_ANSWER
        ):
            return answer(connection, REFUSED)
        place = take_a_place(places)  # before the body, so there are never more bodies in memory than places
        body = receive(connection, length, end, keep_it=place is not None)
    except (EOFError, OSError):
        return answer(connection, REFUSED)
    if place is None:
        return answer(connection, BUSY)
    libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
    user, most_output, most_errors, most_files = settings.users[place], *most
    try:
        tool = Tool(settings, user, PROGRAMS[kind], body, with_staging=most_files > 0)
    except OSError:  # no process or no memory left, and nothing has started
        return answer(connection, BUSY)
    how, files = None, b""
    try:
        how = tool.watch(connection, milliseconds / 1000, most_output, most_errors) if tool.has_started() else BUSY
    finally:
        ended = tool.ended | end_everything([user])
        if how == ENDED and most_files:
            files = as_the_tool(user, settings.places[user], pack, tool.folder, most_files)
        is_clean = clean_up(settings, user)
    if how == BUSY:
        say("a tool could not be started")
        answer(connection, BUSY)
    elif how:
        code, output, errors = ended.get(tool.pid, -signal.SIGKILL), bytes(tool.got[tool.stdout]), bytes(tool.got[tool.stderr])
        if files is None:  # the tool may be content, but its files are lost
            code, errors, files = code or 1, (b"The files of this tool are lost.\n" + errors)[:most_errors], b""
        answer(connection, how, code, output, errors, files)
    if not is_clean:
        raise OSError  # the runner tries again


class Tool:
    def __init__(self, settings, user, program, body, with_staging):
        self.ended, self.body, self.folder = {}, memoryview(body), None
        (stdin, self.stdin), (self.stdout, stdout), (self.stderr, stderr), (self.told, tell) = (os.pipe() for _ in range(4))
        self.got = {self.stdout: bytearray(), self.stderr: bytearray()}
        self.pid = fork()
        if self.pid == 0:
            try:
                self._start(settings, user, program, with_staging, (stdin, stdout, stderr), tell)
            finally:
                os.write(tell, b"/")  # only if it didn't come to the program
                os._exit(126)
        for theirs in (stdin, stdout, stderr, tell):
            os.close(theirs)

    def has_started(self):
        with open(self.told) as pipe:
            self.folder, failed, _ = pipe.read().partition("/")
        self.process = pidfd_open(self.pid)  # readable when the tool itself has ended
        os.set_blocking(self.stdin, False)
        return self.folder and not failed

    @staticmethod
    def _start(settings, user, program, with_staging, pipes, tell):
        with open("/proc/self/oom_score_adj", "w") as file:
            file.write("1000")  # if memory runs out, a tool goes and not the runner
        os.setsid()
        if settings.processes:
            resource.setrlimit(resource.RLIMIT_NPROC, (settings.processes, settings.processes))
        become(user)
        os.umask(0o077)
        folder = tempfile.mkdtemp(dir=settings.places[user])
        os.write(tell, os.path.basename(folder).encode())
        os.chdir(folder)
        if with_staging:
            os.mkdir("staging")
        for number, pipe in enumerate(pipes):
            os.dup2(pipe, number)
        os.closerange(3, tell)
        os.closerange(tell + 1, 1 << 16)  # `tell` closes itself when the program starts
        for ignored_by_python in (signal.SIGPIPE, signal.SIGXFSZ):
            signal.signal(ignored_by_python, signal.SIG_DFL)
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": folder, "TMPDIR": folder, "LANG": "C.UTF-8"}
        os.execve(program[0], program, env | {name: os.environ[name] for name in PASSED_ON if name in os.environ})

    def watch(self, connection, seconds, most_output, most_errors):
        """Until the tool has ended (ENDED), or has to be ended: TIME, TOO_MUCH, or None if the caller has gone."""
        most = {self.stdout: most_output, self.stderr: most_errors}
        reading, writing, end = [connection, self.process, self.stdout, self.stderr], [self.stdin], time.monotonic() + seconds
        connection.settimeout(None)
        while self.process in reading or self.stdout in reading or self.stderr in reading:
            left = end - time.monotonic()
            if left <= 0:
                return TIME if self.process in reading else self._read_the_rest(reading, most)
            readable, writable, _ = select.select(reading, writing, [], min(left, 0.5))
            collect(self.ended)  # also what the tool started and left behind, or it could fill the container with ended processes
            if writable and not self._write():
                writing = []
            for source in readable:
                if source is connection:
                    if not self._still_there(connection):
                        return None
                elif source == self.process:
                    reading.remove(source)
                    end = min(end, time.monotonic() + REST_SECONDS)
                elif piece := os.read(source, 1 << 16):
                    if not self._keep(source, piece, most):
                        return TOO_MUCH
                else:
                    reading.remove(source)  # this output has ended
        return ENDED

    def _keep(self, source, piece, most):
        self.got[source] += piece
        is_too_much = len(self.got[source]) > most[source]
        del self.got[source][most[source] :]
        return not is_too_much

    def _read_the_rest(self, reading, most):
        """On a busy machine, the time after the end of the tool can be over before anybody has looked at what it wrote last."""
        outputs = [source for source in self.got if source in reading]
        for source in select.select(outputs, [], [], 0)[0]:
            if not self._keep(source, os.read(source, 1 << 20), most):  # a pipe never holds more, so nobody can keep this going
                return TOO_MUCH
        return ENDED

    def _write(self):
        """The next piece of the request. False when nothing is left to write."""
        try:
            self.body = self.body[os.write(self.stdin, self.body[: 1 << 16]) :]
        except BlockingIOError:
            return True
        except BrokenPipeError:  # the tool doesn't want it
            self.body = self.body[:0]
        if not self.body:
            os.close(self.stdin)
        return bool(self.body)

    @staticmethod
    def _still_there(connection):
        try:
            return bool(connection.recv(1 << 10))
        except OSError:
            return False


# --- the runner ------------------------------------------------------------------------------------------------------------------


class Server:
    def __init__(self, settings):
        self.settings, self.keepers, self.over = settings, set(), False
        self.places = [memfd_create("place") for _ in range(settings.at_once)]
        self.wake, self.wake_write = os.pipe()  # a signal ends the waiting
        for end in (self.wake, self.wake_write):
            os.set_blocking(end, False)
        signal.set_wakeup_fd(self.wake_write, warn_on_full_buffer=False)
        signal.signal(signal.SIGCHLD, lambda *_: None)
        for sign in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sign, self._stop)
        libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
        for place in set(settings.places.values()):  # with a disk for each, the folder around them is the image's, and read-only
            os.chmod(place, 0o1733)  # each tool makes its own folder there and can't see the names of the others
        self.sweep()
        try:
            os.unlink(settings.socket)  # after a power cut the old one is still there
        except FileNotFoundError:
            pass
        self.door = socket.socket(socket.AF_UNIX)
        os.umask(0o111)
        self.door.bind(settings.socket)  # for everybody: `_admit` decides who may ask
        os.umask(0o077)
        self.door.listen(128)
        self.door.setblocking(False)

    def _stop(self, *_):
        self.over = True

    def sweep(self):
        """What keepers have left that ended badly. A free place shows that nobody uses its user."""
        for user, place in zip(self.settings.users, self.places):
            lock = lock_of(place)
            if lock is not None:
                clean_up(self.settings, user)
                os.close(lock)

    def run(self):
        while not self.over:
            ready, _, _ = select.select([self.door, self.wake], [], [])
            if self.wake in ready:
                os.read(self.wake, 1 << 12)
                self._collect_keepers()
            if self.door in ready:
                self._admit()
        self.door.close()
        os.unlink(self.settings.socket)
        for keeper in self.keepers:
            os.kill(keeper, signal.SIGKILL)
        self.keepers.clear()
        end_everything(self.settings.users)
        self.sweep()

    def _collect_keepers(self):
        ended = {}
        collect(ended)
        while ended:
            badly = any(code for pid, code in ended.items() if pid in self.keepers)
            self.keepers -= ended.keys()
            ended = {}
            if badly:  # what it kept has moved up to here
                say("a keeper ended badly")
                ended = end_everything(self.settings.users, spare=self.keepers)
                self.sweep()

    def _admit(self):
        try:
            connection, _ = self.door.accept()
        except OSError:
            return
        with connection:
            _pid, uid, _gid = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != self.settings.caller:
                return say(f"refused: user {uid}")
            if len(self.keepers) >= self.settings.at_once + MOST_WAITING:
                return answer(connection, BUSY)
            try:
                pid = os.fork()
            except OSError:
                return answer(connection, BUSY)
            if pid == 0:
                self._become_a_keeper(connection)
            self.keepers.add(pid)

    def _become_a_keeper(self, connection):
        code = 1
        try:
            signal.set_wakeup_fd(-1)
            for sign in (signal.SIGTERM, signal.SIGINT, signal.SIGCHLD):
                signal.signal(sign, signal.SIG_DFL)
            for inherited in (self.door.fileno(), self.wake, self.wake_write):
                os.close(inherited)
            keep(self.settings, connection, self.places)
            code = 0
        except BaseException as error:
            say(f"a keeper failed: {type(error).__name__}")
        finally:
            os._exit(code)


def what_the_kernel_enforces(pipe):
    """The line that the server writes when it runs tools itself. Its modules are loaded without the rest of Theta, in a process that ends."""
    top = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for name, folder in (("letta", ""), ("letta.services", "services"), ("letta.services.tool_sandbox", "services/tool_sandbox")):
        sys.modules[name] = package = types.ModuleType(name)
        package.__path__ = [os.path.join(top, folder)]
    from letta.services.tool_sandbox._landlock_detect import detect_sandbox_health
    from letta.services.tool_sandbox.sandbox_report import report_line

    health = detect_sandbox_health()
    pipe.write(report_line("landlock", health["landlock_abi"] or 0, health["landlock_net_rules_enforced"], os.environ).encode())


def main():
    settings = Settings(os.environ)
    line = as_the_tool(settings.users[0], "/", what_the_kernel_enforces)
    say((line or b"Tool sandbox: it could not be found out what this kernel enforces.").decode())
    Server(settings).run()


if __name__ == "__main__":
    main()

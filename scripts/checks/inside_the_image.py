"""Runs in a container made from the image, and looks at what's in there: `scripts/checks/image.sh` starts it, without a network, without any right,
on a read-only filesystem and as the server's user. Only the standard library, because the image has nothing for tests.
"""

import os
import pwd
import shutil
import stat
import subprocess
import sys
from pathlib import Path

USERS = {"theta-server": 21001, "theta-audit": 21002, "theta-migrate": 21003, **{f"theta-tool-{i}": 22000 + i for i in range(8)}}
TOOLS_GROUP = 22000
# folder: owner, group, mode. A new volume takes over what the image has at its place
FOLDERS = {
    "/data": (0, 0, 0o755),
    "/data/theta": (21001, 21001, 0o700),
    "/data/agent-files": (21001, TOOLS_GROUP, 0o2750),
    "/data/audit": (21002, 21002, 0o700),
    "/run/theta-tools": (0, 0, 0o755),
    "/secrets": (0, 0, 0o711),
    "/work": (0, 0, 0o755),
}
# each of them was in the old image, or comes along unasked: a shell script in a tool could use it, and a scanner finds its faults
NOT_THERE = "postgres pg_ctl initdb psql redis-server valkey-server otelcol-contrib gosu nginx node npm npx corepack uv uvx pip pip3 gcc cc make curl wget git ssh sudo setpriv".split()
NOT_LEFT = [
    "/root/.letta", "/app/.git", "/app/tests", "/app/docs", "/app/.env", "/app/certs", "/app/compose.yaml", "/etc/otel", "/etc/redis", "/var/lib/postgresql", "/docker-entrypoint-initdb.d",
    "/app/letta/server/startup.sh", "/usr/local/bin/letta-entrypoint.sh", "/tmp/uv_cache", "/root/.cache",
]  # fmt: skip
THIS_FILE = "/check.py"  # Docker on a Mac shows a mounted file as the user's own
READ_ONLY_ANYWAY = ("/proc", "/sys", "/dev", "/tmp")

wrong = []


def check(what, is_good, text=""):
    print(("ok     " if is_good else "WRONG  ") + what + (f": {text}" if text and not is_good else ""))
    if not is_good:
        wrong.append(what)


def users():
    found = {p.pw_name: p.pw_uid for p in pwd.getpwall()}
    check(
        "each user has a name", {n: found.get(n) for n in USERS} == USERS, str({n: found.get(n) for n in USERS if found.get(n) != USERS[n]})
    )
    shells = [p.pw_name for p in pwd.getpwall() if p.pw_name in USERS and not p.pw_shell.endswith(("nologin", "false"))]
    check("nobody of ours can log in", not shells, str(shells))
    check(
        "started as the server's user",
        os.getuid() == 21001 and not {0} & {*os.getgroups(), os.getgid()},
        f"{os.getuid()}:{os.getgid()} {os.getgroups()}",
    )


def folders():
    for path, (uid, gid, mode) in FOLDERS.items():
        try:
            s = os.stat(path)
        except OSError as error:
            check(path, False, error.strerror)
            continue
        got = (s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode))
        check(path, got == (uid, gid, mode), f"is {got[0]}:{got[1]} {got[2]:o}")


def has_capabilities(path):
    try:
        return "security.capability" in os.listxattr(path, follow_symlinks=False)
    except (OSError, AttributeError):
        return False


def everything():
    """Nothing but those folders belongs to one of our users or can be written by everybody, and no program gives rights away."""
    ours, writable, gives_rights = [], [], []
    for top, names, files in os.walk("/"):
        names[:] = [n for n in names if os.path.join(top, n) not in READ_ONLY_ANYWAY and not os.path.islink(os.path.join(top, n))]
        for name in names + files:
            path = os.path.join(top, name)
            try:
                s = os.lstat(path)
            except OSError:
                continue
            if path == THIS_FILE:
                continue
            if stat.S_ISLNK(s.st_mode):
                continue
            if s.st_uid >= 1000 and path not in FOLDERS:
                ours.append(path)
            if s.st_mode & 0o002 and not (stat.S_ISDIR(s.st_mode) and s.st_mode & stat.S_ISVTX):
                writable.append(path)
            if stat.S_ISREG(s.st_mode):
                capabilities = has_capabilities(path)
                if s.st_mode & (stat.S_ISUID | stat.S_ISGID) or capabilities:
                    gives_rights.append(path)
    check("the code belongs to root", not ours, str(ours[:5]))
    check("nothing can be written by everybody", not writable, str(writable[:5]))
    check("no program with setuid, setgid or capabilities", not gives_rights, str(gives_rights[:9]))


def programs():
    there = [name for name in NOT_THERE if shutil.which(name)]
    check("nothing that Theta doesn't need", not there, ", ".join(there))
    left = [path for path in NOT_LEFT if os.path.lexists(path)]
    check("nothing left from building", not left, ", ".join(left))
    screens = [
        str(p) for top in ("/app/uv-python", "/usr/lib") for p in Path(top).rglob("*") if p.name.startswith(("_tkinter", "libX11", "libtk"))
    ]
    check("nothing for windows on a screen", not screens, str(screens[:3]))
    check("the image says that it's the image", Path("/etc/letta/from-the-image").is_file())


def settings():
    """What the image itself sets. Whoever starts it may set more."""
    folders_of_path = os.environ["PATH"].split(":")
    check("each folder in PATH is one", all(os.path.isdir(p) for p in folders_of_path), str(folders_of_path))
    check("Python prints at once", os.environ.get("PYTHONUNBUFFERED") == "1", str(os.environ.get("PYTHONUNBUFFERED")))
    code = "import os; print([k for k in os.environ if 'PLAINTEXT' in k or 'INSECURE' in k])"
    seen = subprocess.run(["python", "-c", code], capture_output=True, text=True, env=dict(os.environ)).stdout.strip()
    bare = subprocess.run(["python", "-c", code], capture_output=True, text=True, env={"PATH": os.environ["PATH"]}).stdout.strip()
    check("the image gives up no protection", (seen, bare) == ("[]", "[]"), f"{seen} {bare}")
    check("the licence and its notice", all(Path("/app", name).is_file() for name in ("LICENSE", "NOTICE")))


def libraries():
    """Each library that a program in the image asks for is there."""
    missing = {}
    for path in [p for p in Path("/app").rglob("*") if p.is_file() and (".so" in p.suffixes or p.name.startswith("python3."))]:
        text = subprocess.run(["ldd", str(path)], capture_output=True, text=True).stdout
        for line in text.splitlines():
            if "not found" in line:
                missing.setdefault(line.split()[0], str(path))
    check("no library is missing", not missing, str(dict(list(missing.items())[:5])))


def functions():
    """Python has some functions only if it was built for a new enough C library. Each one that the code uses has to be in this Python."""
    import fcntl
    import re
    import resource
    import select
    import signal
    import socket

    modules, missing = {m.__name__: m for m in (os, signal, socket, resource, fcntl, select)}, set()
    for path in Path("/app/letta").rglob("*.py"):
        for module, name in re.findall(rf"(?<![\w.])({'|'.join(modules)})\.([A-Za-z_]\w*)\(", path.read_text(errors="replace")):
            if not hasattr(modules[module], name):
                missing.add(f"{module}.{name} in {path}")
    check("this Python has every function that the code uses", not missing, str(sorted(missing)[:5]))


def run(what, *command, says="", **env):
    base = {"PATH": os.environ["PATH"], "HOME": "/tmp", "LETTA_DIR": "/tmp/letta", "LANG": "C.UTF-8"} | {
        k: v for k, v in os.environ.items() if k.startswith(("TIKTOKEN", "DATA_GYM"))
    }
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=120, env=base | env)
    except OSError as error:
        return check(what, False, str(error))
    text = done.stdout + done.stderr
    check(what, done.returncode == 0 and says in text, text[-600:])


def it_works():
    """On a read-only filesystem, without a network."""
    run("theta", "theta", "--help", says="server")
    run("theta migrate", "theta", "migrate", "--help")
    # from another folder: the commands, the server and the tools have to use the same files, and there's a folder `alembic` beside ours
    where = "import letta, alembic, alembic.config; print(letta.__file__); from letta.cli.migrate_cli import ROOT; print((ROOT / 'alembic.ini').is_file(), alembic.config.__file__)"
    run("one copy of the code", "python", "-I", "-c", f"import os; os.chdir('/'); {where}", says="/app/letta/__init__.py")
    run("`theta migrate` finds its files", "python", "-I", "-c", f"import os; os.chdir('/'); {where}", says="True /app/.venv/lib")
    run("the audit log's process", "python", "-c", "import letta.database.audit_log; print('fine')", says="fine")
    a_key = {"LETTA_ENCRYPTION_KEY": "ab" * 32}  # without one, the server refuses to start, and that's right
    run("the server's code", "python", "-c", "import letta.server.rest_api.app, letta.server.server; print('fine')", says="fine", **a_key)
    for name in ("cl100k_base", "o200k_base"):
        run(
            f"counting tokens with {name}",
            "python",
            "-c",
            f"import tiktoken; print(len(tiktoken.get_encoding({name!r}).encode('one two')))",
            says="2",
        )
    for name in ("tools_runner.py", "tools_child.py", "setup_secrets.py", "letta_landlock_wrapper.py"):
        run(
            f"{name} can be read",
            "python",
            "-I",
            "-c",
            f"compile(open('/app/letta/bin/{name}').read(), 'x', 'exec'); print('fine')",
            says="fine",
        )
    seccomp = "import ctypes; ctypes.CDLL('libseccomp.so.2'); print('fine')"
    run("the sandbox's library", "python", "-I", "-c", seccomp, says="fine")
    run(
        "the database's certificates and time zones",
        "python",
        "-I",
        "-c",
        "import ssl, zoneinfo; assert ssl.create_default_context().get_ca_certs() is not None; zoneinfo.ZoneInfo('America/Los_Angeles'); print('fine')",
        says="fine",
    )


def compiled():
    """Nobody can write a .pyc later, so every start would compile everything again."""
    import importlib.util

    missing = []
    for path in Path("/app").rglob("*.py"):
        if Path(importlib.util.cache_from_source(str(path))).exists():
            continue
        try:
            compile(path.read_bytes(), str(path), "exec")
        except (SyntaxError, ValueError):
            continue  # a template or a test for old versions, that nobody runs
        missing.append(str(path))
    check("the code and its packages are compiled", not missing, f"{len(missing)} files aren't, such as {missing[:2]}")


if __name__ == "__main__":
    for part in (users, folders, everything, programs, settings, libraries, functions, compiled, it_works):
        part()
    print(f"{len(wrong)} wrong")
    sys.exit(bool(wrong))

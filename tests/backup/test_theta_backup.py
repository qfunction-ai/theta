"""Backing up Theta's containers and putting them back: `scripts/theta-backup.sh`, against real containers.

Needs Docker, `age`, and the image in THETA_IMAGE. `scripts/checks/backup_tests.sh` runs it. THETA_TEST_FILES names more Compose files.

  create  --project P --to FOLDER --recipient age1… --keys-to FOLDER --keys-recipient age1…
          makes a new folder in --to and a new file in --keys-to, and prints both. What's there already stays. The server keeps running.
  check   --data FOLDER --identity FILE --keys FILE --keys-identity FILE
          reads everything through. Needs no Docker.
  restore --project P, and the four of `check`
          into an installation whose containers exist and have never run (`docker compose up --no-start`).

It works with the containers that are there, whatever Compose files made them, from any folder and without THETA_IMAGE.
"""

import json
import os
import re
import shutil
import subprocess
import tarfile
import threading
import time
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/theta-backup.sh"
FILES = [ROOT / "deploy/compose.yaml", *filter(None, os.environ.get("THETA_TEST_FILES", "").split(":"))]
WORD = "zebra-harbor-" + uuid.uuid4().hex[:8]  # stands in the data of the installation
pytestmark = pytest.mark.skipif(not shutil.which("age") or not shutil.which("docker"), reason="needs age and Docker")


ANYWHERE = {"cwd": "/", "env": {name: value for name, value in os.environ.items() if name != "THETA_IMAGE"}}


def run(*command, input=None, ok=True, **more):
    done = subprocess.run([str(c) for c in command], capture_output=True, text=True, input=input, timeout=600, **more)
    assert not ok or done.returncode == 0, done.stdout[-1500:] + done.stderr[-3000:]
    return done


class Installation:
    def __init__(self, project):
        self.project = project

    def compose(self, *command, ok=True, input=None):
        return run("docker", "compose", "-p", self.project, *(x for f in FILES for x in ("-f", f)), *command, ok=ok, input=input)

    def up(self):
        self.compose("up", "-d", "--wait", "--wait-timeout", "300")

    def remove(self):
        self.compose("down", "-v", "--timeout", "5", ok=False)

    def python(self, code, *words):
        """In the server's container: it has the password and the address."""
        return self.compose("exec", "-T", "theta-server", "python", "-", *words, input=PRELUDE + code).stdout.strip()

    def sql(self, query):
        return self.compose("exec", "-T", "theta-db", "psql", "-U", "theta_owner", "-d", "theta", "-At", "-c", query).stdout.strip()

    def volumes(self):
        listed = run("docker", "volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={self.project}").stdout.split()
        return {v.removeprefix(f"{self.project}_"): v for v in listed}

    def is_empty(self, volume):
        image = run("docker", "inspect", "-f", "{{.Config.Image}}", f"{self.project}-theta-db-1").stdout.strip()
        ls = ["docker", "run", "--rm", "--network", "none", "--user", "0:0", "--entrypoint", "ls", "-v", f"{self.volumes()[volume]}:/v:ro"]
        return run(*ls, image, "-A", "/v").stdout.strip() == ""


PRELUDE = """
import json, sys, urllib.error, urllib.request
ADMIN = open("/secrets/admin").read().strip()
def ask(method, path, body=None, key=ADMIN, **headers):
    r = urllib.request.Request("http://127.0.0.1:8283" + path, method=method, data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": "Bearer " + key, "Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(r, timeout=120) as a:
            return a.status, json.loads(a.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:500]
def good(answer):
    assert answer[0] in (200, 201), answer
    return answer[1]
"""


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    """{name: (recipient, file with the identity)}"""
    folder, made = tmp_path_factory.mktemp("identities"), {}
    for name in ("data", "keys", "stranger"):
        run("age-keygen", "-o", folder / name)
        made[name] = (re.search(r"public key: (age1\w+)", (folder / name).read_text())[1], folder / name)
    return made


@pytest.fixture(scope="module")
def used():
    """An installation with something of everything in it."""
    i = Installation("bk" + uuid.uuid4().hex[:6])
    try:
        i.up()
        i.about = json.loads(
            i.python(
                """
app = good(ask("POST", "/v1/admin/apps", {"name": "backup-app"}))["id"]
token = good(ask("POST", f"/v1/admin/apps/{app}/credentials", {}))["token"]
print(json.dumps({"app": app, "token": token}))
"""
            )
        )
        i.sql(f"CREATE TABLE IF NOT EXISTS public.a_note (word text); INSERT INTO public.a_note VALUES ('{WORD}')")
        write = "import os, sys; d = '/data/agent-files/agent-' + sys.argv[1]; os.makedirs(d, 0o2750); open(d + '/note.txt', 'w').write(sys.argv[2])"
        i.agent = str(uuid.uuid4())
        i.compose("exec", "-T", "theta-server", "python", "-c", write, i.agent, WORD)
        i.secrets = {
            name: i.compose("exec", "-T", "theta-server", "cat", f"/secrets/{name}").stdout.strip()
            for name in ("admin", "encryption_key", "database_server", "redis")
        }
        yield i
    finally:
        i.remove()


def create(installation, keys, to, *more, ok=True, data="data", secret="keys", keys_to=None, env=None):
    keys_to = keys_to or Path(to).parent / (Path(to).name + "-keys")
    for folder in (to, keys_to):
        Path(folder).mkdir(exist_ok=True)
    where = ANYWHERE | {"env": ANYWHERE["env"] | (env or {})}
    arguments = ["--to", to, "--recipient", keys[data][0], "--keys-to", keys_to, "--keys-recipient", keys[secret][0]]
    return run("bash", SCRIPT, "create", "--project", installation.project, *arguments, *more, ok=ok, **where)


def parts(done):
    """The folder with the data and the file with the keys: the last two lines."""
    data, key = map(Path, done.stdout.strip().splitlines()[-2:])
    assert data.is_dir() and key.is_file(), done.stdout
    return data, key


@pytest.fixture(scope="module")
def backup(used, keys, tmp_path_factory):
    return parts(create(used, keys, tmp_path_factory.mktemp("backup")))


def given(backup, keys, data="data", secret="keys"):
    return ["--data", backup[0], "--identity", keys[data][1], "--keys", backup[1], "--keys-identity", keys[secret][1]]


def check(backup, keys, **names):
    return run("bash", SCRIPT, "check", *given(backup, keys, **names), ok=False, **ANYWHERE)


@pytest.fixture
def fresh():
    """Its containers exist, and none has ever run."""
    i = Installation("bk" + uuid.uuid4().hex[:6])
    i.compose("up", "--no-start")
    yield i
    i.remove()


def restore(installation, backup, keys, ok=True, env=None, **names):
    where = ANYWHERE | {"env": ANYWHERE["env"] | (env or {})}
    return run("bash", SCRIPT, "restore", "--project", installation.project, *given(backup, keys, **names), ok=ok, **where)


def docker_that(folder, case):
    """A `docker` in front of the real one, with one more case. The PATH that finds it."""
    folder.mkdir()
    (folder / "docker").write_text(f'#!/bin/bash\ncase " $* " in {case} esac\nexec {shutil.which("docker")} "$@"\n')
    (folder / "docker").chmod(0o755)
    return {"PATH": f"{folder}:{os.environ['PATH']}"}


FILLED = ("theta-keys", "theta-database", "theta-state", "theta-agent-files", "theta-secrets-server", "theta-audit-state")


def nothing_happened(installation):
    return all(installation.is_empty(v) for v in FILLED)


# --- making one -----------------------------------------------------------------------------------------------------------------


def test_the_files_and_who_may_read_them(backup):
    data, key = backup
    assert data.stat().st_mode & 0o777 == 0o700 and key.stat().st_mode & 0o777 == 0o600
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in data.iterdir()) and len(list(data.iterdir())) >= 3
    assert data.parent != key.parent


def test_nothing_in_it_can_be_read_without_the_identity(used, backup):
    words = [WORD, "CREATE TABLE", "agent-" + used.agent, used.about["token"], *used.secrets.values()]
    for path in [*backup[0].iterdir(), backup[1]]:
        content = path.read_bytes()
        assert content.startswith(b"age-encryption.org/v1"), path.name
        assert not [w for w in words if w.encode() in content], path.name


def test_the_keys_are_not_with_the_data(used, backup, keys, tmp_path):
    """Whoever has the data and its identity still can't read a secret in the database."""
    for path in backup[0].iterdir():
        plain = subprocess.run(["age", "-d", "-i", keys["data"][1], path], capture_output=True, timeout=120).stdout
        out = tmp_path / "plain"
        out.write_bytes(plain)
        unpacked = b""
        if tarfile.is_tarfile(out):
            with tarfile.open(out) as tar:
                unpacked = b"".join(tar.extractfile(m).read() for m in tar if m.isfile())
        assert not [n for n, s in used.secrets.items() if s.encode() in plain + unpacked], path.name


def test_the_server_keeps_running(used, keys, tmp_path):
    started = lambda: run("docker", "inspect", "-f", "{{.State.StartedAt}} {{.State.Paused}}", f"{used.project}-theta-server-1").stdout  # noqa: E731
    before, answers, over = started(), [], threading.Event()

    def ask():
        while not over.is_set():
            answers.append(used.compose("exec", "-T", "theta-server", "python", "-c", HEALTH, ok=False).returncode)

    asking = threading.Thread(target=ask)
    asking.start()
    create(used, keys, tmp_path / "b")
    over.set()
    asking.join()
    assert started() == before and answers and not any(answers)


HEALTH = "import urllib.request as u; u.urlopen('http://127.0.0.1:8283/v1/health/', timeout=5)"


def test_no_secret_in_a_command(used, keys, tmp_path):
    seen, over = set(), threading.Event()

    def look():
        while not over.is_set():
            seen.update(subprocess.run(["ps", "axww", "-o", "args="], capture_output=True, text=True).stdout.splitlines())

    looking = threading.Thread(target=look)
    looking.start()
    create(used, keys, tmp_path / "b")
    over.set()
    looking.join()
    assert any("pg_dump" in line for line in seen), "nothing was observed"
    assert not [line for line in seen for secret in used.secrets.values() if secret in line]


def test_the_keys_never_lie_in_the_clear(used, keys, tmp_path):
    """Neither beside the backup, nor in the folder for temporary files."""
    temporary = tmp_path / "t"
    temporary.mkdir()
    found, over = [], threading.Event()

    def look():
        while not over.is_set():
            for path in tmp_path.rglob("*"):
                try:
                    content = path.read_bytes() if path.is_file() else b""
                except OSError:
                    continue
                found.extend(path.name for s in (*used.secrets.values(), WORD) if s.encode() in content)

    looking = threading.Thread(target=look)
    looking.start()
    create(used, keys, tmp_path / "b", env={"TMPDIR": str(temporary)})
    over.set()
    looking.join()
    assert not found and not list(temporary.iterdir())


def test_one_place_and_one_identity_for_both_is_refused(used, keys, tmp_path):
    """One stolen folder would hold the data and the key to it."""
    done = create(used, keys, tmp_path / "b", keys_to=tmp_path / "b", secret="data", ok=False)
    assert done.returncode != 0 and not list((tmp_path / "b").iterdir())


@pytest.mark.parametrize("missing", ["--to", "--recipient", "--keys-to", "--keys-recipient", "--project"])
def test_nothing_is_guessed(used, keys, tmp_path, missing):
    given = {
        "--project": used.project,
        "--to": tmp_path,
        "--recipient": keys["data"][0],
        "--keys-to": tmp_path,
        "--keys-recipient": keys["keys"][0],
    }
    del given[missing]
    done = run("bash", SCRIPT, "create", *(x for pair in given.items() for x in pair), ok=False, **ANYWHERE)
    assert done.returncode != 0 and missing in done.stdout + done.stderr and not list(tmp_path.iterdir())


@pytest.mark.parametrize("recipient", ["AGE-SECRET-KEY-1QQQ", "somebody", "", "age1nonsense"])
def test_a_recipient_that_is_none(used, keys, tmp_path, recipient):
    done = create(used, {**keys, "data": (recipient, None)}, tmp_path / "b", ok=False)
    assert done.returncode != 0 and not list((tmp_path / "b").iterdir()) and not list((tmp_path / "b-keys").iterdir())


def test_a_project_that_is_not_there(keys, tmp_path):
    done = create(Installation("nobody-has-this"), keys, tmp_path / "b", ok=False)
    assert done.returncode != 0 and "nobody-has-this" in done.stdout + done.stderr and not list((tmp_path / "b").iterdir())


def test_a_database_that_is_down_leaves_nothing_behind(used, keys, tmp_path):
    """A half backup with a good name is worse than none."""
    used.compose("stop", "theta-db")
    try:
        done = create(used, keys, tmp_path / "b", ok=False)
    finally:
        used.compose("start", "theta-db")
        used.up()
    assert done.returncode != 0 and not list((tmp_path / "b").iterdir()) and not list((tmp_path / "b-keys").iterdir())


def test_one_every_night_and_the_older_ones_stay(used, keys, tmp_path):
    """All of them go to the same two folders. Neither a new one nor one that fails touches what's there."""
    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "mine.txt").write_text("not a backup")
    first = parts(create(used, keys, tmp_path / "b"))
    time.sleep(1.1)
    second = parts(create(used, keys, tmp_path / "b"))
    assert first[0] != second[0] and first[1] != second[1]
    used.compose("stop", "theta-db")
    try:
        assert create(used, keys, tmp_path / "b", ok=False).returncode != 0
    finally:
        used.compose("start", "theta-db")
        used.up()
    assert sorted(tmp_path.glob("b/*")) == sorted([first[0], second[0], tmp_path / "b" / "mine.txt"])
    assert sorted(tmp_path.glob("b-keys/*")) == sorted([first[1], second[1]])
    assert [check(a_backup, keys).returncode for a_backup in (first, second)] == [0, 0]


def test_files_that_change_while_they_are_read(used, keys, tmp_path):
    """The server keeps running, and `tar` ends with 1 then. The backup is good all the same."""
    write = "f=/data/agent-files/busy; head -c 60000000 /dev/zero > $f; for i in $(seq 1 400); do echo x >> $f; sleep 0.02; done; rm $f"
    busy = threading.Thread(target=lambda: used.compose("exec", "-T", "theta-server", "sh", "-c", write))
    busy.start()
    try:
        assert check(parts(create(used, keys, tmp_path / "b")), keys).returncode == 0
    finally:
        busy.join()


def test_a_container_that_was_made_for_a_moment_is_not_taken(used, keys, tmp_path):
    """`docker compose run` leaves one of the same service behind, and that one doesn't run."""
    used.compose("run", "-d", "--no-deps", "--name", used.project + "-moment", "--entrypoint", "pg_isready", "theta-db")
    try:
        assert check(parts(create(used, keys, tmp_path / "b")), keys).returncode == 0
    finally:
        run("docker", "rm", "-f", "-v", used.project + "-moment")


def test_a_failing_step_in_the_middle_of_a_pipe(used, keys, tmp_path):
    """`pg_dump | age` ends with the success of `age`, whatever happened before it."""
    used.sql("ALTER TABLE public.a_note RENAME TO a_note_2; CREATE VIEW public.a_note AS SELECT 1/0 AS x")
    real, folder = shutil.which("docker"), tmp_path / "bin"
    folder.mkdir()
    (folder / "docker").write_text(
        f'#!/bin/bash\ncase " $* " in *" pg_dump "*) {real} "$@" | head -c 3000; exit 1;; esac\nexec {real} "$@"\n'
    )
    (folder / "docker").chmod(0o755)
    try:
        done = create(used, keys, tmp_path / "b", ok=False, env={"PATH": f"{folder}:{os.environ['PATH']}"})
    finally:
        used.sql("DROP VIEW public.a_note; ALTER TABLE public.a_note_2 RENAME TO a_note")
    assert done.returncode != 0 and not list((tmp_path / "b").iterdir()) and not list((tmp_path / "b-keys").iterdir())


# --- reading one through --------------------------------------------------------------------------------------------------------


def test_a_good_one(backup, keys):
    done = check(backup, keys)
    assert done.returncode == 0, done.stdout + done.stderr


def broken(backup, folder, change):
    data, key = folder / backup[0].name, folder / "k" / backup[1].name
    shutil.copytree(backup[0], data)
    key.parent.mkdir()
    shutil.copy(backup[1], key)
    change(data, key)
    return data, key


def largest(data):
    return max(data.iterdir(), key=lambda p: p.stat().st_size)


def cut(path, by=100):
    path.write_bytes(path.read_bytes()[:-by])


def flip(path):
    content = bytearray(path.read_bytes())
    content[len(content) // 2] ^= 1
    path.write_bytes(content)


BROKEN = {
    "cut": lambda d, k: cut(largest(d)),
    "changed": lambda d, k: flip(largest(d)),
    "a part is missing": lambda d, k: largest(d).unlink(),
    "a part is empty": lambda d, k: largest(d).write_bytes(b""),
    "the keys are cut": lambda d, k: cut(k, 20),
    "the keys are changed": lambda d, k: flip(k),
}


@pytest.mark.parametrize("change", BROKEN.values(), ids=BROKEN)
def test_a_broken_one_is_found_and_changes_nothing(backup, keys, fresh, tmp_path, change):
    bad = broken(backup, tmp_path, change)
    assert check(bad, keys).returncode != 0
    assert restore(fresh, bad, keys, ok=False).returncode != 0 and nothing_happened(fresh)


@pytest.mark.parametrize("names", [{"data": "stranger"}, {"secret": "stranger"}, {"data": "keys", "secret": "data"}], ids=str)
def test_the_wrong_identity(backup, keys, fresh, names):
    assert check(backup, keys, **names).returncode != 0
    assert restore(fresh, backup, keys, ok=False, **names).returncode != 0 and nothing_happened(fresh)


def test_parts_of_two_backups_do_not_fit(used, backup, keys, fresh, tmp_path):
    """Each part is whole, and still it's no state that the installation ever had."""
    other = parts(create(used, keys, tmp_path / "b"))
    for name in (p.name for p in backup[0].iterdir()):
        folder = tmp_path / ("m-" + name)
        folder.mkdir()
        mixed = broken(backup, folder, lambda d, k, name=name: shutil.copy(other[0] / name, d / name))
        assert check(mixed, keys).returncode != 0, name


def test_one_that_somebody_else_has_made(used, backup, keys, fresh, tmp_path):
    """Everybody may know the recipient. Who can write to the shelf, but doesn't have the keys, must not get his own data in."""

    def forge(data, key):
        for path in data.iterdir():
            plain = subprocess.run(["age", "-d", "-i", keys["data"][1], path], capture_output=True, check=True).stdout
            if path == biggest:
                plain += b"\0" * 512
            subprocess.run(["age", "-r", keys["data"][0], "-o", path], input=plain, check=True)

    folder = tmp_path / "f"
    folder.mkdir()
    biggest = folder / backup[0].name / largest(backup[0]).name
    forged = broken(backup, folder, forge)
    assert check(forged, keys).returncode != 0
    assert restore(fresh, forged, keys, ok=False).returncode != 0 and nothing_happened(fresh)


# --- putting it back ------------------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def back(backup, keys):
    i = Installation("bk" + uuid.uuid4().hex[:6])
    try:
        i.compose("up", "--no-start")
        i.said = restore(i, backup, keys).stdout
        i.running = run("docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={i.project}").stdout.split()
        i.up()
        yield i
    finally:
        i.remove()


def test_everything_is_back(used, back):
    assert back.sql("SELECT word FROM public.a_note") == WORD
    read = "import sys; print(open('/data/agent-files/agent-' + sys.argv[1] + '/note.txt').read())"
    assert back.compose("exec", "-T", "theta-server", "python", "-c", read, used.agent).stdout.strip() == WORD
    for name, secret in used.secrets.items():
        assert back.compose("exec", "-T", "theta-server", "cat", f"/secrets/{name}").stdout.strip() == secret, name


def test_it_starts_nothing_itself(back):
    """Whoever restores wants to look first."""
    assert back.running == []


def test_the_old_credentials_wait_for_a_person(used, back):
    """One of them may have been revoked after the backup was made."""
    code = 'print(json.dumps(ask("GET", "/v1/agents/", key=sys.argv[1], **{"X-Letta-User-Assertion": "x"})))'
    status, said = json.loads(back.python(code, used.about["token"]))
    assert status == 403 and "credential_awaiting_confirmation" in said
    assert "confirm-credentials" in back.said, "the script says what to do next"


def test_the_files_belong_to_whom_they_should(back):
    look = "import os, sys; [print(p, oct(os.stat(p).st_mode & 0o7777)[2:], os.stat(p).st_uid, os.stat(p).st_gid) for p in sys.argv[1:]]"
    got = back.compose("exec", "-T", "theta-server", "python", "-c", look, "/data/theta", "/data/agent-files").stdout.split("\n")
    assert got[0].split()[1:3] == ["700", "21001"] and got[1].split()[1:] == ["2750", "21001", "22000"]


def test_the_rights_in_the_database_are_as_before(used, back):
    question = (
        "SELECT string_agg(c.relname || ' ' || pg_get_userbyid(c.relowner) || ' ' || coalesce(c.relacl::text, ''), E'\\n' ORDER BY n.nspname, c.relname) "
        "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname IN ('public', 'audit') AND c.relkind IN ('r', 'v') AND c.relname <> 'a_note'"  # that one is ours
    )
    functions = (
        "SELECT string_agg(p.proname || ' ' || pg_get_userbyid(p.proowner) || ' ' || p.prosecdef || ' ' || coalesce(p.proacl::text, ''), E'\\n' "
        "ORDER BY p.proname) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'audit'"
    )
    assert back.sql(question) == used.sql(question) and back.sql(functions) == used.sql(functions)


def test_the_audit_log_goes_on_and_says_what_happened(back):
    end = time.monotonic() + 60
    while back.sql("SELECT count(*) FROM audit.security_events WHERE event_type = 'audit_restored'") == "0":
        assert time.monotonic() < end, "nobody can tell from the log that a backup was put back"
        time.sleep(2)
    assert back.sql("SELECT count(*) FROM audit.security_events e WHERE number IS NOT NULL AND hash <> audit.hash_of(e)") == "0"


def test_the_backup_of_the_restored_one_is_good(back, keys, tmp_path):
    assert check(parts(create(back, keys, tmp_path / "b")), keys).returncode == 0


def test_a_used_installation_is_never_overwritten(used, backup, keys):
    """It runs, or it's stopped: both times there's data in it."""
    for state in ("running", "stopped"):
        if state == "stopped":
            used.compose("stop")
        try:
            done = restore(used, backup, keys, ok=False)
            assert done.returncode != 0, state
        finally:
            if state == "stopped":
                used.up()
    assert used.sql("SELECT word FROM public.a_note") == WORD


def test_a_volume_that_cannot_be_read_is_not_empty(fresh, backup, keys, tmp_path):
    done = restore(fresh, backup, keys, ok=False, env=docker_that(tmp_path / "bin", '*" ls -A /v "*) echo "no space left" >&2; exit 125;;'))
    assert done.returncode != 0 and "no space left" in done.stderr and nothing_happened(fresh)


def test_a_restore_that_breaks_off_says_what_to_do(fresh, backup, keys, tmp_path):
    done = restore(fresh, backup, keys, ok=False, env=docker_that(tmp_path / "bin", '*" pg_restore "*) echo "it broke" >&2; exit 1;;'))
    assert done.returncode != 0 and "it broke" in done.stderr and "half filled" in done.stderr and "down -v" in done.stderr


def test_one_volume_that_is_not_empty_is_enough(fresh, backup, keys):
    image = run("docker", "inspect", "-f", "{{.Config.Image}}", f"{fresh.project}-theta-db-1").stdout.strip()
    put = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--user",
        "0:0",
        "--entrypoint",
        "touch",
        "-v",
        f"{fresh.volumes()['theta-agent-files']}:/v",
    ]
    run(*put, image, "/v/something")
    done = restore(fresh, backup, keys, ok=False)
    assert done.returncode != 0 and "theta-agent-files" in done.stdout + done.stderr
    assert all(fresh.is_empty(v) for v in FILLED if v != "theta-agent-files")

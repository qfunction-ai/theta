"""`theta-setup` runs once at each start, as root with the right CHOWN only and without a network. It makes the passwords and keys.

The folder `keys` holds one original of each secret. It's the one that belongs into a backup, and only root can read it. Each service
gets copies of those that it needs, in a folder of its own.
"""

import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

PROGRAM = Path(__file__).resolve().parents[2] / "letta" / "bin" / "setup_secrets.py"
ROOT = os.geteuid() == 0
SECRETS = {"encryption_key", "database_owner", "database_server", "database_audit", "redis", "admin"}
WHO_GETS_WHAT = {
    "server": {"encryption_key", "database_server", "redis", "admin"},
    "migrate": {"encryption_key", "database_owner", "database_server", "database_audit"},
    "audit": {"database_audit"},
    "database": {"database_owner"},
    "redis": {"redis"},
}
UIDS = {"server": 21001, "audit": 21002, "migrate": 21003, "database": 999, "redis": 999}


class Place:
    def __init__(self, folder):
        self.folder = folder
        for name in ("keys", *WHO_GETS_WHAT):
            (folder / name).mkdir()

    def start(self, *words, only_chown=False, **more):
        uids = {name: uid if ROOT else os.getuid() for name, uid in UIDS.items()}
        env = {"PATH": os.environ["PATH"], "THETA_SETUP_FOLDER": str(self.folder), "THETA_UIDS": json.dumps(uids), **more}
        command = [sys.executable, "-I", str(PROGRAM), *words]
        if only_chown:
            command = ["setpriv", "--bounding-set", "-all,+chown", "--inh-caps", "-all", "--no-new-privs", *command]
        done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=30)
        assert "Traceback" not in done.stderr, done.stderr
        shown = done.stdout + done.stderr
        assert not any(secret in shown for secret in self.all().values() if secret), "a secret was printed"
        return done

    def all(self):
        """{(folder, name): content}, also those with odd names."""
        return {(p.parent.name, p.name): p.read_text() for p in self.folder.glob("*/*") if p.is_file()}

    def originals(self):
        return {name: text for (where, name), text in self.all().items() if where == "keys"}


@pytest.fixture
def place(tmp_path):
    return Place(tmp_path)


def test_the_first_start(place):
    assert place.start().returncode == 0
    originals = place.originals()
    assert set(originals) == SECRETS and len(set(originals.values())) == len(SECRETS)
    assert all(re.fullmatch(r"[0-9a-f]{64}", text) for text in originals.values()), (
        "no character that SQL, a URL or a shell could read differently"
    )
    for who, gets in WHO_GETS_WHAT.items():
        there = {name: text for (where, name), text in place.all().items() if where == who}
        assert there == {name: originals[name] for name in gets}, who


def test_who_can_read_what(place):
    """The files stay root's, and a service reads its own as their group. So it can't change them, and root can still compare them."""
    place.start()
    for path in place.folder.glob("*/*"):
        s, who = path.stat(), path.parent.name
        assert stat.S_IMODE(s.st_mode) == (0o400 if who == "keys" else 0o440), path
        if ROOT:
            assert (s.st_uid, s.st_gid) == (0, 0 if who == "keys" else UIDS[who]) and path.parent.stat().st_uid == 0, path
    assert {p.name: stat.S_IMODE(p.stat().st_mode) for p in place.folder.iterdir()} == {
        "keys": 0o700,
        **dict.fromkeys(WHO_GETS_WHAT, 0o711),
    }


@pytest.mark.parametrize("only_chown", [False, True])
def test_a_second_start_changes_nothing(place, only_chown):
    if only_chown and not (ROOT and Path("/usr/bin/setpriv").exists()):
        pytest.skip("needs root and setpriv")
    assert place.start(only_chown=only_chown).returncode == 0
    before = {p: (p.read_text(), p.stat().st_mtime_ns, p.stat().st_ino) for p in place.folder.glob("*/*")}
    for _ in range(3):
        assert place.start(only_chown=only_chown).returncode == 0
    assert {p: (p.read_text(), p.stat().st_mtime_ns, p.stat().st_ino) for p in place.folder.glob("*/*")} == before


@pytest.mark.parametrize("only_chown", [False, True])
def test_after_a_restore_the_originals_count(place, tmp_path, only_chown):
    """`keys` comes from the backup. The other folders are new, or still have those of another installation."""
    if only_chown and not (ROOT and Path("/usr/bin/setpriv").exists()):
        pytest.skip("needs root and setpriv")
    place.start()
    saved = place.originals()
    (tmp_path / "other").mkdir()
    other = Place(tmp_path / "other")
    other.start()
    for name, text in saved.items():
        path = other.folder / "keys" / name
        path.unlink()
        path.write_text(text)
    assert other.start(only_chown=only_chown).returncode == 0
    assert other.originals() == saved
    assert all(text == saved[name] for (_, name), text in other.all().items())


def test_a_lost_copy_is_made_again(place):
    place.start()
    before = place.all()
    (place.folder / "server" / "redis").unlink()
    assert place.start().returncode == 0 and place.all() == before


def test_a_lost_original_is_never_made_anew(place):
    """A new password for an old database, or a new key for old secrets, would lock everybody out."""
    place.start()
    for path in (place.folder / "keys").iterdir():
        path.unlink()
    before = place.all()
    done = place.start()
    assert done.returncode == 1 and "keys" in done.stderr and "backup" in done.stderr
    assert place.all() == before, "nothing was changed"


def test_one_lost_original(place):
    place.start()
    (place.folder / "keys" / "encryption_key").unlink()
    done = place.start()
    assert done.returncode == 1 and "encryption_key" in done.stderr and not (place.folder / "keys" / "encryption_key").exists()


def test_a_new_secret_in_a_later_version(place):
    """No copy of it is anywhere, and the others are there. Whoever adds one to the list has to say that it's new."""
    place.start()
    for path in place.folder.glob("*/admin"):
        path.unlink()
    done = place.start()
    assert done.returncode == 1 and "admin" in done.stderr
    done = place.start(**{"THETA_NEW_SECRETS": "admin"})
    assert done.returncode == 0 and (place.folder / "server" / "admin").read_text() == (place.folder / "keys" / "admin").read_text()


@pytest.mark.parametrize("content", ["", "short", "g" * 64, "a" * 63, "a" * 64 + "\n"], ids=repr)
def test_an_original_that_is_broken(place, content):
    """Also one that was cut off. A line end at the end comes from an editor, and it's accepted."""
    place.start()
    path = place.folder / "keys" / "redis"
    path.unlink()
    path.write_text(content)
    done = place.start()
    if content.strip() == "a" * 64:
        assert done.returncode == 0 and (place.folder / "redis" / "redis").read_text() == "a" * 64
    else:
        assert done.returncode == 1 and "redis" in done.stderr and path.read_text() == content


@pytest.mark.skipif(not ROOT, reason="needs root")
def test_a_folder_that_can_not_be_read_is_an_error_and_never_empty(place):
    """Root without DAC_OVERRIDE can't look into a folder that belongs to somebody else."""
    if not Path("/usr/bin/setpriv").exists():
        pytest.skip("no setpriv")
    place.start()
    before = place.all()
    for name in ("server", "keys"):
        os.chown(place.folder / name, 21001, 21001)
        (place.folder / name).chmod(0o700)
        done = place.start(only_chown=True)
        assert done.returncode == 1 and name in done.stderr
        os.chown(place.folder / name, 0, 0)
    assert place.all() == before


def test_a_start_that_was_interrupted(place, tmp_path):
    """Whatever stands there half finished, the next start repairs it or says what's wrong. It never uses half a secret."""
    program = PROGRAM.read_text()
    points = [m.start() for m in re.finditer(r"^( *)os\.(replace|rename|chown|fchown|fsync|link)\(", program, re.M)]
    assert points, "it writes to a new name first, and then renames"
    for i, at in enumerate(points):
        folder = tmp_path / f"i{i}"
        folder.mkdir()
        own, broken = Place(folder), folder / "program.py"
        indent = re.match(r" *", program[at:])[0]
        for calls in (1, 2, 5):
            broken.write_text(
                program[:at]
                + f"{indent}globals()['_n'] = globals().get('_n', 0) + 1\n{indent}if _n == {calls}: os._exit(9)\n"
                + program[at:]
            )
            uids = json.dumps({n: u if ROOT else os.getuid() for n, u in UIDS.items()})
            subprocess.run(
                [sys.executable, "-I", str(broken)],
                env={"PATH": os.environ["PATH"], "THETA_SETUP_FOLDER": str(folder), "THETA_UIDS": uids},
                capture_output=True,
                timeout=30,
            )
        broken.unlink()
        assert own.start().returncode == 0, "nothing was in use yet, so it can go on by itself"
        assert set(own.originals()) == SECRETS and all(re.fullmatch(r"[0-9a-f]{64}", t) for t in own.all().values())
        assert len(own.all()) == len(SECRETS) + sum(map(len, WHO_GETS_WHAT.values())), "and nothing half finished stays there"


@pytest.mark.parametrize("wrong", ["", "{}", '{"server": 0}', '{"server": "x"}', "[]"])
def test_wrong_settings(place, wrong):
    done = place.start(THETA_UIDS=wrong)
    assert done.returncode == 1 and "THETA_UIDS" in done.stderr and place.all() == {}


def test_a_missing_folder(place):
    (place.folder / "audit").rmdir()
    done = place.start()
    assert done.returncode == 1 and "audit" in done.stderr and place.all() == {}


def test_a_link_in_a_folder(place, tmp_path):
    """Only root writes there. If there's a link all the same, somebody did something odd."""
    target = tmp_path / "target"
    target.write_text("x")
    (place.folder / "server" / "admin").symlink_to(target)
    done = place.start()
    assert done.returncode == 1 and "admin" in done.stderr and target.read_text() == "x"


@pytest.mark.parametrize("name", sorted(SECRETS))
def test_a_backup_in_which_one_is_missing(place, tmp_path, name):
    """`keys` comes from a backup and everything else is new. This isn't a first start: with a new encryption key, nobody could read what the
    old one has closed. Only a first start that was interrupted may go on, and it has to know that it was one."""
    place.start()
    (tmp_path / "other").mkdir()
    other = Place(tmp_path / "other")
    for secret, text in place.originals().items():
        if secret != name:
            (other.folder / "keys" / secret).write_text(text)
    before = other.all()
    done = other.start()
    assert done.returncode == 1 and name in done.stderr and "backup" in done.stderr
    assert other.all() == before, "nothing was made"


@pytest.mark.parametrize("name", ["keys/admin", "server/admin"])
def test_a_link_to_the_right_content(place, tmp_path, name):
    """Whoever owns the file behind it could change the secret later, or read it."""
    place.start()
    (tmp_path / "elsewhere").write_text((place.folder / name).read_text())
    (place.folder / name).unlink()
    (place.folder / name).symlink_to(tmp_path / "elsewhere")
    assert place.start().returncode == 1


def test_a_strict_umask(place):
    """The rights are the same, however the program was started."""
    before = os.umask(0o777)
    try:
        assert place.start().returncode == 0
    finally:
        os.umask(before)
    assert {stat.S_IMODE((place.folder / "server" / n).stat().st_mode) for n in ("admin", "redis")} == {0o440}


@pytest.mark.parametrize("new", ["", "admin"])
def test_a_lost_original_whose_copy_is_there(place, new):
    """The copies are made after all originals. So whatever else lies there, this one existed once, and is in use."""
    place.start()
    (place.folder / "keys" / "admin").unlink()
    (place.folder / "keys" / ".begun").touch()
    before = place.all()
    done = place.start(**{"THETA_NEW_SECRETS": new})
    assert done.returncode == 1 and "admin" in done.stderr and place.all() == before


@pytest.mark.skipif(not ROOT, reason="needs root")
def test_another_user_number(place):
    """Its content is right, but the service couldn't read it any more."""
    place.start()
    uids = {**UIDS, "server": 31001}
    assert place.start(THETA_UIDS=json.dumps(uids)).returncode == 0
    assert {p.stat().st_gid for p in (place.folder / "server").iterdir()} == {31001}
    assert {stat.S_IMODE(p.stat().st_mode) for p in (place.folder / "server").iterdir()} == {0o440}


def test_a_new_secret_that_nobody_knows(place):
    """A name with a typo."""
    done = place.start(**{"THETA_NEW_SECRETS": "admim"})
    assert done.returncode == 1 and "admim" in done.stderr and place.all() == {}


def test_a_volume_that_is_a_disk_of_its_own(place):
    (place.folder / "keys" / "lost+found").mkdir()
    assert place.start().returncode == 0 and set(place.originals()) == SECRETS


def test_a_folder_with_the_name_of_an_interrupted_file(place):
    (place.folder / "server" / "redis.new").mkdir()
    done = place.start()
    assert done.returncode != 0 and "server/redis.new" in done.stdout + done.stderr


def test_several_at_once(place):
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(6) as pool:
        assert [done.returncode for done in pool.map(lambda _: place.start(), range(6))] == [0] * 6
    originals = place.originals()
    assert all(text == originals[name] for (_, name), text in place.all().items() if name in originals)


def test_a_new_password_for_the_operator_changes_nothing_else(place):
    place.start()
    before = place.all()
    assert place.start("new-password", only_chown=ROOT and Path("/usr/bin/setpriv").exists()).returncode == 0
    after = place.all()
    assert {key for key in before if before[key] != after[key]} == {("keys", "admin"), ("server", "admin")}
    assert after["keys", "admin"] == after["server", "admin"] and re.fullmatch(r"[0-9a-f]{64}", after["keys", "admin"])
    assert place.start().returncode == 0 and place.all() == after, "the next start keeps it"


def test_lost_originals_come_back_from_the_copies(place):
    place.start()
    before = place.all()
    for path in (place.folder / "keys").iterdir():
        path.unlink()
    assert place.start().returncode != 0, "never by itself"
    assert place.start("originals-from-copies").returncode == 0
    assert place.all() == before


def test_copies_that_differ_give_no_original(place):
    place.start()
    (place.folder / "keys" / "encryption_key").unlink()
    copy = place.folder / "migrate" / "encryption_key"
    copy.chmod(0o600)
    copy.write_text("a" * 64)
    done = place.start("originals-from-copies")
    assert done.returncode != 0 and "are not the same" in done.stderr and ("keys", "encryption_key") not in place.all()


def test_nothing_comes_back_where_nothing_was(place):
    done = place.start("originals-from-copies")
    assert done.returncode != 0 and "neither originals nor copies" in done.stderr and not place.all()


def test_another_word_is_refused(place):
    done = place.start("new-pasword")
    assert done.returncode != 0 and "one at a time" in done.stderr and not place.all()

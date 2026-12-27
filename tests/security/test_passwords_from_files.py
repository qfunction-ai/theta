"""LETTA_PG_PASSWORD_FILE, LETTA_REDIS_PASSWORD_FILE and LETTA_SERVER_PASSWORD_FILE name a file, as LETTA_ENCRYPTION_KEY_FILE does already. `docker inspect` shows every variable, but no file.

Each case is a fresh Python, because the settings are read once.
"""

import json
import os
import subprocess
import sys

import pytest

LOOK = """
import json
from sqlalchemy.engine import make_url
from letta.settings import settings
from letta.security.server_credentials import resolve_server_password
uri = make_url(settings.letta_pg_uri_no_default) if settings.letta_pg_uri_no_default else None
from letta.database_utils import get_database_uri_for_context
print("RESULT" + json.dumps({
    "engine": settings.database_engine.name,
    "pg": [str(make_url(get_database_uri_for_context(settings.letta_pg_uri, c)).password) for c in ("sync", "async", "alembic")],
    "pg_direct": uri and str(uri.password), "host": uri and uri.host, "db": uri and uri.database,
    "redis": settings.redis_password,
    "server": resolve_server_password(),
    "shown": repr(settings) + str(settings),
}))
"""
ALL = {"LETTA_PG_PASSWORD": "pg", "LETTA_REDIS_PASSWORD": "redis", "LETTA_SERVER_PASSWORD": "server"}


@pytest.fixture
def look(tmp_path):
    def run(code=0, program=LOOK, **env):
        base = {
            "PATH": os.environ["PATH"],
            "PYTHONPATH": os.pathsep.join(p for p in sys.path if p),
            "HOME": str(tmp_path),
            "LETTA_DIR": str(tmp_path / "letta"),
            "LETTA_PG_HOST": "db",
            "LETTA_PG_PORT": "5432",
            "LETTA_PG_USER": "theta",
            "LETTA_PG_DB": "theta",
        }
        ran = subprocess.run(
            [sys.executable, "-c", program], env={**base, **env}, cwd=tmp_path, capture_output=True, text=True, timeout=120
        )
        text = ran.stdout + ran.stderr
        assert (ran.returncode != 0) == bool(code), text[-3000:]
        if code:  # one sentence for the operator, and no listing of all settings
            assert "Traceback" not in text and len(text.strip().splitlines()) == 1, text[-3000:]
        return text if code else json.loads(ran.stdout.split("RESULT")[1])

    return run


@pytest.fixture
def file(tmp_path):
    def make(text, name="secret"):
        path = tmp_path / name
        path.unlink(missing_ok=True)  # an earlier one is read-only, also for its owner
        path.write_bytes(text if isinstance(text, bytes) else text.encode())
        path.chmod(0o440)
        return str(path)

    return make


def test_all_three(look, file):
    got = look(**{f"{k}_FILE": file(f"value-of-{v}\n", v) for k, v in ALL.items()})
    assert got["engine"] == "POSTGRES" and got["pg"] == ["value-of-pg"] * 3 and got["pg_direct"] == "value-of-pg"
    assert (got["redis"], got["server"], got["host"], got["db"]) == ("value-of-redis", "value-of-server", "db", "theta")
    assert "value-of-" not in got["shown"]


@pytest.mark.parametrize("password", ["p@ss/w:rd?#[]%41 +&", "a%", "ü€", 'it\'s "q"', "\\back", " space at both ends "])
def test_a_password_arrives_as_it_is(look, file, password):
    got = look(
        LETTA_PG_PASSWORD_FILE=file(password + "\n"),
        LETTA_REDIS_PASSWORD_FILE=file(password, "r"),
        LETTA_SERVER_PASSWORD_FILE=file(password + "\n", "s"),
    )
    assert got["pg"] == [password] * 3 and got["redis"] == password == got["server"]
    assert look(LETTA_PG_PASSWORD=password)["pg"] == [password] * 3, "the variable has the same way into the address"


def test_nothing_changes_without_a_file(look):
    got = look(LETTA_PG_PASSWORD="plain", LETTA_SERVER_PASSWORD="mine", LETTA_REDIS_PASSWORD="r")
    assert got["pg"] == ["plain"] * 3 and (got["server"], got["redis"]) == ("mine", "r")


@pytest.mark.parametrize("name", ALL)
def test_a_variable_and_a_file(look, file, name):
    """The same value twice is fine. With two different ones nobody knows which one counts, so the server doesn't start."""
    look(**{name: "same-value", f"{name}_FILE": file("same-value\n")})
    text = look(1, **{name: "first-value", f"{name}_FILE": file("second-value")})
    assert f"{name}_FILE" in text and "first-value" not in text and "second-value" not in text


@pytest.mark.parametrize("name", ALL)
@pytest.mark.parametrize(
    "what", ["missing", "empty", "newline", "folder", "binary", "large", "two lines", "two line ends", "a line end of Windows", "a zero"]
)
def test_a_file_that_holds_no_password(look, file, tmp_path, name, what):
    """It never goes on without a password, and never makes one of its own."""
    path = {
        "missing": lambda: str(tmp_path / "nowhere"),
        "folder": lambda: str(tmp_path),
        "empty": lambda: file(""),
        "newline": lambda: file("\n"),
        "binary": lambda: file(b"\xff\xfeabc\x00"),
        "large": lambda: file("a" * 100_000),
        "two lines": lambda: file("first-line\nsecond-line\n"),
        "two line ends": lambda: file("first-line\n\n"),
        "a line end of Windows": lambda: file("first-line\r\n"),
        "a zero": lambda: file("first-line\x00"),
    }[what]()
    text = look(1, **{f"{name}_FILE": path})
    assert f"{name}_FILE" in text and "first-line" not in text and "a" * 100 not in text
    assert not (tmp_path / "letta" / "server_password").exists()


def test_a_whole_address_and_a_password_file(look, file):
    """LETTA_PG_URI wins over the parts today. With a password file beside it, one of the two would silently not count."""
    text = look(1, LETTA_PG_URI="postgresql://theta:in-the-address@db/theta", LETTA_PG_PASSWORD_FILE=file("in-the-file"))
    assert "LETTA_PG_URI" in text and "in-the-address" not in text and "in-the-file" not in text


def test_a_password_file_without_a_host(look, file):
    """Otherwise it would start with SQLite and forget everything at the next start."""
    assert "LETTA_PG_HOST" in look(1, LETTA_PG_PASSWORD_FILE=file("x"), LETTA_PG_HOST="")


def test_the_password_file_of_the_server_is_not_written(look, file, tmp_path):
    look(LETTA_SERVER_PASSWORD_FILE=file("value"))
    assert not (tmp_path / "letta" / "server_password").exists()


def test_the_values_are_in_no_environment(look, file):
    """A tool or a program that the server starts would inherit it."""
    more = "\nimport os\nassert not [k for k, v in os.environ.items() if 'value-of-' in v], 'in the environment'\n"
    look(program=LOOK + more, **{f"{k}_FILE": file(f"value-of-{v}", v) for k, v in ALL.items()})


def test_the_secure_mode_counts(look, file):
    """The start message and the posture must not say that there's no password."""
    program = LOOK + "\nfrom letta.security.server_credentials import get_registered_server_password as g\nassert g() == 'value'\n"
    look(program=program, LETTA_SERVER_PASSWORD_FILE=file("value\n"))


def test_the_file_stays_as_it_is(look, file):
    """The next start needs it, and so does the next worker of the same server. It belongs to whoever put it there."""
    paths = {f"{k}_FILE": file(f"value-of-{v}\n", v) for k, v in ALL.items()}
    before = {p: (os.stat(p).st_ino, os.stat(p).st_mtime_ns, open(p).read()) for p in paths.values()}
    first, second = look(**paths), look(**paths)
    assert first == second and {p: (os.stat(p).st_ino, os.stat(p).st_mtime_ns, open(p).read()) for p in paths.values()} == before

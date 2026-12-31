"""`theta migrate` — the small container that runs before the server.

The server does not have the owner's rights any more, so this command
does what needs them: it reads the four files it needs, waits for the
database, takes a lock, makes sure the extension `vector` is there,
brings the database to the current version, checks the encryption key
and sets the accounts of the log. Every step is there because of the
one after it, and nothing is printed that is a secret.
"""

import ast
import os
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import quote

import typer

# the files it reads, and what they are for
THE_FILES = (
    ("LETTA_PG_PASSWORD_FILE", "the owner's password"),
    ("LETTA_PG_SERVER_PASSWORD_FILE", "the password of the server's account"),
    ("LETTA_PG_AUDIT_PASSWORD_FILE", "the password of the audit account"),
    ("LETTA_ENCRYPTION_KEY_FILE", "the encryption key"),
)

THE_WAIT = 60  # how long it waits for the database, in seconds
THE_LOCK_WAIT = 1800  # how long it waits for the lock of another program
THE_PAUSE = 1  # how long it pauses between two tries for the lock
THE_LOCK = 20241207  # the lock: one number, so that two of them do not run at the same time
THE_REPAIR = "docker compose run --rm theta-migrate theta secrets reencrypt --apply --yes"
THE_LAST_RESORT = "docker compose run --rm theta-migrate theta deployment key-reset --discard-secrets --yes"

# the folder of the program: the settings of alembic are relative to it
ROOT = Path(__file__).resolve().parents[2]


def say(text):
    """One line of the output. Nothing else."""
    typer.echo(text)


def stop(code, *lines):
    """The command ends. The code says what a person has to do."""
    for line in lines:
        say(line)
    raise typer.Exit(code)


def read_the_secrets():
    """The four files, or the name of the one that is missing."""
    from letta.security.password_files import PasswordFileError, read_password_file

    words = {}
    for variable, what in THE_FILES:
        path = os.environ.get(variable)
        if not path:
            stop(1, f"{variable} is not set: {what} is in a file, and theta-setup makes it.")
        try:
            words[variable] = read_password_file(path, variable)
        except PasswordFileError as error:
            stop(1, f"{variable}: {error}")
    return words


def a_number(setting, default):
    """A setting that is a number, or the command stops and names it."""
    text = os.environ.get(setting)
    if not text:
        return default
    try:
        return int(text)
    except ValueError:
        stop(1, f"{setting} has to be a number, and it is not one.")


def where_the_database_is(owner_password):
    """The host, the port, the user, the name and the password."""
    from letta.settings import settings

    return {
        "host": os.environ.get("LETTA_PG_HOST") or settings.pg_host or "localhost",
        "port": int(os.environ.get("LETTA_PG_PORT") or settings.pg_port or 5432),
        "user": os.environ.get("LETTA_PG_USER") or settings.pg_user or "postgres",
        "database": os.environ.get("LETTA_PG_DB") or settings.pg_db or "letta",
        "password": owner_password,
    }


def a_connection(parts, timeout=30):
    """A connection of its own to the database."""
    import pg8000.dbapi

    return pg8000.dbapi.connect(
        user=parts["user"],
        password=parts["password"],
        host=parts["host"],
        port=parts["port"],
        database=parts["database"],
        timeout=timeout,
    )


def wait_for_the_database(parts, seconds):
    """Wait until the database lets one in.

    A wrong password is answered at once: the owner has to know it, and
    waiting doesn't help. The host and the port are named, never the
    password.
    """
    until = time.monotonic() + seconds
    while True:
        try:
            a_connection(parts, timeout=5).close()
            return
        except Exception as error:
            refused = error.args[0] if error.args and isinstance(error.args[0], dict) else {}
            if str(refused.get("C", "")).startswith("28"):
                stop(1, "The password of the owner is wrong. It is in the file that LETTA_PG_PASSWORD_FILE names.")
            if time.monotonic() >= until:
                stop(1, f"The database at {parts['host']}:{parts['port']} did not come in {seconds} seconds.")
            time.sleep(1)


def take_the_lock(connection):
    """The lock, so that only one of them does this at a time.

    The waiting is not inside a query: a migration that builds an index
    CONCURRENTLY waits for every running query, and both would wait for
    ever.
    """
    until = time.monotonic() + THE_LOCK_WAIT
    while True:
        cursor = connection.cursor()
        cursor.execute("SELECT pg_try_advisory_lock(CAST(%s AS bigint))", (THE_LOCK,))
        if cursor.fetchone()[0]:
            return
        cursor.execute(
            "SELECT DISTINCT a.usename FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid WHERE l.locktype = 'advisory' AND l.granted"
            " AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())"
            " AND l.classid = 0 AND l.objid = CAST(%s AS bigint) AND a.usename <> current_user",
            (THE_LOCK,),
        )
        if holder := cursor.fetchone():
            stop(1, f"The account {holder[0]} holds the lock of this command, and it has no reason to. Nothing was changed.")
        if time.monotonic() >= until:
            stop(1, "Another program holds the lock of the database. Nothing was changed.")
        time.sleep(THE_PAUSE)


def a_version_this_program_does_not_know(parts):
    """The version of the database, when this program has no file for it.

    Alembic knows it too: with a version that it has no file for, it
    says `Can't locate revision`.
    """
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    connection = a_connection(parts)
    connection.autocommit = True
    try:
        cursor = connection.cursor()
        cursor.execute("SELECT version_num FROM alembic_version")
        row = cursor.fetchone()
    except Exception:
        return ""
    finally:
        connection.close()
    if not row:
        return ""
    version = str(row[0])
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "alembic"))
    try:
        ScriptDirectory.from_config(config).get_revision(version)
    except Exception:
        return version
    return ""


def make_sure_the_extension_is_there(parts):
    """The extension `vector`. The first migration makes it too, but here
    the output can say what is missing."""
    connection = a_connection(parts)
    connection.autocommit = True
    try:
        cursor = connection.cursor()
        cursor.execute("CREATE EXTENSION IF NOT EXISTS vector")
    except Exception:
        stop(
            1,
            "The extension `vector` is missing and this account may not add it.",
            "An administrator has to run this once: CREATE EXTENSION vector;",
        )
    finally:
        connection.close()


def a_process_environment(key):
    """The environment of a process of its own.

    The files of the secrets stay as they are: the settings read them,
    and a password with a sign in it is then a password and not an
    address. The address is not put in the environment: the settings
    take either the address or the file of the password, and both of
    them are a fault.
    """
    environment = {name: value for name, value in os.environ.items() if name != "LETTA_PG_URI" and name != "LETTA_PG_PASSWORD"}
    environment["LETTA_ENCRYPTION_KEY"] = key
    return environment


def without_the_details(line):
    """pg8000 writes everything that Postgres says into one line: {'C': its code, 'M': the message, 'D': the details, ...}"""
    start = line.find("{'S'")
    if start < 0:
        return line
    try:
        said = ast.literal_eval(line[start:].strip())
        if str(said.get("C", "")).startswith("22"):  # a value that doesn't fit: the message quotes it
            return f"{line[:start]}{said['C']}, a stored value doesn't fit"
        return line[:start] + ", ".join(str(said[key]) for key in ("C", "M", "t", "c", "n") if said.get(key))
    except (ValueError, SyntaxError):
        return line[:start].strip() or "The database refused it."


def the_reason(text):
    """The reason of a failure: the last line before the statement.

    The statement and its values are not shown: they can hold what
    somebody has stored. Neither are the details of Postgres, which
    quote a whole row.
    """
    lines = [line for line in text.splitlines() if line.strip() and not line.startswith(("DETAIL:", "CONTEXT:", "HINT:"))]
    for number, line in enumerate(lines):
        if line.startswith("[SQL:") and number:
            return without_the_details(lines[number - 1])
    for line in reversed(lines):
        if not line.startswith((" ", "Traceback")):
            return line
    return ""


def bring_the_database_forward(key):
    """`alembic upgrade head`, as a process of its own.

    Its output only shows when it fails, and then only the reason.
    """
    done = subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(ROOT / "alembic.ini"), "upgrade", "head"],
        env=a_process_environment(key),
        capture_output=True,
        text=True,
        cwd=ROOT,  # without a time limit: a large table takes as long as it takes
    )
    if done.returncode == 0:
        return
    stop(1, "The migrations did not finish.", the_reason(done.stdout + done.stderr))


def check_the_encryption_key(key):
    """The encryption key, with the preflight that is already there. Its
    exit code becomes the command's."""
    done = subprocess.run(
        [sys.executable, "-m", "letta.main", "deployment", "preflight"],
        env=a_process_environment(key),
        capture_output=True,
        text=True,
    )
    if done.returncode == 0:
        return
    lines = [line for line in (done.stdout + done.stderr).splitlines() if line.strip()]
    if done.returncode == 2:
        lines.append(
            f"Put the old key back. If it is lost, this removes the stored secrets, and they have to be entered again: {THE_LAST_RESORT}"
        )
    if done.returncode == 3:
        lines.append(f"The repair: {THE_REPAIR}")
    stop(done.returncode, *lines)


def set_the_accounts_of_the_log(parts, server_password, audit_password, days):
    """The accounts of the log.

    An `AccountsError` holds the right sentence, often with statements
    for an administrator: it is printed once and the command ends. Only
    a lock of a table is worth a second try, because the server may be
    working.
    """
    from letta.database.accounts import AccountsError, apply

    uri = (
        f"postgresql://{quote(parts['user'], safe='')}:"
        f"{quote(parts['password'], safe='')}"
        f"@{parts['host']}:{parts['port']}/{parts['database']}"
    )
    for number in range(3):
        try:
            apply(uri, server_password=server_password, audit_password=audit_password, keep_days=days)
            return
        except (ValueError, AccountsError) as error:
            stop(1, str(error))
        except Exception as error:
            if "lock timeout" not in str(error):
                stop(1, the_reason(str(error)))
            if number < 2:
                say(f"The lock of a table of the log could not be had (try {number + 1} of 3).")
                time.sleep(THE_PAUSE)
                continue
            stop(1, "The table of the log is in use. theta-server has to be stopped first.")


def migrate() -> None:
    """Bring the database to the current version, before the server
    starts. The exit code says what a person has to do: 0 the server may
    start, 1 it may not, 2 the encryption key is another one, 3 secrets
    need a decision."""
    from letta.settings import telemetry_settings

    words = read_the_secrets()
    seconds = a_number("THETA_MIGRATE_WAIT", THE_WAIT)
    days = telemetry_settings.security_event_retention_days
    parts = where_the_database_is(words["LETTA_PG_PASSWORD_FILE"])
    say("The secrets are read.")

    wait_for_the_database(parts, seconds)
    say("The database is there.")

    connection = a_connection(parts)
    connection.autocommit = True
    try:
        take_the_lock(connection)
        say("The lock of the database is taken.")

        version = a_version_this_program_does_not_know(parts)
        if version:
            stop(1, f"The database is of a version that this program has no file for: {version}. It may be newer. Nothing was changed.")

        make_sure_the_extension_is_there(parts)
        say("The extension `vector` is there.")

        bring_the_database_forward(words["LETTA_ENCRYPTION_KEY_FILE"])
        say("The database is of the current version.")

        check_the_encryption_key(words["LETTA_ENCRYPTION_KEY_FILE"])
        say("The encryption key is right.")

        set_the_accounts_of_the_log(
            parts,
            words["LETTA_PG_SERVER_PASSWORD_FILE"],
            words["LETTA_PG_AUDIT_PASSWORD_FILE"],
            days,
        )
        say("The accounts of the log are set.")
    finally:
        connection.close()

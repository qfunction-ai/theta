"""`theta audit` — the process that looks after the audit log.

The server writes events into the log and cannot change them. This
process numbers them, deletes the old ones, looks whether one is
missing, and writes each numbered event as a line. A customer's own
log system collects those lines, so there is a copy of the log outside
of Theta.

The process signs in with the audit account, and it can only call the
functions of the audit schema. Its own folder is a small volume with
two files, `last.json` and `copied.json`, that only its owner can
read. They are replaced in one step, so a power cut never leaves half
a file. A broken or a missing file is no error: then everything is
copied again, because twice is better than never.

    python -m letta.database.audit_log
"""

import json
import os
import signal
import sys
import threading
import time
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

# Docker cuts a line that is too long, so a line of ours is shorter.
MOST_OF_A_LINE = 12_000
# A line is plain ASCII: a name that a user has chosen cannot start a
# new line or colour a terminal.
PLAIN = "".join(chr(c) for c in range(32, 127))
# The pause between two rounds, in seconds.
THE_EVERY = 5
# The pause between two rounds when the database is away. It grows.
THE_EVERY_MAX = 60
# Deleting and checking happen once an hour, the rest much more often.
THE_HOUR = 3600
# An event that waits more than this long for its number is reported.
THE_WAITING = 300

THE_NAMES = (
    "number",
    "log",
    "hash",
    "previous_hash",
    "id",
    "event_type",
    "writer",
    "scope",
    "organization_id",
    "agent_id",
    "step_id",
    "run_id",
    "actor_id",
    "principal_id",
    "principal_scope",
    "idp_issuer",
    "idp_subject",
    "created_at",
    "updated_at",
    "keep_until",
    "event_data",
)
THE_COLUMNS = ", ".join(THE_NAMES[:-1]) + ", event_data::text"
# The fields that hold text that a user has chosen.
THE_TEXT = tuple(name for name in THE_NAMES if name not in ("number", "log", "hash", "previous_hash", "event_data"))


def the_settings():
    """The settings of the process, from the environment."""
    every = os.environ.get("THETA_AUDIT_EVERY", "")
    try:
        pause = float(every) if every else THE_EVERY
    except ValueError:
        pause = THE_EVERY
    return os.environ.get("THETA_AUDIT_FOLDER", ""), max(0.0, pause)


def a_connection(uri, timeout=30):
    """A connection of its own to the database."""
    import pg8000.dbapi

    at = urlparse(uri)
    return pg8000.dbapi.connect(
        user=unquote(at.username or ""),
        password=unquote(at.password or ""),
        host=at.hostname,
        port=at.port or 5432,
        database=unquote(at.path[1:]),
        timeout=timeout,
    )


def the_plain(text):
    """Text that is plain ASCII and stays on one line: a name that a user has chosen cannot start a new line or colour a terminal."""
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    return "".join(c if c in PLAIN else " " for c in text)


def the_data(data):
    """The data of an event, as it can be read. What cannot be read is shown shortened, and stops nothing."""
    if data is None:
        return None
    try:
        json.dumps(data, allow_nan=False)
        return data
    except (TypeError, ValueError):
        return {"cut": True, "bytes": len(str(data)), "text": the_plain(str(data)[:200])}


def a_line(event):
    """One event as one line of JSON, at most `MOST_OF_A_LINE` long.

    The fields that a user has chosen are shortened, and the data of
    the event is shortened when the line would be too long.
    """
    row = {"theta": "audit"}
    for name in THE_NAMES:
        if name == "event_data":
            row[name] = the_data(event.get(name))
        elif name in THE_TEXT:
            row[name] = the_plain(event.get(name))
        else:
            row[name] = event.get(name)
    text = json.dumps(row, ensure_ascii=True, allow_nan=False)
    if len(text) > MOST_OF_A_LINE:
        # the data of the event is the part that a user has chosen
        data = event.get("event_data")
        row["event_data"] = {"shortened": True, "bytes": len(str(data)), "text": the_plain(str(data)[:200])}
        text = json.dumps(row, ensure_ascii=True, allow_nan=False)
    # a name that is too long is shortened, not dropped: the line is
    # what the customer collects
    for name in THE_TEXT:
        if len(text) <= MOST_OF_A_LINE:
            break
        value = row.get(name)
        if isinstance(value, str) and len(value) > 40:
            row[name] = value[:40] + "…"
            text = json.dumps(row, ensure_ascii=True, allow_nan=False)
    for field in ("previous_hash", "updated_at", "keep_until", "principal_scope", "idp_issuer", "idp_subject"):
        if len(text) <= MOST_OF_A_LINE:
            break
        row.pop(field, None)
        text = json.dumps(row, ensure_ascii=True, allow_nan=False)
    return text + "\n"


def a_file(path, value):
    """A file that is replaced in one step, so a power cut never leaves
    half of it. Only its owner can read it."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".new")
    with open(temporary, "w", encoding="utf-8") as file:
        json.dump(value, file)
        file.flush()
        os.fsync(file.fileno())
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)
    os.chmod(path, 0o600)


def a_reading(path):
    """What is in a file, or nothing when it is broken or missing.

    A broken file is no error: then everything is copied again, because
    twice is better than never.
    """
    try:
        with open(path, encoding="utf-8") as file:
            value = json.load(file)
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


class AuditLog:
    """The work: number the events, copy them, delete the old ones, and
    look whether one is missing."""

    def __init__(self, uri, folder, write):
        self.uri, self.folder, self.write = uri, Path(folder), write
        self.last_file = self.folder / "last.json"
        self.copied_file = self.folder / "copied.json"
        # The note of the copy is short, so it is held only for a moment.
        self._note = threading.Lock()
        # The write is not held while it is blocked, so the numbers go on.
        self._writing = threading.Lock()
        # The audit account may have only a few connections at a time, so
        # there is one, and it is used again. It is made when it is first
        # needed, so that the process can start before the database is up.
        self._connection = None
        self._connection_lock = threading.Lock()
        self._last_error = None
        self._stop = threading.Event()
        self._threads = []

    # --- the two threads ---------------------------------------------------------------------------------

    def start(self):
        """The one that numbers, deletes and checks, and the one that
        copies. They are separate for a reason: if nobody reads the
        output, writing stops, but the numbers have to go on."""
        for target in (self._work, self._copying):
            thread = threading.Thread(target=target, daemon=True)
            thread.start()
            self._threads.append(thread)
        return self

    def stop(self):
        """It ends within a few seconds, also if the output is blocked."""
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=1)
        with self._connection_lock:
            if self._connection is not None:
                self._connection.close()
                self._connection = None

    def let_go(self):
        """The threads are told to stop, and nothing waits for them: a
        write that is blocked does not hold the process up."""
        self._stop.set()

    def _work(self):
        """Numbers every round, and once an hour deletes and checks."""
        pause = self._pause
        away = 0.0
        last_hour = time.monotonic()
        while not self._stop.wait(pause):
            try:
                self.number()
                away = 0.0
            except Exception as error:
                if not away:
                    self._report_error(error)
                away = min(away * 2 or pause, THE_EVERY_MAX)
                continue
            if time.monotonic() - last_hour < THE_HOUR:
                continue
            last_hour = time.monotonic()
            try:
                self.delete()
                self.check()
            except Exception as error:
                self._report_error(error)

    def _copying(self):
        """Copies, until nobody reads the output any more."""
        while not self._stop.wait(self._pause):
            try:
                self.copy()
            except Exception as error:
                self._report_error(error)

    @property
    def _pause(self):
        _, pause = the_settings()
        return pause

    def _report(self, text):
        """Something for the error output, without a password."""
        print(text, file=sys.stderr, flush=True)

    def _report_error(self, error):
        """The reason of a failure, without a password.

        It is written when the reason is a new one, so that a long
        outage does not fill the log.
        """
        text = str(error)
        # the password of the database is in the message of a refusal
        at = urlparse(self.uri)
        if at.password:
            text = text.replace(at.password, "...")
        reason = f"{type(error).__name__}: {text[:200]}"
        if reason != self._last_error:
            self._last_error = reason
            self._report(f"the audit process: {reason}")

    # --- the work itself --------------------------------------------------------------------------------

    def _run(self, query, *values):
        """One query, and its rows.

        The audit account may have only a few connections at a time, so
        the connection is kept and used again. A connection that has
        broken is made again.
        """
        with self._connection_lock:
            try:
                if self._connection is None:
                    self._connection = a_connection(self.uri)
                    self._connection.autocommit = True
                cursor = self._connection.cursor()
                cursor.execute(query, values)
                return [tuple(row) for row in cursor.fetchall()] if cursor.description else []
            except Exception:
                # the connection has broken: the next query makes a new one
                if self._connection is not None:
                    self._connection.close()
                self._connection = None
                raise

    def _state(self):
        """The state of the log: the last number, its hash, the name of
        the log and the moment before which nothing is deleted."""
        rows = self._run("SELECT last_number, last_hash, log, deleted_before FROM audit.state")
        return rows[0] if rows else None

    def number(self):
        """Numbers the events that have no number yet, and notices a
        database that came from a backup."""
        with self._note:
            known = a_reading(self.last_file)
            state = self._state()
            restored = None
            if known and state:
                last_number, last_hash, log, _ = state
                if known.get("number") != last_number or known.get("hash") != last_hash or known.get("log") != log:
                    restored = (known.get("number") or 0, last_number)
            if restored:
                # the report gives the log a new name, so the numbers can come a second time
                self._run("SELECT audit.report('audit_restored', %s)", json.dumps({"known": restored[0], "found": restored[1]}))
            total = 0
            while True:
                done = self._run("SELECT audit.number_events(1000)")
                if not done or not done[0][0]:
                    break
                total += done[0][0]
            state = self._state()
            if state:
                last_number, last_hash, log, _ = state
                a_file(self.last_file, {"number": last_number, "hash": last_hash, "log": log})
            return total

    def copy(self):
        """Writes one line for each numbered event, in order, and notes
        after each line how far it got. A line that could not be written
        comes again.

        The note holds, for every log, the number it got to and the hash
        of that event. A database that came from a backup has another
        name for its log: then everything is copied again, because twice
        is better than never.
        """
        with self._writing:
            note = self._the_note()
            state = self._state()
            the_log = state[2] if state else None
            if the_log and the_log not in note:
                note[the_log] = {"number": 0, "hash": None}
            for name in list(note):
                self._copy_of_one_log(name, note)
        return True

    def _the_note(self):
        """What the note says."""
        with self._note:
            return (a_reading(self.copied_file) or {}).get("logs") or {}

    def _the_note_written(self, note):
        """The note is written back, so that a line that comes again is not written twice."""
        with self._note:
            a_file(self.copied_file, {"logs": note})

    def _copy_of_one_log(self, name, note):
        """The events of one log that have not been written."""
        known = note.get(name) or {}
        number, event_hash = known.get("number") or 0, known.get("hash")
        if number and event_hash:
            # the event at our last number: is it the one we wrote?
            rows = self._run("SELECT hash FROM audit.security_events WHERE log = %s AND number = %s", name, number)
            if rows and rows[0][0] != event_hash:
                number = 0
        rows = self._run(
            f"SELECT {THE_COLUMNS} FROM audit.security_events WHERE log = %s AND number > %s ORDER BY number LIMIT 1000", name, number
        )
        for row in rows:
            event = dict(zip(THE_NAMES, row))
            try:
                event["event_data"] = json.loads(event["event_data"]) if event["event_data"] else None
            except ValueError:
                event["event_data"] = {"cut": True, "bytes": len(str(event["event_data"]))}
            self.write(a_line(event))
            note[name] = {"number": event["number"], "hash": event["hash"]}
            self._the_note_written(note)

    def delete(self):
        """Deletes the events whose time is over."""
        self._run("SELECT audit.delete_due()")

    def check(self, everything=False):
        """What is missing, what has changed, and what waits for its
        number. Each finding is reported once."""
        found = []
        rows = self._run(
            "SELECT number, id, hash, previous_hash, created_at FROM audit.security_events ORDER BY number NULLS FIRST, created_at"
        )
        if everything:
            found.extend(self._what_is_missing())
            found.extend(self._what_is_changed(rows))
        for number, identifier, _, _, created_at in rows:
            if number is not None:
                continue
            age = 0.0
            if created_at:
                age = time.time() - created_at.timestamp()
            if age > THE_WAITING:
                found.append(("waiting", None))
        self._report_gaps(found)
        return found

    def _what_is_missing(self):
        """A number that has no event. What was deleted by rule is not
        missing."""
        state = self._state()
        if not state:
            return []
        last_number = state[0]
        rows = self._run("SELECT number FROM audit.security_events WHERE number IS NOT NULL ORDER BY number")
        there = {row[0] for row in rows}
        deleted = set()
        for (data,) in self._run("SELECT event_data::text FROM audit.security_events WHERE event_type = 'audit_events_deleted'"):
            try:
                gone = json.loads(data)
            except ValueError:
                continue
            first, last = gone.get("first"), gone.get("last")
            if first is not None and last is not None:
                deleted.update(range(first, last + 1))
        return [("missing", number) for number in range(1, last_number + 1) if number not in there and number not in deleted]

    def _what_is_changed(self, rows):
        """The hash of an event holds the hashes of the ones before it,
        so a change breaks it."""
        found = []
        before = None
        for number, identifier, event_hash, previous_hash, _ in rows:
            if number is None:
                continue
            if event_hash is None:
                found.append(("missing", number))
                continue
            if before is not None and previous_hash != before:
                found.append(("changed", number))
            before = event_hash
        # the hash of an event that was changed is not the one that was written
        for number, _, written, now in self._run(
            "SELECT e.number, e.id, e.hash, audit.hash_of(e) FROM audit.security_events e WHERE e.number IS NOT NULL ORDER BY e.number"
        ):
            if written != now:
                found.append(("changed", number))
        return found

    def _report_gaps(self, found):
        """Each finding once, as an event of its own.

        What has been reported is in the database, in the events of the
        kind `audit_gap`: the folder holds only the two files.
        """
        if not found:
            return
        reported = set()
        for (data,) in self._run("SELECT event_data::text FROM audit.security_events WHERE event_type = 'audit_gap'"):
            try:
                gap = json.loads(data)
            except ValueError:
                continue
            reported.add(f"{gap.get('what')}:{gap.get('number')}")
        for what, number in found:
            key = f"{what}:{number}"
            if key in reported:
                continue
            self._run("SELECT audit.report('audit_gap', %s)", json.dumps({"what": what, "number": number}))


def main():
    """The process, for ever."""
    from letta.security.password_files import read_password_file

    folder, pause = the_settings()
    if not folder:
        print("THETA_AUDIT_FOLDER is not set", file=sys.stderr, flush=True)
        return 1
    password_file = os.environ.get("LETTA_PG_PASSWORD_FILE", "")
    if not password_file:
        print("LETTA_PG_PASSWORD_FILE is not set", file=sys.stderr, flush=True)
        return 1
    password = read_password_file(password_file, "LETTA_PG_PASSWORD_FILE")
    user = os.environ.get("LETTA_PG_USER", "")
    host = os.environ.get("LETTA_PG_HOST", "localhost")
    port = os.environ.get("LETTA_PG_PORT", "5432")
    database = os.environ.get("LETTA_PG_DB", "")
    uri = f"postgresql://{quote(user, safe='')}:{quote(password, safe='')}@{host}:{port}/{database}"

    def write(line):
        sys.stdout.write(line)
        sys.stdout.flush()

    def end(signum, frame):
        # the process ends at once, also when a write is blocked: the
        # threads are daemons, and nothing waits for them
        log.let_go()
        os._exit(0)

    signal.signal(signal.SIGTERM, end)
    log = AuditLog(uri, folder, write)
    log.start()
    try:
        while True:
            time.sleep(pause)
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        log.let_go()
    return 0


if __name__ == "__main__":
    sys.exit(main())

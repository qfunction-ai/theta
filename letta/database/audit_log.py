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
# A name that is too long is shortened, but it is not lost. The second
# number is for a line that is too long even then: a letter can need
# twelve characters in ASCII.
MOST_OF_A_NAME = (200, 40)
# The pause between two rounds, in seconds.
THE_EVERY = 5
# The pause while the database is away grows, but not past this.
THE_EVERY_MAX = 60
# Deleting and checking are once an hour, and everything once a day.
THE_HOUR = 3600
THE_DAY = 24 * 3600
# An event that waits more than this long for its number is reported.
THE_WAITING = 300
# The events are read in pieces of this many, by number.
THE_PIECE = 1000
# With their data, only this many at a time: one event can have 64 KB, and four times that in memory.
THE_LINES = 20

THE_NAMES = (
    "number log hash previous_hash id event_type writer scope organization_id agent_id step_id run_id actor_id"
    " principal_id principal_scope idp_issuer idp_subject created_at updated_at keep_until event_data"
).split()
THE_COLUMNS = ", ".join(THE_NAMES[:-1]) + ", event_data::text"
# The fields that hold text that a user has chosen.
THE_TEXT = tuple(name for name in THE_NAMES if name not in ("number", "log", "hash", "previous_hash", "event_data"))


def the_settings():
    """The settings of the process, from the environment."""
    every = os.environ.get("THETA_AUDIT_EVERY", "")
    try:
        pause = float(every)
    except ValueError:
        pause = THE_EVERY
    if not pause > 0 or pause == float("inf"):
        pause = THE_EVERY
    return os.environ.get("THETA_AUDIT_FOLDER", ""), pause


def a_connection(uri, timeout=30):
    """A connection of its own to the database, in UTC."""
    import pg8000.dbapi

    at = urlparse(uri)
    connection = pg8000.dbapi.connect(
        user=unquote(at.username or ""),
        password=unquote(at.password or ""),
        host=at.hostname,
        port=at.port or 5432,
        database=unquote(at.path[1:]),
        timeout=timeout,
    )
    connection.autocommit = True
    # the times of the events are in UTC, whatever time zone the database has
    cursor = connection.cursor()
    cursor.execute("SET TIME ZONE 'UTC'")
    cursor.close()
    return connection


def the_data(text):
    """The data of an event. What cannot be read is shown as text and shortened, and stops nothing."""
    try:
        data = json.loads(text)
        json.dumps(data, allow_nan=False)
        return data
    except (ValueError, RecursionError):
        return the_beginning(text)


def the_beginning(text):
    """Data that is too long or cannot be read: how long it was, and how it begins."""
    return {"shortened": True, "bytes": len(text.encode("utf-8", "replace")), "text": text[: MOST_OF_A_NAME[0]]}


def the_text(value):
    """A value as text, so that a line of JSON holds it.

    A time from the database is not text, and JSON knows nothing of it.
    """
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def a_line(event):
    """One event as one line of JSON, at most `MOST_OF_A_LINE` long.

    The text is left as it is - `json.dumps` makes the line safe - and
    what is empty is left out.
    """
    row = {"theta": "audit"}
    for name in THE_NAMES:
        value = event.get(name)
        if value is not None:
            row[name] = the_data(value) if name == "event_data" else the_text(value)
    line = _as_json(row)
    if len(line) > MOST_OF_A_LINE and "event_data" in row:
        row["event_data"] = the_beginning(event["event_data"])
        line = _as_json(row)
    for most in MOST_OF_A_NAME:
        if len(line) > MOST_OF_A_LINE:
            row |= {name: row[name][:most] + "…" for name in THE_TEXT if len(str(row.get(name, ""))) > most}
            line = _as_json(row)
    return line + "\n"


def _as_json(row):
    return json.dumps(row, ensure_ascii=True, allow_nan=False)


def a_file(path, value):
    """A file that is replaced in one step, so a power cut never leaves half of it.

    It is never readable for others, not even for a moment.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".new")
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "w", encoding="utf-8") as file:
        json.dump(value, file)
        file.flush()
        os.fsync(file.fileno())
    os.replace(temporary, path)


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


def the_number(known):
    """The number a note holds, or none when it holds something else."""
    number = (known or {}).get("number")
    return number if isinstance(number, int) and number >= 0 else 0


class AuditLog:
    """The work: number the events, copy them, delete the old ones, and look whether one is missing."""

    def __init__(self, uri, folder, write):
        self.uri, self.folder, self.write = uri, Path(folder), write
        self.last_file = self.folder / "last.json"
        self.copied_file = self.folder / "copied.json"
        # The note of the copy is short, so it is held only for a moment.
        # It is reentrant: the note is written from inside a part that
        # already holds it.
        self._note = threading.RLock()
        # The write is not held while it is blocked, so the numbers go on.
        self._writing = threading.Lock()
        # The audit account may have only a few connections at a time, so
        # there is one, and it is used again.
        self._connection = None
        self._connection_lock = threading.Lock()
        self._last_error = None
        # How far the copy got, and the last number that was checked.
        self._copied = a_reading(self.copied_file) or {"number": 0, "log": None}
        if not isinstance(self._copied.get("number"), int):
            # a note that is broken is no number at all: everything is
            # copied again, because twice is better than never
            self._copied = {"number": 0, "log": None}
        self._checked = 0
        self._stop = threading.Event()

    # --- the two threads ---------------------------------------------------------------------------------

    def start(self):
        """It numbers once. It begins no thread: the two threads belong to the process."""
        self.number()
        return self

    def run_forever(self):
        """The one that numbers, deletes and checks, and the one that copies.

        They are separate for a reason: if nobody reads the output,
        writing stops, but the numbers have to go on.
        """
        for target in (self._work, self._copying):
            threading.Thread(target=target, daemon=True).start()
        return self

    def let_go(self):
        """The threads are told to stop, and nothing waits for them: a write that is blocked does not hold the process up."""
        self._stop.set()

    def _work(self):
        """Numbers every round. When it begins and then once an hour, it deletes and checks, once a day everything."""
        pause = self._pause
        away = 0.0
        last_hour = last_day = None
        while True:
            if self._stop.wait(away or pause):
                break
            try:
                self.number()
                away = 0.0
            except Exception as error:
                if not away:
                    self.report_error(error)
                away = min(away * 2 or pause, THE_EVERY_MAX)
                continue
            now = time.monotonic()
            if last_hour is None or now - last_hour >= THE_HOUR:
                everything = last_day is None or now - last_day >= THE_DAY
                last_hour, last_day = now, now if everything else last_day
                # the deletion writes an event, and it needs its number before the check
                for part in (self.delete, self.number, lambda: self.check(everything)):
                    try:
                        part()
                    except Exception as error:  # the numbers have to go on
                        self.report_error(error)

    def _copying(self):
        """Copies, until nobody reads the output any more."""
        while not self._stop.wait(self._pause):
            try:
                self.copy()
            except Exception as error:
                self.report_error(error)

    @property
    def _pause(self):
        _, pause = the_settings()
        return pause

    def report_error(self, error):
        """The reason of a failure, without a password.

        It is written when the reason is a new one, so that a long
        outage does not fill the log.
        """
        text = str(error)
        # the password of the database is in the message of a refusal
        at = urlparse(self.uri)
        if at.password:
            text = text.replace(unquote(at.password), "...")
        reason = f"{type(error).__name__}: {text[:200]}"
        if reason != self._last_error:
            self._last_error = reason
            print(f"the audit process: {reason}", file=sys.stderr, flush=True)

    # --- the work itself --------------------------------------------------------------------------------

    def _forget_the_connection(self):
        """The connection is forgotten first, and then closed: closing a dead one fails."""
        connection, self._connection = self._connection, None
        if connection is not None:
            try:
                connection.close()
            except Exception:
                pass

    def _run(self, query, *values):
        """One query, and its rows.

        The audit account may have only a few connections at a time, so
        the connection is kept and used again. A broken one is forgotten
        and made again.
        """
        with self._connection_lock:
            try:
                if self._connection is None:
                    self._connection = a_connection(self.uri)
                cursor = self._connection.cursor()
                cursor.execute(query, values)
                return [tuple(row) for row in cursor.fetchall()] if cursor.description else []
            except Exception:
                self._forget_the_connection()
                raise

    def _state(self):
        """The state of the log: the last number, its hash, the name of the log and the moment before which nothing is deleted."""
        rows = self._run("SELECT last_number, last_hash, log, deleted_before FROM audit.state")
        return rows[0] if rows else None

    def number(self):
        """Numbers the events that have no number yet, and notices a database that came from a backup."""
        with self._note:
            known = a_reading(self.last_file)
            state = self._state()
            if known and state and self._is_another_backup(known, state):
                # the report gives the log a new name, so the numbers can come a second time
                self._run(
                    "SELECT audit.report('audit_restored', %s)",
                    json.dumps({"known": the_number(known), "found": state[0]}),
                )
                self._checked = 0
                if state[0] < the_number(known):
                    # the database went back: the copy goes back with it
                    self._copied = {"number": state[0], "log": None}
                    self._note_written()
                elif self._is_another_event(known):
                    # the event with our number is another one: nobody can
                    # say which ones are new, so everything is copied again
                    self._copied = {"number": 0, "log": None}
                    self._note_written()
            total = 0
            while True:
                done = self._run("SELECT audit.number_events(%s)", THE_PIECE)
                if not done or not done[0][0]:
                    break
                total += done[0][0]
            state = self._state()
            if state:
                a_file(self.last_file, {"number": state[0], "hash": state[1], "log": state[2]})
            return total

    def _is_another_backup(self, known, state):
        """The database came from a backup when the log's name differs, when its last number is lower than ours, or when the event with our number has another hash."""
        last_number, _, log, _ = state
        if known.get("log") != log:
            return True
        if last_number < the_number(known):
            return True
        return self._is_another_event(known)

    def _is_another_event(self, known):
        """The event with our number is another one than the one we knew."""
        rows = self._run("SELECT hash FROM audit.security_events WHERE number = %s", the_number(known))
        return bool(rows) and rows[0][0] != known.get("hash")

    def _note_written(self):
        """The note of the copy is written back, so that a line that comes again is not written twice."""
        with self._note:
            a_file(self.copied_file, self._copied)

    def copy(self):
        """Writes one line of JSON for each numbered event, in order, and notes after each line how far it got.

        If a line can't be written, it comes again.
        """
        with self._writing:
            bound, state = the_number(self._copied), self._state()
            if state and bound > state[0]:
                # the note is from a database that had gone further, and
                # last.json, which would have said so, is gone
                bound = 0
            while True:
                rows = self._run(
                    f"SELECT {THE_COLUMNS} FROM audit.security_events WHERE number > %s ORDER BY number LIMIT {THE_LINES}",
                    bound,
                )
                if not rows:
                    return bound
                for row in rows:
                    event = dict(zip(THE_NAMES, row))
                    self.write(a_line(event))
                    bound = event["number"]
                    self._copied = {"number": bound, "log": event["log"]}
                    self._note_written()

    def delete(self):
        """Deletes the events whose time is over."""
        self._run("SELECT audit.delete_due()")

    def check(self, everything=False):
        """What is missing, what has changed, and what waits for its number. Each finding is reported once.

        The hourly look starts at the last number this process has
        checked; the daily one looks at everything.
        """
        found = []
        for _, _, created_at in self._run(
            "SELECT number, id, created_at FROM audit.security_events WHERE number IS NULL ORDER BY created_at"
        ):
            age = time.time() - created_at.timestamp() if created_at else 0
            if age > THE_WAITING:
                found.append(("waiting", None))
        found.extend(self._what_is_wrong(0 if everything else self._checked))
        self._report_gaps(found)
        return found

    def _what_is_wrong(self, start):
        """The numbers that are missing and the events that have changed, from `start` on.

        The events are read in pieces by number, and each number is
        compared with the one before, so neither all the numbers nor all
        the deleted ones are held in memory.
        """
        found = []
        state = self._state()
        if not state:
            return found
        first = self._run("SELECT min(number) FROM audit.security_events")[0][0]
        if first and first > start + 1:
            # The rule deletes from the beginning only, and says up to
            # which number. The records about earlier deletions are
            # gone by then, or will be.
            if not self._is_deleted_by_rule(first - 1):
                found.append(("missing", start + 1))
            start = first - 1
        before, number = self._hash_of(start), start
        while rows := self._run(
            "SELECT e.number, e.hash, e.previous_hash, audit.hash_of(e) FROM audit.security_events e"
            f" WHERE e.number > %s ORDER BY e.number LIMIT {THE_PIECE}",
            number,
        ):
            for this_one, event_hash, previous_hash, now in rows:
                if this_one > number + 1:
                    found.append(("missing", number + 1))
                elif before is not None and previous_hash != before:
                    found.append(("changed", this_one))
                if event_hash != now and ("changed", this_one) not in found[-1:]:
                    found.append(("changed", this_one))
                before, number = event_hash, this_one
        if number < state[0]:
            found.append(("missing", number + 1))
        self._checked = number
        return found

    def _hash_of(self, number):
        """The hash of the event with this number."""
        if not number:
            return None
        rows = self._run("SELECT hash FROM audit.security_events WHERE number = %s", number)
        return rows[0][0] if rows else None

    def _is_deleted_by_rule(self, last):
        """Whether a deletion says that it went up to this number. Only the database itself can write such an event."""
        rows = self._run(
            "SELECT 1 FROM audit.security_events WHERE event_type = 'audit_events_deleted' AND event_data->>'last' = %s LIMIT 1", str(last)
        )
        return bool(rows)

    def _report_gaps(self, found):
        """Each finding once, as an event of its own, and one that waits once a day.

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
            reported.add((gap.get("what"), gap.get("number"), gap.get("day")))
        for what, number in found:
            # an event that waits has no number yet, so that is reported again on another day
            gap = {"what": what, "number": number} | ({"day": time.strftime("%Y-%m-%d", time.gmtime())} if number is None else {})
            if (what, number, gap.get("day")) in reported:
                continue
            reported.add((what, number, gap.get("day")))
            self._run("SELECT audit.report('audit_gap', %s)", json.dumps(gap))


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

    log = AuditLog(uri, folder, write)

    def end(signum, frame):
        # the process ends at once, also when a write is blocked: the
        # threads are daemons, and nothing waits for them
        log.let_go()
        os._exit(0)

    # the handler is set before anything else, so that a SIGTERM that
    # comes early still ends the process with 0
    signal.signal(signal.SIGTERM, end)
    try:
        log.start()
    except Exception as error:
        # the database may be away at the start: the threads try again
        log.report_error(error)
    log.run_forever()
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

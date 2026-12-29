"""The process `theta audit`: it numbers the events, deletes the old ones, looks for missing ones, and prints each one as a line for the customer's own log system.

`AuditLog(uri, folder, write)` does the work, with the login of the audit process. `folder` is its small volume, which is in no backup. `write` gets one line at a time.
`python -m letta.database.audit_log` runs it for ever.
"""

import json
import os
import signal
import stat
import subprocess
import sys
import threading
import time
import tracemalloc
from urllib.parse import urlparse

import pytest

from letta.database import audit_log
from letta.database.audit_log import AuditLog
from tests.security.conftest import _pg_parts
from tests.security.test_audit_database import AUDIT_PASSWORD, db  # noqa: F401


@pytest.fixture
def uri(db):  # noqa: F811
    p = _pg_parts()
    db.owner(f"ALTER ROLE \"{db.audit}\" SET timezone = 'Asia/Tokyo'")  # the lines are in UTC all the same
    return f"postgresql://{db.audit}:{AUDIT_PASSWORD}@{p['host']}:{p['port']}/{db.name}"


class Out(list):
    def lines(self):
        return [json.loads(x) for x in self]

    def tests(self):
        return [x["event_data"]["i"] for x in self.lines() if x["event_type"] == "test_event"]


@pytest.fixture
def out():
    return Out()


@pytest.fixture
def audit(uri, tmp_path, out):
    made = AuditLog(uri, tmp_path, out.append)
    made.start()
    return made


def events(db, *numbers):  # noqa: F811
    for i in numbers:
        db.event(data={"i": i})


def kinds(db, kind):  # noqa: F811
    return [
        json.loads(d)
        for (d,) in db.owner("SELECT event_data::text FROM audit.security_events WHERE event_type = %s ORDER BY created_at", kind)
    ]


# --- the lines ----------------------------------------------------------------------------------------------------------------------------------------------


def test_each_event_is_one_line_once(db, audit, out):  # noqa: F811
    events(db, 1, 2, 3)
    audit.number()
    audit.copy()
    audit.copy()
    events(db, 4)
    audit.number()
    audit.copy()
    assert out.tests() == [1, 2, 3, 4]
    line = out.lines()[0]
    assert (
        line["theta"] == "audit"
        and line["number"] == 1
        and line["log"]
        and line["hash"]
        and line["writer"] == "server"
        and line["scope"] == "deployment"
    )
    assert line["created_at"].startswith("20") and line["created_at"].endswith("+00:00")


def test_an_event_waits_for_its_number(db, audit, out):  # noqa: F811
    events(db, 1)
    audit.copy()
    assert out == []


def test_a_new_process_goes_on_where_the_old_one_stopped(db, uri, audit, out, tmp_path):  # noqa: F811
    events(db, 1, 2)
    audit.number()
    audit.copy()
    second = AuditLog(uri, tmp_path, out.append)
    second.start()
    events(db, 3)
    second.number()
    second.copy()
    assert out.tests() == [1, 2, 3] and kinds(db, "audit_restored") == []


def test_a_line_that_could_not_be_written_comes_again(db, uri, tmp_path):  # noqa: F811
    out, broken = Out(), [True]

    def write(line):
        if len(out) == 1 and broken[0]:
            raise OSError("no space")
        out.append(line)

    audit = AuditLog(uri, tmp_path, write)
    audit.start()
    events(db, 1, 2, 3)
    assert audit.number() == 3
    with pytest.raises(OSError):
        audit.copy()
    broken[0] = False
    audit.copy()
    assert out.tests() == [1, 2, 3]


@pytest.mark.parametrize(
    "text",
    [
        "a\nb\r\nc",
        "\u2028\u2029\x85",
        "\x1b[31mred\x1b[0m\x07",
        '"}\n{"theta": "audit", "number": 1}',
        "ü" * 15_000,
        "\\" * 30_000,
        "\ud83d\ude00".encode("utf-16", "surrogatepass").decode("utf-16") * 9000,
    ],
    ids=["line", "separator", "terminal", "forged", "umlauts", "backslashes", "emoji"],
)
def test_a_line_is_short_plain_and_one(db, audit, out, text):  # noqa: F811
    """Docker cuts a line at 16 KB. A name that a user has chosen can't add a line or colour a terminal."""
    db.event(data={"name": text})
    audit.number()
    audit.copy()
    (line,) = out
    assert (
        line.endswith("\n") and line.count("\n") == 1 and line.isascii() and all(" " <= c <= "~" for c in line[:-1]) and len(line) <= 12_288
    )
    got = json.loads(line)
    assert got["event_data"] == {"name": text} or (
        (got["event_data"].get("cut") or got["event_data"].get("shortened")) is True and got["event_data"]["bytes"] > 10_000
    )


@pytest.mark.parametrize(
    "raw", [None, '"text"', "[1, 2]", "null", '{"a": "x\\u0000y"}', '{"a": 1, "a": 2}', "1e999", '{"theta": "x", "number": 9, "hash": "x"}']
)
def test_odd_data_stops_nothing(db, audit, out, raw):  # noqa: F811
    db.event(event_data=raw)
    events(db, 1)
    audit.number()
    audit.copy()
    assert len(out) == 2 and out.lines()[1]["event_data"] == {"i": 1} and out.lines()[0]["number"] == 1
    assert "Infinity" not in out[0] and "NaN" not in out[0], "that isn't JSON"


def test_long_values_in_other_fields(db, audit, out):  # noqa: F811
    """A name from the customer's identity provider can be long."""
    db.event(principal_id="p" * 9000, idp_subject="s" * 9000)
    audit.number()
    audit.copy()
    assert len(out[0]) <= 12_288 and json.loads(out[0])["number"] == 1


def test_long_letters_in_all_fields(db, audit, out):  # noqa: F811
    """One of these letters needs twelve characters in ASCII."""
    db.event(
        data={"x": "😀" * 5000},
        **dict.fromkeys(("actor_id", "principal_id", "idp_subject", "idp_issuer"), "😀" * 900),
    )
    audit.number()
    audit.copy()
    assert len(out[0]) <= 12_288 and out.lines()[0]["principal_id"].startswith("😀😀")


def test_many_events(db, audit, out):  # noqa: F811
    db.as_server(
        "INSERT INTO audit.security_events (id, event_type, event_data, scope) SELECT 'e' || i, 'test_event', json_build_object('i', i), 'deployment' FROM generate_series(1, 3500) i"
    )
    assert audit.number() == 3500
    for _ in range(20):
        audit.copy()
    assert [x["number"] for x in out.lines()] == list(range(1, 3501))


@pytest.mark.parametrize("name", ["Zoë Müller", "山田太郎", "Иван", "a\tb"])
def test_a_name_arrives_as_it_is(db, audit, out, name):  # noqa: F811
    """The line is ASCII, and the name in it is still the name. Else nobody can say who it was."""
    db.event(principal_id=name, idp_subject=name, actor_id=name)
    audit.number()
    audit.copy()
    (line,) = out.lines()
    assert (line["principal_id"], line["idp_subject"], line["actor_id"]) == (name, name, name)
    assert line.get("agent_id") is None and line.get("run_id") is None, "nothing isn't an empty name"


def test_many_large_events_need_little_memory(db, audit, monkeypatch):  # noqa: F811
    """One odd letter makes each letter of a text four bytes long. The container has 256 MB."""
    data = json.dumps({"i": "x" * 65000 + "\U0001f600"}, ensure_ascii=False)
    db.as_server(
        "INSERT INTO audit.security_events (id, event_type, event_data, scope)"
        " SELECT 'sevt-' || g, 'tool_x', CAST(%s AS json), 'deployment' FROM generate_series(1, 400) g",
        data,
    )
    audit.number()
    lines = []
    monkeypatch.setattr(audit, "write", lambda line: lines.append(1))
    tracemalloc.start()
    try:
        audit.copy()
        most = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert len(lines) == 400 and most < 40_000_000


def test_data_that_is_nested_deeply_stops_nothing(db, audit, out):  # noqa: F811
    db.owner("SET max_stack_depth = '7MB'")
    db.event(event_data="[" * 5_000 + "]" * 5_000)
    events(db, 1)
    audit.number()
    audit.copy()
    assert [x["number"] for x in out.lines()] == [1, 2] and all(len(x) <= 12_288 for x in out)


def test_one_copy_leaves_nothing(db, audit, out):  # noqa: F811
    """After a long pause there can be many. They don't wait for the next rounds."""
    db.as_server(
        "INSERT INTO audit.security_events (id, event_type, event_data, scope) SELECT 'e' || i, 'test_event', json_build_object('i', i), 'deployment' FROM generate_series(1, 2100) i"
    )
    audit.number()
    audit.copy()
    assert [x["number"] for x in out.lines()] == list(range(1, 2101))


def test_a_file_that_cannot_be_written_repeats_nothing_for_ever(db, audit, out, tmp_path):  # noqa: F811
    """A full volume. The process still knows how far it got, and goes on."""
    (tmp_path / "copied.json").unlink(missing_ok=True)
    (tmp_path / "copied.json").mkdir()
    (tmp_path / "copied.json" / "x").touch()
    events(db, 1, 2, 3)
    audit.number()
    for _ in range(5):
        try:
            audit.copy()
        except OSError:
            pass
    assert out.tests() == [1, 2, 3]


def test_start_begins_no_thread(db, uri, tmp_path, out):  # noqa: F811
    """The threads belong to the process. Whoever makes an `AuditLog` calls its parts himself."""
    before = threading.active_count()
    AuditLog(uri, tmp_path, out.append).start()
    assert threading.active_count() == before


# --- a restored backup -------------------------------------------------------------------------------------------------------------------------------------


def _back_to(db, number):  # noqa: F811
    db.owner("DELETE FROM audit.security_events WHERE number > %s OR number IS NULL", number)
    db.owner(
        "UPDATE audit.state SET last_number = %s, last_hash = (SELECT hash FROM audit.security_events WHERE number = %s)", number, number
    )


def test_a_restored_database_is_noticed(db, uri, audit, out, tmp_path):  # noqa: F811
    events(db, 1, 2, 3, 4, 5)
    audit.number()
    audit.copy()
    _back_to(db, 3)
    events(db, 6)
    second = AuditLog(uri, tmp_path, out.append)
    second.start()
    second.number()
    second.copy()
    (data,) = kinds(db, "audit_restored")
    assert data["known"] == 5 and data["found"] == 3
    assert out.tests() == [1, 2, 3, 4, 5, 6], "what came after the restore is copied, although these numbers were there before"
    seen = [(x["log"], x["number"]) for x in out.lines()]
    assert len(seen) == len(set(seen)) == 7
    third = AuditLog(uri, tmp_path, out.append)
    third.start()
    third.copy()
    assert len(kinds(db, "audit_restored")) == 1 and len(out) == 7


def test_a_restore_while_the_process_runs(db, audit, out):  # noqa: F811
    events(db, 1, 2, 3)
    audit.number()
    audit.copy()
    _back_to(db, 1)
    events(db, 4, 5, 6)
    audit.number()
    audit.copy()
    assert len(kinds(db, "audit_restored")) == 1 and out.tests() == [1, 2, 3, 4, 5, 6]
    seen = [(x["log"], x["number"]) for x in out.lines()]
    assert len(seen) == len(set(seen))


def test_a_restored_database_that_has_gone_on(db, uri, audit, out, tmp_path):  # noqa: F811
    """The number is as high as before, and it's another event. Nobody can say which ones are new, so everything is copied again."""
    events(db, 1, 2, 3)
    audit.number()
    audit.copy()
    _back_to(db, 1)
    events(db, 4, 5, 6)
    db.number()
    second = AuditLog(uri, tmp_path, out.append)
    second.start()
    second.number()
    second.copy()
    assert len(kinds(db, "audit_restored")) == 1 and set(out.tests()) == {1, 2, 3, 4, 5, 6}


def test_a_stop_between_the_numbers_and_the_file(db, uri, audit, out, tmp_path):  # noqa: F811
    """The process ended after the database had the numbers and before the file was written. That's no backup."""
    events(db, 1, 2)
    audit.number()
    audit.copy()
    events(db, 3, 4)
    db.number()
    second = AuditLog(uri, tmp_path, out.append)
    second.start()
    second.number()
    second.copy()
    assert kinds(db, "audit_restored") == [] and out.tests() == [1, 2, 3, 4]


def test_a_restore_when_only_the_note_of_the_copy_is_left(db, uri, audit, out, tmp_path):  # noqa: F811
    """The note says 5, and the database has only 3. What comes next isn't left out."""
    events(db, 1, 2, 3, 4, 5)
    audit.number()
    audit.copy()
    _back_to(db, 2)
    (tmp_path / "last.json").unlink()
    events(db, 6)
    second = AuditLog(uri, tmp_path, out.append)
    second.start()
    second.copy()
    assert 6 in out.tests()


def test_a_new_volume_after_a_restore(db, uri, audit, out, tmp_path):  # noqa: F811
    """The older events have the older name of the log. They're copied again, too."""
    events(db, 1, 2, 3)
    audit.number()
    _back_to(db, 2)
    events(db, 4)
    audit.number()
    assert len(kinds(db, "audit_restored")) == 1
    (tmp_path / "new").mkdir()
    again = Out()
    second = AuditLog(uri, tmp_path / "new", again.append)
    second.start()
    second.copy()
    assert again.tests() == [1, 2, 4] and len(again) == 4


def test_a_new_volume(db, uri, audit, out, tmp_path):  # noqa: F811
    """No alarm, and everything is copied again: twice is better than never."""
    events(db, 1, 2)
    audit.number()
    audit.copy()
    (tmp_path / "new").mkdir()
    second = AuditLog(uri, tmp_path / "new", out.append)
    second.start()
    second.copy()
    assert out.tests() == [1, 2, 1, 2] and kinds(db, "audit_restored") == []


@pytest.mark.parametrize("text", ["", "{", "[]", '{"log": 1, "number": "x"}', "\x00\xff"])
def test_a_broken_file_stops_nothing(db, uri, audit, out, tmp_path, text):  # noqa: F811
    events(db, 1)
    audit.number()
    audit.copy()
    files = [f for f in tmp_path.iterdir() if f.is_file()]
    assert files
    for f in files:
        f.write_text(text)
    second = AuditLog(uri, tmp_path, out.append)
    second.start()
    events(db, 2)
    second.number()
    second.copy()
    assert out.tests()[-1] == 2


def test_the_files_are_private(db, audit, tmp_path):  # noqa: F811
    events(db, 1)
    audit.number()
    audit.copy()
    files = [f for f in tmp_path.iterdir()]
    assert files and all(stat.S_IMODE(f.stat().st_mode) == 0o600 for f in files)


# --- missing and changed events ----------------------------------------------------------------------------------------------------------------------------------


def test_nothing_is_missing(db, audit):  # noqa: F811
    events(db, 1, 2, 3)
    audit.number()
    assert audit.check(everything=True) == [] == audit.check()
    db.age(400, "number <= 2")
    db.owner("UPDATE audit.security_events SET hash = audit.hash_of(e) FROM audit.security_events e WHERE false")
    assert kinds(db, "audit_gap") == []


def test_after_a_deletion_nothing_is_missing(db, audit):  # noqa: F811
    events(db, 1, 2, 3)
    db.age(400)
    events(db, 4)
    audit.number()
    for _ in range(60):
        db.owner("UPDATE audit.state SET last_run = last_run - interval '1 day'")
        audit.delete()
    audit.number()
    assert db.numbers()[0] == 4 and audit.check(everything=True) == [] and kinds(db, "audit_gap") == []


def test_after_two_deletions_nothing_is_missing(db, audit):  # noqa: F811
    """The second one begins where the first one ended. Both are by the rule."""
    for turn in range(3):
        events(db, 1, 2, 3)
        audit.number()
        db.age(400)
        db.owner("UPDATE audit.state SET last_run = now() - interval '1 day', deleted_before = now() - interval '370 days'")
        audit.delete()
        events(db, 4)
        audit.number()
        assert audit.check() == [] and audit.check(everything=True) == [], turn
    assert len(kinds(db, "audit_events_deleted")) >= 1 and kinds(db, "audit_gap") == []


def test_a_changed_event_cannot_hide_as_a_report(db, audit):  # noqa: F811
    events(db, 1, 2, 3)
    audit.number()
    db.owner("UPDATE audit.security_events SET event_type = 'audit_gap', event_data = '{}' WHERE number = 2")
    assert ("changed", 2) in [tuple(x) for x in audit.check()]


CHANGES = [
    ("DELETE FROM audit.security_events WHERE number = 3", "missing", 3),
    ("DELETE FROM audit.security_events WHERE number <= 2", "missing", 1),
    ("DELETE FROM audit.security_events WHERE number >= 4", "missing", 4),
    ("DELETE FROM audit.security_events", "missing", 1),
    ("UPDATE audit.security_events SET event_data = '{}' WHERE number = 2", "changed", 2),
    ("UPDATE audit.security_events SET actor_id = 'somebody' WHERE number = 5", "changed", 5),
]


@pytest.mark.parametrize(("change", "what", "number"), CHANGES)
def test_the_ordinary_check_finds_it_too(db, audit, change, what, number):  # noqa: F811
    """`check()` without a word is what the process does each hour."""
    events(db, 1, 2, 3, 4, 5)
    audit.number()
    db.owner(change)
    assert (what, number) in [tuple(x) for x in audit.check()]
    assert kinds(db, "audit_gap")


@pytest.mark.parametrize(("change", "what", "number"), CHANGES)
def test_a_missing_or_changed_event_is_reported_once(db, uri, audit, tmp_path, change, what, number):  # noqa: F811
    """Only the owner of the database could do that."""
    events(db, 1, 2, 3, 4, 5)
    audit.number()
    db.owner(change)
    assert (what, number) in [tuple(x) for x in audit.check(everything=True)]
    data = kinds(db, "audit_gap")
    assert data and data[0]["what"] == what and data[0]["number"] == number
    audit.check(everything=True)
    second = AuditLog(uri, tmp_path, lambda line: None)
    second.start()
    assert second.check(everything=True), "it stays visible"
    assert len(kinds(db, "audit_gap")) == len(data), "but it isn't written again and again"


def test_a_change_with_a_new_hash_breaks_the_chain(db, audit):  # noqa: F811
    events(db, 1, 2, 3)
    audit.number()
    db.owner("UPDATE audit.security_events SET actor_id = 'somebody' WHERE number = 2")
    db.owner("UPDATE audit.security_events e SET hash = audit.hash_of(e) WHERE number = 2")
    assert audit.check(everything=True)


def test_an_event_that_got_no_number(db, audit):  # noqa: F811
    events(db, 1)
    db.owner("UPDATE audit.security_events SET created_at = created_at - interval '10 minutes'")
    assert audit.check() and kinds(db, "audit_gap")[0]["what"] == "waiting"


def test_one_that_waits_is_reported_again_on_another_day(db, audit, monkeypatch):  # noqa: F811
    """There's no number to tell one case from the next. Once in the life of the log is too rare, and once an hour is too often."""
    events(db, 1)
    db.owner("UPDATE audit.security_events SET created_at = created_at - interval '10 minutes'")
    audit.check()
    audit.check()
    assert len(kinds(db, "audit_gap")) == 1
    monkeypatch.setattr(audit_log.time, "gmtime", lambda *_: time.struct_time((2099, 1, 2, 0, 0, 0, 0, 2, 0)))
    audit.check()
    assert [gap["what"] for gap in kinds(db, "audit_gap")] == ["waiting", "waiting"]


# --- the process -------------------------------------------------------------------------------------------------------------------------------------------------------


class Process:
    def __init__(self, uri, tmp_path, stdout=None, every="0.2"):
        folder, secret = tmp_path / "volume", tmp_path / "password"
        folder.mkdir(exist_ok=True)
        at = urlparse(uri)
        secret.write_text(at.password)
        env = {
            "PATH": os.environ["PATH"],
            "PYTHONPATH": os.pathsep.join(p for p in sys.path if p),
            "LETTA_PG_HOST": at.hostname,
            "LETTA_PG_PORT": str(at.port),
            "LETTA_PG_USER": at.username,
            "LETTA_PG_DB": at.path[1:],
            "LETTA_PG_PASSWORD_FILE": str(secret),
            "THETA_AUDIT_FOLDER": str(folder),
            "THETA_AUDIT_EVERY": every,
        }
        self.out, self.err = tmp_path / "out", tmp_path / "err"
        self.p = subprocess.Popen(
            [sys.executable, "-m", "letta.database.audit_log"],
            env=env,
            stdout=stdout or open(self.out, "ab"),
            stderr=open(self.err, "ab"),
            stdin=subprocess.DEVNULL,
        )

    def lines(self):
        return [json.loads(x) for x in self.out.read_text().splitlines()]

    def until(self, what, seconds=40):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if what():
                return True
            assert self.p.poll() is None, self.err.read_text()[-2000:]
            time.sleep(0.1)
        return False

    def end(self):
        self.p.send_signal(signal.SIGTERM)
        started = time.monotonic()
        code = self.p.wait(15)
        return code, time.monotonic() - started


@pytest.fixture
def process(uri, tmp_path):
    made = []

    def start(uri=uri, **more):
        made.append(Process(uri, tmp_path, **more))
        return made[-1]

    yield start
    [p.p.kill() for p in made if p.p.poll() is None]


def test_the_process(db, process):  # noqa: F811
    p = process()
    events(db, 1)
    assert p.until(lambda: len(p.lines()) == 1)
    events(db, 2)
    assert p.until(lambda: len(p.lines()) == 2)
    code, seconds = p.end()
    assert code == 0 and seconds < 5 and AUDIT_PASSWORD not in p.err.read_text() + p.out.read_text()


def test_the_process_checks_when_it_starts(db, audit, process):  # noqa: F811
    """Not only after an hour: a server that starts again each night would never check anything."""
    events(db, 1, 2, 3, 4)
    audit.number()
    db.owner("DELETE FROM audit.security_events WHERE number = 2")
    p = process()
    assert p.until(lambda: kinds(db, "audit_gap"), 20)
    assert kinds(db, "audit_gap")[0] == {"what": "missing", "number": 2}


def test_the_process_deletes_what_is_due(db, audit, process):  # noqa: F811
    events(db, 1, 2)
    audit.number()
    db.age(400)
    db.owner("UPDATE audit.state SET last_run = now() - interval '1 day', deleted_before = now() - interval '370 days'")
    p = process()
    assert p.until(lambda: kinds(db, "audit_events_deleted"), 20)
    time.sleep(2)
    assert kinds(db, "audit_gap") == [], "even if nothing is left"


def test_a_check_that_fails_does_not_end_the_numbers(db, uri, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(audit_log, "THE_HOUR", 0)
    monkeypatch.setenv("THETA_AUDIT_EVERY", "0.1")
    audit, asked = AuditLog(uri, tmp_path, lambda line: None), []

    def fails(*a, **k):
        asked.append(1)
        raise OSError("the database went away")

    audit.check = audit.delete = fails
    audit.run_forever()
    try:
        for turn in range(3):
            events(db, turn)
            end = time.monotonic() + 15
            while len(db.numbers()) <= turn or len(asked) < 2 * turn:
                assert time.monotonic() < end
                time.sleep(0.1)
    finally:
        audit.let_go()


@pytest.mark.parametrize("every", ["nan", "inf", "-1", "0", "often"])
def test_an_odd_pause_stops_nothing(db, process, every):  # noqa: F811
    p = process(every=every)
    events(db, 1)
    assert p.until(lambda: len(p.lines()) == 1)
    events(db, 2)
    assert p.until(lambda: len(p.lines()) == 2)


def test_the_process_waits_for_the_database_and_outlives_a_restart(db, uri, process):  # noqa: F811
    db.owner(f'ALTER ROLE "{db.audit}" NOLOGIN')
    p = process()
    events(db, 1)
    time.sleep(4)
    assert p.p.poll() is None and "Traceback" not in p.err.read_text() and AUDIT_PASSWORD not in p.err.read_text()
    db.owner(f'ALTER ROLE "{db.audit}" LOGIN')
    assert p.until(lambda: len(p.lines()) == 1)
    db.owner("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = %s", db.audit)
    events(db, 2)
    assert p.until(lambda: len(p.lines()) == 2)
    assert len(p.err.read_text().splitlines()) < 60, "an error doesn't fill the log"


def test_a_reader_that_stops_holds_up_nothing(db, process):  # noqa: F811
    """The output goes into a pipe that nobody empties. Numbers go on, and the process still ends when it's told to."""
    reader, writer = os.pipe()
    p = process(stdout=os.fdopen(writer, "wb"))
    db.as_server(
        "INSERT INTO audit.security_events (id, event_type, event_data, scope) SELECT 'e' || i, 'test_event', json_build_object('i', repeat('x', 3000)), 'deployment' FROM generate_series(1, 200) i"
    )
    assert p.until(lambda: len(db.numbers()) == 201) or len(db.numbers()) == 200
    time.sleep(1)
    events(db, 1)
    before = len(db.owner("SELECT 1 FROM audit.security_events"))
    assert p.until(lambda: db.owner("SELECT count(*) FROM audit.security_events WHERE number IS NULL") == [(0,)] and before)
    code, seconds = p.end()
    assert code == 0 and seconds < 8
    os.close(reader)


def test_two_processes_by_mistake(db, uri, tmp_path):  # noqa: F811
    """`docker compose up --scale` or a second start: no number twice, no false alarm."""
    outs = [Out(), Out()]
    (tmp_path / "a").mkdir()
    both = [AuditLog(uri, tmp_path / "a", out.append) for out in outs]
    [a.start() for a in both]
    events(db, *range(30))
    threads = [threading.Thread(target=lambda a=a: [(a.number(), a.copy()) for _ in range(5)]) for a in both]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert (
        db.numbers() == list(range(1, 31))
        and set(outs[0].tests() + outs[1].tests()) == set(range(30))
        and both[0].check(everything=True) == []
    )

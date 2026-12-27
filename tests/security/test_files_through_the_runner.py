"""With THETA_TOOLS_SOCKET an uploaded file isn't opened on the server any more: it goes to the container for tools, and its text comes back."""

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from letta.services.file_processor.parser import read_one_file
from letta.services.file_processor.parser.markitdown_parser import MarkitdownFileParser
from letta.settings import settings, tool_settings
from tests.security.test_markitdown_limits import _A_WORD_FILE, _a_pdf, _a_word_file

sys.path.insert(0, str(Path(__file__).parents[1] / "runner"))
from test_runner_client import BUSY, ENDED, REFUSED, REQUEST, TIME, a_file, an_answer

READ = 2


def _as_the_reader(line, content):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)
        (path / f"file{line['ending']}").write_bytes(content)
        env = {"PATH": os.defpath, "HOME": folder, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}
        command = [
            sys.executable,
            "-P",
            read_one_file.__file__,
            f"file{line['ending']}",
            "text",
            str(line["megabytes"]),
            str(line["seconds"]),
        ]
        ran = subprocess.run(command, cwd=folder, env=env, capture_output=True)
        text = (path / "text").read_bytes() if (path / "text").exists() else None
        return an_answer(ENDED, ran.returncode, b"", ran.stderr[:1000], a_file("text", text) if text is not None else b"")


class StandIn:
    def __init__(self, path):
        self.path, self.asked, self.answer, self.now, self.most = path, [], None, 0, 0

    async def one(self, reader, writer):
        self.now += 1
        self.most = max(self.most, self.now)
        try:
            head = REQUEST.unpack(await reader.readexactly(REQUEST.size))
            line, content = (await reader.readexactly(head[-1])).split(b"\n", 1)
            self.asked.append((head[1], head[2], json.loads(line), len(content)))
            answer = self.answer or (lambda: asyncio.to_thread(_as_the_reader, json.loads(line), content))
            writer.write(answer if isinstance(answer, bytes) else await answer())
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            self.now -= 1
            writer.close()


@pytest.fixture
def read(monkeypatch):
    """`read(content, type, answer)`: the text, and what the stand-in was asked"""
    folder = tempfile.mkdtemp(dir="/tmp")
    stand_in = StandIn(f"{folder}/s")
    monkeypatch.setattr(tool_settings, "tools_socket", stand_in.path)

    async def whole(files, answer):
        stand_in.answer = answer
        server = await asyncio.start_unix_server(stand_in.one, stand_in.path, limit=1 << 26)
        try:
            return await asyncio.gather(*(MarkitdownFileParser().extract_text(content, type_) for content, type_ in files))
        finally:
            server.close()

    def one(content, type_="application/pdf", answer=None, times=1):
        got = asyncio.run(asyncio.wait_for(whole([(content, type_)] * times, answer), 90))
        return got[0].pages[0].markdown

    one.stand_in = stand_in
    return one


def test_a_file_is_read_over_there(read, monkeypatch):
    monkeypatch.setattr(settings, "file_parser_seconds", 41)
    monkeypatch.setattr(settings, "file_parser_memory_mb", 1500)
    word = _a_word_file("grüße from a file", 3)
    assert read(word, _A_WORD_FILE).count("grüße from a file") == 3
    assert "page 1 line 9 of" in read(_a_pdf(2, 10))
    (kind, milliseconds, line, size), (_, _, other, _) = read.stand_in.asked
    assert (kind, line, size) == (READ, {"ending": ".docx", "megabytes": 1500, "seconds": 41}, len(word)) and other["ending"] == ".pdf"
    assert 41_000 <= milliseconds <= 50_000, "the program has its own limit, and the clock of the runner may come a little later"


def test_the_server_starts_no_process(read, monkeypatch):
    def never(*_, **__):
        raise AssertionError("the file was opened on the server")

    monkeypatch.setattr(subprocess, "Popen", never)
    assert read(b"x", answer=an_answer(files=a_file("text", b"over there"))) == "over there"


def test_a_plain_text_needs_nobody(read):
    assert read(b"just text", "text/plain") == "just text" and read.stand_in.asked == []


@pytest.mark.parametrize(
    "answer,says",
    [
        (an_answer(ENDED, 3, files=a_file("text", b"TextLimit: too large")), r"couldn't be read \(TextLimit: too large\)"),
        (an_answer(ENDED, -9), "couldn't be read .*too much memory"),
        (an_answer(ENDED, 1, err=b"SECRET of the file"), "couldn't be read"),
        (an_answer(TIME, -9), "took longer than 5 seconds"),
        (an_answer(ENDED, 0), "couldn't be read"),
        (an_answer(REFUSED), "couldn't be read|refused"),
        (b"", "theta-tools"),
    ],
    ids=["a reason", "ended", "a fault", "time", "no text", "refused", "gone"],
)
def test_when_it_does_not_work(read, monkeypatch, caplog, answer, says):
    """The sentences are the same as today. What the file says stands in none of them."""
    monkeypatch.setattr(settings, "file_parser_seconds", 5)

    async def as_it_is():
        return answer

    with pytest.raises(Exception, match=says) as error:
        read(b"x", answer=as_it_is)
    assert "SECRET" not in str(error.value) + caplog.text


def test_a_long_reason_is_cut(read):
    with pytest.raises(ValueError) as error:
        read(b"x", answer=an_answer(ENDED, 3, files=a_file("text", b"e" * 5000)))
    assert len(str(error.value)) < 300


def test_the_server_takes_no_more_letters_than_that(read, monkeypatch):
    monkeypatch.setattr(read_one_file, "THE_MOST_LETTERS", 5)
    assert read(b"x", answer=an_answer(files=a_file("text", b"0123456789"))) == "01234"


def test_letters_are_counted_and_not_bytes(read, monkeypatch):
    monkeypatch.setattr(read_one_file, "THE_MOST_LETTERS", 5)
    assert read(b"x", answer=an_answer(files=a_file("text", "äöüß€日本".encode()))) == "äöüß€"


def test_two_at_a_time(read):
    """As today. A file may cost two gigabytes, and tools need places, too."""

    async def slowly():
        await asyncio.sleep(0.15)
        return an_answer(files=a_file("text", b"done"))

    assert read(b"x", answer=slowly, times=6) == "done"
    assert read.stand_in.most == 2 and len(read.stand_in.asked) == 6


def test_no_place_for_a_while(read):
    """Tools have taken all places. A file can wait longer than a tool."""
    answers = [an_answer(BUSY)] * 5 + [an_answer(files=a_file("text", b"at last"))]

    async def next_one():
        return answers.pop(0)

    assert read(b"x", answer=next_one) == "at last"


def test_a_large_file(read):
    """Fifty megabytes can be uploaded, and that's more than a tool may ask with."""
    started = time.monotonic()
    assert read(b"x" * (50 << 20), answer=an_answer(files=a_file("text", b"large"))) == "large"
    assert read.stand_in.asked[0][3] == 50 << 20 and time.monotonic() - started < 20


def test_a_reason_can_not_write_into_the_log(read):
    with pytest.raises(ValueError) as error:
        read(b"x", answer=an_answer(ENDED, 3, files=a_file("text", b"Bad\n2026-01-01 ERROR forged\x1b[2J")))
    assert "Bad" in str(error.value) and "\n" not in str(error.value) and "\x1b" not in str(error.value)


def test_a_text_after_a_bad_end_does_not_count(read):
    with pytest.raises(ValueError, match="couldn't be read"):
        read(b"x", answer=an_answer(ENDED, -9, files=a_file("text", b"half of it")))

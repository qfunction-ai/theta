"""The server's side of the connection to the runner. A false runner answers here, so these tests need no Linux and no root."""

import asyncio
import json
import re
import struct
import time
from pathlib import Path

import pytest

from letta.services.tool_sandbox.runner_client import ToolsAnswer, ToolsRunner, ToolsRunnerAway, ToolsRunnerBusy, ToolsRunnerError

REQUEST, ANSWER, FILE = struct.Struct(">4sBIIIII"), struct.Struct(">4sBiIII"), struct.Struct(">BHI")
ENDED, TIME, TOO_MUCH, BUSY, REFUSED = range(1, 6)


def an_answer(why=ENDED, code=0, out=b"", err=b"", files=b"", magic=b"THR1"):
    return ANSWER.pack(magic, why, code, len(out), len(err), len(files)) + out + err + files


def a_file(path, content=None, size=None):
    path = path if isinstance(path, bytes) else path.encode()
    return FILE.pack(content is not None, len(path), len(content) if size is None else size) + path + (content or b"")


class FalseRunner:
    """`answers` are given out one after the other: bytes, or what to do with the connection."""

    def __init__(self, path):
        self.path, self.answers, self.requests, self.open, self.left = str(path), [], [], 0, asyncio.Event()

    async def __aenter__(self):
        self._server = await asyncio.start_unix_server(self._one, self.path)
        return self

    async def __aexit__(self, *a):
        self._server.close()

    async def _one(self, reader, writer):
        self.open += 1
        try:
            head = REQUEST.unpack(await reader.readexactly(REQUEST.size))
            self.requests.append((*head[:-1], json.loads(await reader.readexactly(head[-1]))))
            answer = self.answers.pop(0) if self.answers else an_answer()
            if callable(answer):
                await answer(reader, writer)
            else:
                writer.write(answer)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            self.open -= 1
            writer.close()


def run(body):
    """`body(false runner, client)`"""
    import tempfile

    async def whole():
        with tempfile.TemporaryDirectory(dir="/tmp") as folder:
            async with FalseRunner(f"{folder}/s") as false:
                return await asyncio.wait_for(body(false, ToolsRunner(false.path)), 30)

    return asyncio.run(whole())


ASK = {"seconds": 5, "most_output": 1000, "most_errors": 500, "most_files": 2000}


def test_a_request_and_its_answer():
    async def body(false, client):
        false.answers = [an_answer(code=-3, out=b"out", err=b"\xff", files=a_file("a/ü", b"x") + a_file("b", size=9999))]
        answer = await client.run({"script": "print(1)", "env": {"A": "ü"}}, **ASK)
        assert answer == ToolsAnswer(how="ended", code=-3, output=b"out", errors=b"\xff", files={"a/ü": b"x"}, left_out={"b": 9999})
        assert false.requests == [(b"THR1", 1, 5000, 1000, 500, 2000, {"script": "print(1)", "env": {"A": "ü"}})]

    run(body)


@pytest.mark.parametrize("why,how", [(ENDED, "ended"), (TIME, "time"), (TOO_MUCH, "too much output")])
def test_how_it_ended(why, how):
    async def body(false, client):
        false.answers = [an_answer(why)]
        assert (await client.run({}, **ASK)).how == how

    run(body)


def test_a_large_answer_comes_in_pieces():
    async def body(false, client):
        whole = an_answer(out=b"o" * 900_000, err=b"e" * 300_000, files=a_file("f", b"f" * 3_000_000))

        async def slowly(reader, writer):
            for i in range(0, len(whole), 333_333):
                writer.write(whole[i : i + 333_333])
                await writer.drain()
                await asyncio.sleep(0.005)

        false.answers = [slowly]
        answer = await client.run({}, seconds=5, most_output=1_000_000, most_errors=1_000_000, most_files=4_000_000)
        assert (len(answer.output), len(answer.errors), len(answer.files["f"])) == (900_000, 300_000, 3_000_000)

    run(body)


# --- when the runner isn't there, or has no place ------------------------------------------------------------------------------


def test_no_runner_at_all(tmp_path):
    with pytest.raises(ToolsRunnerAway) as e:
        asyncio.run(ToolsRunner(str(tmp_path / "nothing")).run({}, **ASK))
    assert "theta-tools" in str(e.value), "it has to say which container is missing"


def test_a_runner_that_ends_in_the_middle():
    async def body(false, client):
        async def gone(reader, writer):
            writer.write(an_answer(out=b"x" * 100)[:50])
            await writer.drain()

        for answer in (b"", gone):
            false.answers = [answer]
            with pytest.raises(ToolsRunnerAway):
                await client.run({}, **ASK)
        assert len(false.requests) == 2, "a tool is never started a second time: it may have done something"

    run(body)


def test_busy_waits_for_a_place():
    async def body(false, client):
        false.answers = [an_answer(BUSY)] * 3 + [an_answer(out=b"now")]
        assert (await client.run({}, **ASK)).output == b"now" and len(false.requests) == 4

    run(body)


def test_busy_for_too_long():
    async def body(false, client):
        false.answers = [an_answer(BUSY)] * 1000
        started = time.monotonic()
        with pytest.raises(ToolsRunnerBusy):
            await client.run({}, **ASK, patience=0.5)
        assert 0.4 < time.monotonic() - started < 2 and 2 < len(false.requests) < 60, "not without a pause between the tries"

    run(body)


def test_refused_is_a_fault_of_ours():
    async def body(false, client):
        false.answers = [an_answer(REFUSED)]
        with pytest.raises(ToolsRunnerError):
            await client.run({}, **ASK)

    run(body)


# --- it ends in every case ----------------------------------------------------------------------------------------------------


def test_a_runner_that_never_answers():
    """It has its own clock. If that fails, the call still ends, a few seconds later."""

    async def body(false, client):
        async def never(reader, writer):
            await reader.read()

        false.answers = [never]
        started = time.monotonic()
        with pytest.raises(ToolsRunnerAway):
            await client.run({}, **{**ASK, "seconds": 0.5}, margin=0.5)
        assert 0.9 < time.monotonic() - started < 3
        await asyncio.sleep(0.05)
        assert false.open == 0, "the connection has to be closed, because that ends the tool"

    run(body)


def test_a_cancelled_call_closes_the_connection():
    async def body(false, client):
        ended = asyncio.Event()

        async def waits(reader, writer):
            await reader.read()
            ended.set()

        false.answers = [waits]
        call = asyncio.create_task(client.run({}, **ASK))
        while not false.requests:
            await asyncio.sleep(0.01)
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call
        await asyncio.wait_for(ended.wait(), 1)

    run(body)


def test_many_at_once_do_not_mix():
    async def body(false, client):
        async def echo(reader, writer):
            writer.write(an_answer(out=str(false.requests[-1][-1]["n"]).encode()))

        false.answers = [echo] * 50
        answers = await asyncio.gather(*(client.run({"n": i}, **ASK) for i in range(50)))
        assert [a.output for a in answers] == [str(i).encode() for i in range(50)]

    run(body)


# --- it doesn't believe everything: a tool could have taken over the other side -------------------------------------------------


@pytest.mark.parametrize(
    "answer",
    [
        an_answer(magic=b"HTTP"),
        an_answer(why=0),
        an_answer(why=99),
        an_answer(out=b"x" * 1001),
        an_answer(err=b"x" * 501),
        ANSWER.pack(b"THR1", ENDED, 0, 2**32 - 1, 0, 0),
        ANSWER.pack(b"THR1", ENDED, 0, 0, 0, 2**32 - 1),
        an_answer(files=a_file("a", b"x")[:-1]),
        an_answer(files=a_file("a", b"x", size=5)),
        an_answer(files=b"\x01"),
        an_answer(files=b"".join(a_file(str(i), b"") for i in range(1001))),
        an_answer(out=b"x") + b"more",
    ],
    ids=lambda a: repr(a[:24]),
)
def test_an_answer_that_is_wrong(answer):
    async def body(false, client):
        false.answers = [answer]
        with pytest.raises((ToolsRunnerError, ToolsRunnerAway)):
            await client.run({}, seconds=5, most_output=1000, most_errors=500, most_files=100_000)

    run(body)


@pytest.mark.parametrize(
    "path",
    ["../x", "/etc/x", "a/../../x", "", ".", "a//b", "a/./b", "a/", b"\xff", "a\x00b", "a\nb", "\u202ex", "a" * 5000, ".staging/x"],
    ids=repr,
)
def test_a_name_that_leaves_the_folder_is_dropped(path):
    """The others still come."""

    async def body(false, client):
        false.answers = [an_answer(files=a_file(path, b"x") + a_file("good", b"y"))]
        assert (await client.run({}, **{**ASK, "most_files": 100_000})).files == {"good": b"y"}

    run(body)


def test_the_same_name_twice():
    async def body(false, client):
        false.answers = [an_answer(files=a_file("a", b"1") + a_file("a", b"2"))]
        with pytest.raises(ToolsRunnerError):
            await client.run({}, **ASK)

    run(body)


def test_no_text_of_a_tool_stands_in_an_error():
    async def body(false, client):
        false.answers = [an_answer(why=99, out=b"SECRET-OUT")]
        with pytest.raises(ToolsRunnerError) as e:
            await client.run({"script": "SECRET-IN"}, **ASK)
        assert "SECRET" not in str(e.value) and "SECRET" not in repr(e.value.__cause__)

    run(body)


@pytest.mark.parametrize("wrong", [{"seconds": 0}, {"seconds": 3601}, {"most_output": 2**27}, {"most_files": -1}], ids=str)
def test_wrong_limits_never_leave_the_server(wrong):
    async def body(false, client):
        with pytest.raises(ValueError):
            await client.run({}, **{**ASK, **wrong})
        assert false.requests == []

    run(body)


def test_a_request_that_is_too_large():
    async def body(false, client):
        with pytest.raises(ValueError):
            await client.run({"script": "x" * (17 << 20)}, **ASK)
        assert false.requests == []

    run(body)


# --- the limits are bytes of content, and the time is one time for the whole call -----------------------------------------------


def test_as_many_bytes_as_allowed_and_no_more():
    """The limit counts what's in the files. Their names come on top, so an answer with exactly as much as allowed is a good one."""

    async def body(false, client):
        false.answers = [an_answer(files=a_file("a-name-with-some-length", b"x" * 60) + a_file("b", b"y" * 40))]
        answer = await client.run({}, **{**ASK, "most_files": 100})
        assert {k: len(v) for k, v in answer.files.items()} == {"a-name-with-some-length": 60, "b": 40}
        false.answers = [an_answer(files=a_file("a", b"x" * 60) + a_file("b", b"y" * 41))]
        with pytest.raises(ToolsRunnerError):
            await client.run({}, **{**ASK, "most_files": 100})

    run(body)


def test_more_files_than_bytes():
    """The number of files has a limit of its own: a thousand."""

    async def body(false, client):
        false.answers = [
            an_answer(files=b"".join(a_file(f"f{i}", b"") for i in range(900)) + b"".join(a_file(f"l{i}", size=7) for i in range(100)))
        ]
        answer = await client.run({}, **{**ASK, "most_files": 10})
        assert len(answer.files) == 900 and len(answer.left_out) == 100

    run(body)


def test_a_file_that_begins_with_a_dot():
    async def body(false, client):
        false.answers = [an_answer(files=a_file(".settings", b"1") + a_file("a/.b", b"2"))]
        assert (await client.run({}, **ASK)).files == {".settings": b"1", "a/.b": b"2"}

    run(body)


def test_drop_by_drop_is_no_way_around_the_time():
    """Each piece comes in time, but the whole answer doesn't."""

    async def body(false, client):
        async def drops(reader, writer):
            for byte in an_answer(out=b"o" * 900):
                writer.write(bytes([byte]))
                await writer.drain()
                await asyncio.sleep(0.05)

        async def head_then_nothing(reader, writer):
            await asyncio.sleep(0.8)
            writer.write(an_answer(out=b"o" * 900)[: ANSWER.size])
            await writer.drain()
            await reader.read()

        for answer in (drops, head_then_nothing):
            false.answers = [answer]
            started = time.monotonic()
            with pytest.raises(ToolsRunnerAway):
                await client.run({}, **{**ASK, "seconds": 0.5}, margin=0.5)
            assert time.monotonic() - started < 1.4

    run(body)


def test_a_runner_that_does_not_read():
    """Sending counts for the time, too."""

    async def body(false, client):
        async def nobody_reads(reader, writer):
            await asyncio.sleep(30)

        server = await asyncio.start_unix_server(nobody_reads, false.path + "2", limit=1)
        started = time.monotonic()
        with pytest.raises(ToolsRunnerAway):
            await ToolsRunner(false.path + "2").run({"script": "x" * (8 << 20)}, **{**ASK, "seconds": 0.5}, margin=0.5)
        assert time.monotonic() - started < 2
        server.close()

    run(body)


def test_a_busy_runner_is_not_asked_all_the_time():
    """Each try sends the whole request again. The pause grows, and the patience is one time for all of it."""

    async def body(false, client):
        async def busy_after_a_while(reader, writer):
            await asyncio.sleep(0.2)
            writer.write(an_answer(BUSY))

        false.answers = [busy_after_a_while] * 1000
        started = time.monotonic()
        with pytest.raises(ToolsRunnerBusy):
            await client.run({}, **ASK, patience=3)
        assert 2 < time.monotonic() - started < 4.5 and 3 <= len(false.requests) <= 9

    run(body)


@pytest.mark.parametrize("name", ["most_output", "most_errors", "most_files"])
def test_the_limits_are_those_of_the_runner(name):
    """A request above them would be refused over there, after it was sent."""
    text = (Path(__file__).resolve().parents[2] / "letta" / "bin" / "tools_runner.py").read_text()
    most = eval(re.search(r"^MOST_ANSWER = (.+?)(#|$)", text, re.M)[1])

    async def body(false, client):
        await client.run({}, **{**ASK, name: most})
        with pytest.raises(ValueError):
            await client.run({}, **{**ASK, name: most + 1})
        assert len(false.requests) == 1

    run(body)

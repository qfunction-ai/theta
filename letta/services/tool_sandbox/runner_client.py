"""The server's side of the connection to letta/bin/tools_runner.py, which runs tools in a container of their own. The form of a request and of an
answer stands at its top.

The client believes nothing that comes back, because a tool could have taken over the other side. And it never sends a request a second time, because
the tool may have done something already. Only after "busy" it asks again: then nothing has run.
"""

import asyncio
import json
import socket
import struct
import unicodedata
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

REQUEST, ANSWER, FILE = struct.Struct(">4sBIIIII"), struct.Struct(">4sBiIII"), struct.Struct(">BHI")
MAGIC = b"THR1"
SCRIPT, FILE_TO_READ = 1, 2  # the kind of the request
ENDED, TIME, TOO_MUCH, BUSY, REFUSED = range(1, 6)
HOW = {ENDED: "ended", TIME: "time", TOO_MUCH: "too much output"}

MOST_REQUEST, MOST_TO_READ = 16 << 20, 64 << 20
MOST_ANSWER = 64 << 20  # for each of the two outputs, and for the files
MOST_REPORT = 1 << 20  # what the program that reads a file may say about it
MOST_FILES = 1000
MOST_NAME, MOST_FOLDERS = 4096, 10  # how long the name of a file is, and how deep it lies
FIRST_PAUSE, LONGEST_PAUSE = 0.05, 2.0


class ToolsRunnerError(Exception):
    """The runner said something wrong, or refused what we asked."""


class ToolsRunnerAway(ToolsRunnerError):
    """The runner isn't there, or it ended in the middle. The tool may have run."""


class ToolsRunnerBusy(ToolsRunnerError):
    """No place for another tool. Nothing has run."""


@dataclass
class ToolsAnswer:
    how: str  # "ended", "time" or "too much output"
    code: int = 0
    output: bytes = b""
    errors: bytes = b""
    files: dict[str, bytes] = field(default_factory=dict)
    left_out: dict[str, int] = field(default_factory=dict)  # files that were too large, with their sizes


class Shares:
    """The places for tools are for everybody. One organization gets only some of them, so that its slow tools don't keep all others waiting."""

    def __init__(self):
        self._of: dict[str, list] = {}  # its semaphore, and how many calls have or want one of its places

    @asynccontextmanager
    async def a_place_for(self, organization_id: str, most: int, patience: float = 30.0):
        share = self._of.setdefault(organization_id, [asyncio.Semaphore(most), 0])
        share[1] += 1
        try:
            try:
                await asyncio.wait_for(share[0].acquire(), patience)
            except asyncio.TimeoutError:
                raise ToolsRunnerBusy(
                    f"{most} tools of this organization run already, and none has ended in {patience:g} seconds."
                ) from None
            try:
                yield
            finally:
                share[0].release()
        finally:
            share[1] -= 1
            if not share[1]:
                self._of.pop(organization_id, None)


SHARES = Shares()


class ToolsRunner:
    def __init__(self, path: str):
        self.path = path

    async def run(
        self,
        request: dict,
        *,
        seconds: float,
        most_output: int,
        most_errors: int,
        most_files: int,
        patience: float = 30.0,
        margin: float = 15.0,
    ) -> ToolsAnswer:
        """Runs one tool. `most_files` is the number of bytes in all files together. `patience`: how long it asks again while all places are taken.
        `margin`: how much longer than the tool's own time the whole call may take."""
        body = json.dumps(request).encode()
        if len(body) > MOST_REQUEST:
            raise ValueError("The request for the container theta-tools is too large.")
        return await self._send(SCRIPT, body, seconds, (most_output, most_errors, most_files), patience, margin)

    async def read(
        self, content: bytes, ending: str, *, megabytes: int, seconds: int, patience: float = 120.0, margin: float = 15.0
    ) -> ToolsAnswer:
        """Opens an uploaded file over there. Its text comes back as the file "text"."""
        if len(content) > MOST_TO_READ:
            raise ValueError("The file is too large for the container theta-tools.")
        line = json.dumps({"ending": ending, "megabytes": megabytes, "seconds": seconds}).encode()
        return await self._send(FILE_TO_READ, line + b"\n" + content, seconds, (MOST_REPORT, MOST_REPORT, MOST_ANSWER), patience, margin)

    async def _send(
        self, kind: int, body: bytes, seconds: float, limits: tuple[int, int, int], patience: float, margin: float
    ) -> ToolsAnswer:
        if not 0 < seconds <= 3600 or not all(0 <= limit <= MOST_ANSWER for limit in limits):
            raise ValueError("The time or a limit for the container theta-tools is out of range.")
        message = REQUEST.pack(MAGIC, kind, max(1, int(seconds * 1000)), *limits, len(body)) + body
        loop, pause = asyncio.get_running_loop(), FIRST_PAUSE
        end = loop.time() + patience
        while True:
            try:
                return await asyncio.wait_for(self._ask(message, limits), seconds + margin)
            except ToolsRunnerBusy:
                if loop.time() + pause > end:
                    raise
            except (OSError, asyncio.TimeoutError, EOFError) as error:
                raise ToolsRunnerAway(f"The container theta-tools doesn't answer ({type(error).__name__}).") from None
            await asyncio.sleep(pause)
            pause = min(pause * 1.5, LONGEST_PAUSE)

    async def _ask(self, message: bytes, limits: tuple[int, int, int]) -> ToolsAnswer:
        """With a bare socket, because the runner can say "busy" before it has the whole request. A stream of asyncio would lose that answer."""
        loop = asyncio.get_running_loop()

        async def take(length):
            got = bytearray()
            while len(got) < length:
                piece = await loop.sock_recv(connection, min(length - len(got), 1 << 20))
                if not piece:
                    raise EOFError
                got += piece
            return bytes(got)

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:  # if the tool still runs at the end, closing it ends the tool
            connection.setblocking(False)
            try:
                connection.connect(self.path)  # never waits
            except BlockingIOError:
                raise ToolsRunnerBusy("Too many calls wait for the container theta-tools.") from None
            try:
                await loop.sock_sendall(connection, message)
            except ConnectionError:
                pass  # the answer says why
            magic, how, code, *lengths = ANSWER.unpack(await take(ANSWER.size))
            if magic != MAGIC or how not in (*HOW, BUSY, REFUSED):
                raise ToolsRunnerError("The answer of theta-tools has another form.")
            if how == BUSY:
                raise ToolsRunnerBusy("All places for tools are taken.")
            if how == REFUSED:
                raise ToolsRunnerError("theta-tools refused the request.")
            room = MOST_FILES * (FILE.size + MOST_NAME)  # for the heads and names of the files, which don't count
            if any(length > most for length, most in zip(lengths, (limits[0], limits[1], limits[2] + room))):
                raise ToolsRunnerError("The answer of theta-tools is longer than asked for.")
            output, errors, files = [await take(length) for length in lengths]
            if await loop.sock_recv(connection, 1):
                raise ToolsRunnerError("The answer of theta-tools goes on after its end.")
        answer = ToolsAnswer(HOW[how], code, output, errors, *_unpack(files))
        if sum(map(len, answer.files.values())) > limits[2]:
            raise ToolsRunnerError("The files of theta-tools are larger than asked for.")
        return answer


def _unpack(data: bytes) -> tuple[dict[str, bytes], dict[str, int]]:
    files, left_out, at = {}, {}, 0

    def take(length):
        nonlocal at
        piece = data[at : at + length]
        at += length
        if len(piece) != length:
            raise ToolsRunnerError("The files of theta-tools are cut off.")
        return piece

    for number in range(MOST_FILES + 1):
        if at == len(data):
            return files, left_out
        if number == MOST_FILES:
            break
        is_here, length, size = FILE.unpack(take(FILE.size))
        name = take(length).decode("utf-8", errors="replace")
        content = take(size) if is_here else None
        if not _is_good(name):
            continue  # the others still come
        if name in files or name in left_out:
            raise ToolsRunnerError("theta-tools sent the same file twice.")
        if content is None:
            left_out[name] = size
        else:
            files[name] = content
    raise ToolsRunnerError("theta-tools sent too many files.")


def _is_good(name: str) -> bool:
    """A name below the tool's folder, without a character that hides something from a person who reads it."""
    parts = name.split("/")
    return (
        len(name.encode()) <= MOST_NAME
        and len(parts) <= MOST_FOLDERS + 1
        and not any(part in ("", ".", "..") for part in parts)
        and parts[0] != ".staging"
        and "\ufffd" not in name  # it wasn't text
        and not any(unicodedata.category(character).startswith("C") for character in name)
    )

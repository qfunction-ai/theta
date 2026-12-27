"""The second kind of tool: an uploaded file is opened in the container, behind the sandbox, and its text comes back."""

import io
import json
import shutil
import subprocess
import sys
import time
import zipfile

import pytest
from rig import ENDED, REFUSED, RUNNER, TIME, Runner
from test_tools_child import HAS_LANDLOCK, Real

HAS_MARKITDOWN = (
    subprocess.run([sys.executable, "-I", "-c", "from markitdown import ArchiveLimits, PdfLimits"], capture_output=True).returncode == 0
)
pytestmark = [
    pytest.mark.skipif(not HAS_LANDLOCK, reason="this kernel has no Landlock with rules for the network, or libseccomp is missing"),
    pytest.mark.skipif(not HAS_MARKITDOWN, reason="needs markitdown in this Python"),
]
READ = 2


def a_word_file(text, times=1):
    types = """<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"""
    links = """<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r1"
Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"""
    body = f"<w:p><w:r><w:t>{text}</w:t></w:r></w:p>" * times
    document = f'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>{body}</w:body></w:document>'
    file = io.BytesIO()
    with zipfile.ZipFile(file, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in (("[Content_Types].xml", types), ("_rels/.rels", links), ("word/document.xml", document)):
            archive.writestr(name, content)
    return file.getvalue()


@pytest.fixture
def read(make):
    runner = make(Real)

    def one(content, ending=".docx", megabytes=2048, seconds=60, limit=None, **more):
        line = json.dumps({"ending": ending, "megabytes": megabytes, "seconds": seconds, **more}).encode()
        Runner.files = {}
        got = runner.ask(line + b"\n" + content, kind=READ, seconds=limit or seconds, most_files=64 << 20)
        assert runner.is_clean()
        return got[0], got[1], Runner.files.get(b"text", b"").decode(), got[3].decode()

    one.runner = runner
    return one


def test_a_file_is_read(read):
    how, code, text, err = read(a_word_file("grüße from a file\n"))
    assert (how, code) == (ENDED, 0) and "grüße from a file" in text, err


def test_a_large_one(read):
    """The limit for a file is higher than the one for a script: 50 MB can be uploaded."""
    content = b"name,city\n" + b"somebody,somewhere\n" * 1_000_000
    assert len(content) > 16 << 20
    how, code, text, err = read(content, ".csv", seconds=120)
    assert how == ENDED and ("Limit" in text or text.count("somebody") > 100_000), (code, text[:200], err)


def test_a_reason_comes_back(read):
    how, code, text, _ = read(b"PK\x03\x04 a broken archive" + bytes(3000))
    assert how == ENDED and code == 3 and text and "archive" not in text, "the type of the error, and never a part of the file"


def test_the_memory_is_limited(read):
    how, code, text, _ = read(a_word_file("0" * 1_000_000, 40), megabytes=700)
    assert how == ENDED and code != 0 and len(text) < 200


def test_the_time_is_limited(read):
    started = time.monotonic()
    how, code, _, _ = read(a_word_file("words " * 200, 30_000), seconds=1, limit=2)
    assert (how == TIME or code != 0) and time.monotonic() - started < 6


@pytest.mark.parametrize(
    "wrong",
    [
        {"ending": "/etc/x"},
        {"ending": ".../a"},
        {"ending": None},
        {"megabytes": "2"},
        {"megabytes": True},
        {"seconds": 0},
        {"network": True},
        {"script": "x"},
    ],
    ids=str,
)
def test_a_wrong_request_reads_nothing(read, wrong):
    how, code, text, err = read(b"x", limit=20, **wrong)
    assert (how, code, text) == (ENDED, 1, "") and err.splitlines()[-1].startswith("ToolsRequestError: ")


@pytest.mark.parametrize("body", [b"", b"no json\nx", b"[]\nx", b'{"ending": ".pdf"}\nx', b"\n"], ids=repr)
def test_no_request_at_all(read, body):
    got = read.runner.ask(body, kind=READ, most_files=1000)
    assert got[0] == REFUSED if not body else (got[0], got[1]) == (ENDED, 1)


TAKEN_OVER = """
import os, socket, subprocess, sys
def can(name, f):
    try: f(); return name
    except OSError: return ''
said = [can('socket', lambda: socket.socket()), can('work', lambda: os.listdir('..')), can('tmp', lambda: open('/tmp/of-a-reader', 'w')), can('agents', lambda: os.listdir(AGENTS)),
        can('its folder', lambda: os.listdir('.')), os.path.basename(sys.argv[1]), *sys.argv[2:]]
open(sys.argv[2], 'w').write(' '.join(x for x in said if x) + ' ' + ' '.join(k for k in os.environ if 'THETA' in k or 'PASSWORD' in k))
"""


def test_it_is_in_the_sandbox(make, tmp_path):
    """A parser that a file has taken over reaches no network and no other folder."""
    agents = tmp_path / "agents"
    agents.mkdir()
    ours, copy = RUNNER.parents[1], tmp_path / "letta"
    for folder in ("bin", "services/tool_sandbox"):
        shutil.copytree(ours / folder, copy / folder, ignore=shutil.ignore_patterns("__pycache__"))
    (copy / "services/file_processor/parser").mkdir(parents=True)
    (copy / "services/file_processor/parser/read_one_file.py").write_text(f"AGENTS = {str(agents)!r}\n" + TAKEN_OVER)

    class Copy(Real):
        def command(self):
            return [sys.executable, "-I", str(copy / "bin/tools_runner.py")]

    runner = make(Copy, THETA_AGENT_FILES=agents)
    got = runner.ask(json.dumps({"ending": ".pdf", "megabytes": 9, "seconds": 5}).encode() + b"\nx", kind=READ, most_files=1000)
    assert got[:2] == (ENDED, 0), got
    assert Runner.files[b"text"].decode().split() == ["its", "folder", "file.pdf", "staging/text", "9", "5"]

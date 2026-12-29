"""Some builds of Python read /dev/urandom when they start, so a tool's Python has to be allowed to, and nothing else in /dev."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from letta.schemas.sandbox_config import LandlockSandboxConfig
from letta.services.tool_sandbox._landlock_detect import detect_landlock_abi

ROOT = Path(__file__).resolve().parents[2]
TOOL = """
import os
def attempt(what):
    try:
        return what() and "yes"
    except OSError:
        return "no"
def reading():
    with open("/dev/urandom", "rb") as f:
        return len(f.read(8)) == 8
print(attempt(reading), attempt(lambda: open("/dev/urandom", "wb")), attempt(lambda: os.listdir("/dev")), attempt(lambda: open("/dev/zero", "rb")))
"""


@pytest.mark.skipif(sys.platform != "linux" or detect_landlock_abi() < 3, reason="this kernel has no Landlock that the server accepts")
def test_a_tool_reads_random_numbers_and_nothing_else_in_dev(tmp_path):
    settings = LandlockSandboxConfig()
    tool = tmp_path / "tool.py"
    tool.write_text(TOOL)
    python = os.path.realpath(sys.executable)
    config = {
        "allowed_read_paths": [*settings.allowed_read_paths, str(tmp_path), sys.base_prefix, sys.prefix],
        "allowed_write_paths": [str(tmp_path)],
        "allowed_execute_paths": [*settings.allowed_execute_paths, os.path.dirname(python)],
        "allow_tcp_connect": False,
        "allow_tcp_bind": False,
        "blocked_syscalls": [],
        "block_fork": True,
    }
    done = subprocess.run(
        [sys.executable, str(ROOT / "letta/bin/letta_landlock_wrapper.py"), "--config", json.dumps(config), "--", python, str(tool)],
        capture_output=True,
        text=True,
        timeout=60,
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT)},
    )
    assert done.stdout.split() == ["yes", "no", "no", "no"], (done.returncode, done.stdout, done.stderr[-600:])

"""The runner needs Linux and root: scripts/checks/runner_tests.sh runs these tests in a container."""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
collect_ignore = [] if sys.platform.startswith("linux") and os.geteuid() == 0 else ["test_tools_runner.py", "test_tools_child.py"]


@pytest.fixture
def make(tmp_path):
    from rig import Runner

    made = []

    def one(kind=Runner, **settings):
        folder = tmp_path / str(len(made))
        folder.mkdir()
        made.append(kind(folder, **settings))
        return made[-1]

    yield one
    for r in made:
        r.end()


@pytest.fixture
def runner(make):
    return make()

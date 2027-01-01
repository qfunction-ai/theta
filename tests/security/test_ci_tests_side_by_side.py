"""GitHub's host job runs its tests side by side, the way the pre-push hook does.

The long run on Python 3.11 was stopped at its limit of 45 minutes, and the
runs before it took 42 to 44 minutes. So `ci_tests.sh host` runs the files in
groups side by side, and the groups have to add up: a test that no group ran,
or that two groups ran, is an error, and so is a group that ends without
saying what it ran.

These tests use a small folder of toy tests — no real suite — in a copy of
the repository's shape, so that what they say is what GitHub does.
"""

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
THE_SCRIPT = ROOT / "scripts" / "checks" / "ci_tests.sh"
THE_HELPER = ROOT / "scripts" / "checks" / "side_by_side.py"

A_GREEN_TEST = """
def test_one():
    assert True
"""

A_TEST_THAT_FAILS = """
def test_two():
    assert False
"""

A_TEST_THAT_IS_KILLED = """
import os
import signal

def test_three():
    os.kill(os.getpid(), signal.SIGKILL)
"""

A_TEST_THAT_SLEEPS = """
import time

def test_four():
    time.sleep(60)
"""

# A pytest that ends at once for the first group, so that this group says
# nothing. The script has no switch for it: the test brings its own pytest.
A_PYTEST_THAT_ENDS_AT_ONCE = """
import os
import sys

if os.environ.get("CI_TESTS_GROUP") == "0":
    sys.exit(0)

sys.argv = ["pytest", "--version"]
"""


def _a_tree_with_toy_tests(tmp_path, names):
    """A copy of the repository's shape, with only the toy tests in it.

    The script takes its files from `tests/`, so the tree has that folder —
    with the three places the set "host" looks in — and nothing else.
    """
    the_tree = tmp_path / "tree"
    (the_tree / "scripts" / "checks").mkdir(parents=True)
    shutil.copy2(THE_SCRIPT, the_tree / "scripts" / "checks" / "ci_tests.sh")
    shutil.copy2(THE_HELPER, the_tree / "scripts" / "checks" / "side_by_side.py")

    the_tests = the_tree / "tests"
    (the_tests / "security").mkdir(parents=True)
    (the_tests / "runner").mkdir()
    (the_tests / "runner" / "test_runner_client.py").write_text("def test_nothing():\n    assert True\n", encoding="utf-8")
    (the_tests / "test_v041_toy.py").write_text(A_GREEN_TEST, encoding="utf-8")
    for name, text in names.items():
        (the_tests / "security" / name).write_text(text, encoding="utf-8")
    return the_tree


def _the_script(tmp_path, names, groups=2, env=None, timeout=300):
    """Run `ci_tests.sh host` on a tree of toy tests, and say what it did."""
    the_tree = _a_tree_with_toy_tests(tmp_path, names)
    the_env = {
        **os.environ,
        "CI_TESTS_AT_ONCE": str(groups),
        "CI_TESTS_RECORDS": str(tmp_path / "records"),
        "LETTA_TESTS_LETTA_DIR": str(tmp_path / "letta-tests"),
        "PYTEST": f"{sys.executable} -m pytest",
    }
    the_env.update(env or {})
    done = subprocess.run(
        ["bash", "scripts/checks/ci_tests.sh", "host"],
        cwd=the_tree,
        env=the_env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return done


def _the_tests_that_ran(done):
    """The names of the tests that ran, in the order the output gives them."""
    return [line.split("::")[-1].split()[0] for line in done.stdout.splitlines() if "::test_" in line]


def _what_the_group_said(folder, which):
    """What one group says it ran, in the order it ran it."""
    said = json.loads((Path(folder) / "records" / f"{which}.json").read_text(encoding="utf-8"))
    return [said["all"][i] for i in said["mine"]]


def test_all_green_runs_every_test_once(tmp_path):
    """Every test runs once, and the run ends with the counts."""
    done = _the_script(tmp_path, {"test_green.py": A_GREEN_TEST}, groups=2)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "2 passed" in done.stdout, done.stdout
    assert "in 2 groups" in done.stdout, done.stdout


def test_a_test_that_fails_gives_the_exit_code_of_the_hook(tmp_path):
    """A failed test: the exit code is 1, and the counts say what failed."""
    done = _the_script(tmp_path, {"test_green.py": A_GREEN_TEST, "test_bad.py": A_TEST_THAT_FAILS}, groups=2)
    assert done.returncode == 1, done.stdout + done.stderr
    assert "1 failed" in done.stdout, done.stdout
    assert "2 passed" in done.stdout, done.stdout


def test_a_test_that_is_killed_is_not_a_pass(tmp_path):
    """A test that is killed takes its group with it, and the run is not complete.

    The group ends without saying what it ran, so the run is not
    complete: the exit code is the hook's for that, and the green tests
    of the other group are not a pass of the whole.
    """
    done = _the_script(tmp_path, {"test_green.py": A_GREEN_TEST, "test_dead.py": A_TEST_THAT_IS_KILLED}, groups=2)
    assert done.returncode == 3, done.stdout + done.stderr
    assert "ended without saying what it ran" in done.stdout + done.stderr, done.stdout + done.stderr


def test_a_group_that_says_nothing_is_an_error(tmp_path):
    """A group that ends without saying what it ran: the run isn't complete.

    The script has no switch for this. The test brings its own pytest,
    which ends at once for the first group.
    """
    the_tree = _a_tree_with_toy_tests(tmp_path, {"test_green.py": A_GREEN_TEST})
    the_pytest = the_tree / "pytest_that_ends.py"
    the_pytest.write_text(A_PYTEST_THAT_ENDS_AT_ONCE, encoding="utf-8")
    done = subprocess.run(
        ["bash", "scripts/checks/ci_tests.sh", "host"],
        cwd=the_tree,
        env={
            **os.environ,
            "CI_TESTS_AT_ONCE": "2",
            "CI_TESTS_RECORDS": str(tmp_path / "records"),
            "LETTA_TESTS_LETTA_DIR": str(tmp_path / "letta-tests"),
            "PYTEST": f"{sys.executable} {the_pytest}",
        },
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert done.returncode == 3, done.stdout + done.stderr
    assert "ended without saying what it ran" in done.stdout + done.stderr, done.stdout + done.stderr


def test_a_test_in_two_groups_is_an_error(tmp_path):
    """The groups have to add up: a test that two of them ran is an error.

    The script has no switch for this either. The test changes its own
    copy of the helper, so that its second group takes a test that the
    first group has, too.
    """
    the_tree = _a_tree_with_toy_tests(tmp_path, {"test_green.py": A_GREEN_TEST})
    the_helper = the_tree / "scripts" / "checks" / "side_by_side.py"
    the_text = the_helper.read_text(encoding="utf-8")
    the_old = '    mine_items = [i for i, group in enumerate(groups) if group == mine]\n'
    the_new = the_old + "    if mine == 1 and mine_items:\n        mine_items = mine_items + [mine_items[0]]\n"
    assert the_old in the_text
    the_helper.write_text(the_text.replace(the_old, the_new), encoding="utf-8")
    done = subprocess.run(
        ["bash", "scripts/checks/ci_tests.sh", "host"],
        cwd=the_tree,
        env={
            **os.environ,
            "CI_TESTS_AT_ONCE": "2",
            "CI_TESTS_RECORDS": str(tmp_path / "records"),
            "LETTA_TESTS_LETTA_DIR": str(tmp_path / "letta-tests"),
            "PYTEST": f"{sys.executable} -m pytest",
        },
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert done.returncode == 3, done.stdout + done.stderr
    assert "don't add up" in done.stdout + done.stderr, done.stdout + done.stderr


def test_no_tests_at_all_is_refused(tmp_path):
    """Without a test, there is nothing to run: the script says so."""
    the_tree = _a_tree_with_toy_tests(tmp_path, {})
    for the_file in (the_tree / "tests" / "runner" / "test_runner_client.py", the_tree / "tests" / "test_v041_toy.py"):
        the_file.unlink()
    done = subprocess.run(
        ["bash", "scripts/checks/ci_tests.sh", "host"],
        cwd=the_tree,
        env={
            **os.environ,
            "CI_TESTS_AT_ONCE": "2",
            "CI_TESTS_RECORDS": str(tmp_path / "records"),
            "LETTA_TESTS_LETTA_DIR": str(tmp_path / "letta-tests"),
            "PYTEST": f"{sys.executable} -m pytest",
        },
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert done.returncode == 1, done.stdout + done.stderr
    assert "no test files found" in done.stderr, done.stderr


@pytest.mark.parametrize("said", ["0", "17", "-1", "two", "2.5"])
def test_a_wrong_number_of_groups_is_refused(tmp_path, said):
    """`CI_TESTS_AT_ONCE` says a number from 1 to 16, and nothing else."""
    done = _the_script(tmp_path, {"test_green.py": A_GREEN_TEST}, groups=2, env={"CI_TESTS_AT_ONCE": said})
    assert done.returncode == 1, done.stdout + done.stderr
    assert "from 1 to 16" in done.stderr, done.stderr


@pytest.mark.parametrize("said", ["1", "2", "6", "16"])
def test_a_number_of_groups_that_is_allowed_is_used(tmp_path, said):
    """A number from 1 to 16 says how many groups run."""
    done = _the_script(tmp_path, {"test_green.py": A_GREEN_TEST}, groups=2, env={"CI_TESTS_AT_ONCE": said})
    assert done.returncode == 0, done.stdout + done.stderr
    assert f"in {said} groups" in done.stdout, done.stdout


def test_the_order_of_the_tests_in_a_file_stays(tmp_path):
    """A file's tests run in the order they are written, in the group that has them.

    The groups are printed one after the other, so the order of the whole
    output is the order of the groups. The order *inside* a group is the
    order of the file, and that is what the run has to keep: a test
    that leaves something behind can't meet another one that came before
    it without groups, too. The group says what it ran, and in which
    order.
    """
    the_file = """
def test_a():
    assert True

def test_b():
    assert True

def test_c():
    assert True
"""
    done = _the_script(tmp_path, {"test_order.py": the_file}, groups=1)
    assert done.returncode == 0, done.stdout + done.stderr
    said = _what_the_group_said(tmp_path, 0)
    the_ones_of_the_file = [name for name in said if "test_order.py" in name]
    assert the_ones_of_the_file == [
        "tests/security/test_order.py::test_a",
        "tests/security/test_order.py::test_b",
        "tests/security/test_order.py::test_c",
    ], the_ones_of_the_file


def test_each_group_gets_a_folder_of_its_own(tmp_path):
    """Two groups never share a folder: each has its own under the one that is set."""
    the_dir = tmp_path / "letta-tests"
    done = _the_script(tmp_path, {"test_green.py": A_GREEN_TEST}, groups=2, env={"LETTA_TESTS_LETTA_DIR": str(the_dir)})
    assert done.returncode == 0, done.stdout + done.stderr
    the_groups = sorted(p.name for p in the_dir.iterdir() if p.is_dir())
    assert the_groups == ["group-0", "group-1"], the_groups


def test_a_small_run_ends_at_once(tmp_path):
    """A small run does not wait for the minute.

    The line that says the run is still going used to leave a `sleep`
    behind, and that one held the output open: the run took a minute
    longer than its tests. So a small run has to end in less than fifteen
    seconds.
    """
    started = time.monotonic()
    done = _the_script(tmp_path, {"test_green.py": A_GREEN_TEST}, groups=2)
    the_seconds = time.monotonic() - started
    assert done.returncode == 0, done.stdout + done.stderr
    assert the_seconds < 15, f"the run took {the_seconds:.1f} seconds"


def test_the_groups_end_when_the_script_is_stopped(tmp_path):
    """If the script is stopped, its groups end too.

    A group that is still running when the script is gone would keep a
    pytest of it alive, and GitHub's limit would leave it behind.
    """
    the_tree = _a_tree_with_toy_tests(tmp_path, {"test_sleeps.py": A_TEST_THAT_SLEEPS})
    done = subprocess.Popen(
        ["bash", "scripts/checks/ci_tests.sh", "host"],
        cwd=the_tree,
        env={
            **os.environ,
            "CI_TESTS_AT_ONCE": "2",
            "CI_TESTS_RECORDS": str(tmp_path / "records"),
            "LETTA_TESTS_LETTA_DIR": str(tmp_path / "letta-tests"),
            "PYTEST": f"{sys.executable} -m pytest",
        },
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,  # its own group, so that the kill of its groups does not reach this test
    )
    time.sleep(5)  # the groups are running now
    done.send_signal(signal.SIGTERM)
    time.sleep(10)  # and now they have to be gone
    the_left = subprocess.run(["pgrep", "-f", "test_sleeps.py"], capture_output=True, text=True)
    assert the_left.stdout.strip() == "", f"a pytest of it is still running: {the_left.stdout}"
    done.kill()


def test_the_helper_divides_the_way_the_hook_does():
    """The helper's way of dividing is the hook's: one group is one piece of the order."""
    the_hook_text = (ROOT / "scripts" / "hooks" / "pre-push").read_text(encoding="utf-8")
    the_hook_groups = re.search(r"def groups_of\(files, how_many\):.*?return result\n", the_hook_text, re.DOTALL)
    assert the_hook_groups, "the hook no longer says how it divides"
    the_mine = re.search(r"def groups_of\(files, how_many\):.*?return result\n", THE_HELPER.read_text(encoding="utf-8"), re.DOTALL)
    assert the_mine, "the helper does not say how it divides"
    # the two bodies are the same, apart from the comment that says what it does
    the_hook_body = the_hook_groups.group(0).split("\n", 1)[1]
    the_mine_body = the_mine.group(0).split("\n", 1)[1]
    assert the_hook_body.strip() == the_mine_body.strip(), (the_hook_body, the_mine_body)


def test_the_script_has_no_switches_for_its_own_tests():
    """A program for GitHub has no switches for its own tests."""
    the_text = THE_SCRIPT.read_text(encoding="utf-8")
    for the_name in ("CI_TESTS_BREAK_A_GROUP", "CI_TESTS_DOUBLE_A_TEST", "CI_TESTS_DOUBLE"):
        assert the_name not in the_text, f"the script still knows {the_name}"
    the_helper_text = THE_HELPER.read_text(encoding="utf-8")
    for the_name in ("the_number_of_groups", "check_the_number_of_groups", "CI_TESTS_DOUBLE"):
        assert the_name not in the_helper_text, f"the helper still knows {the_name}"


def test_only_the_helper_is_on_the_path(tmp_path):
    """Only the one file goes onto PYTHONPATH.

    With `scripts/checks` on it, every program there can be imported by
    any test, and by everything a test starts. The helper travels with
    the run instead.
    """
    the_tree = _a_tree_with_toy_tests(tmp_path, {"test_green.py": A_GREEN_TEST})
    a_probe = the_tree / "tests" / "security" / "test_probe.py"
    a_probe.write_text(
        "import os\n"
        "import sys\n\n"
        "def test_what_is_on_the_path():\n"
        "    the_scripts = [p for p in sys.path if p.endswith('scripts/checks')]\n"
        "    assert not the_scripts, the_scripts\n",
        encoding="utf-8",
    )
    done = subprocess.run(
        ["bash", "scripts/checks/ci_tests.sh", "host"],
        cwd=the_tree,
        env={
            **os.environ,
            "CI_TESTS_AT_ONCE": "2",
            "CI_TESTS_RECORDS": str(tmp_path / "records"),
            "LETTA_TESTS_LETTA_DIR": str(tmp_path / "letta-tests"),
            "PYTEST": f"{sys.executable} -m pytest",
        },
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert "passed" in done.stdout, done.stdout


def test_the_sets_that_are_not_host_stay_as_they_are():
    """`postgres` and `runner` say which files they are, and don't run them side by side."""
    done = subprocess.run(
        ["bash", "scripts/checks/ci_tests.sh", "list", "postgres"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert "tests/security/" in done.stdout, done.stdout

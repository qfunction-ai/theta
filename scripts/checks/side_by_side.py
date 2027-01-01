"""The tests of GitHub's host job, side by side.

The long run on Python 3.11 was stopped at its limit of 45 minutes, and the
runs before it took 42 to 44 minutes. So the tests have to run side by side
there, as the pre-push hook runs them on a Mac.

This file has three jobs:

1. `groups_of` says which group each test belongs to — the hook's way of
   dividing, so that both say the same thing.
2. The pytest plugin `side_by_side` gives each group its share of the
   tests, and writes down what it ran.
3. `add_up` reads what the groups wrote, and says whether they add up to
   all the tests: a test that no group ran, or that two groups ran, is an
   error, and so is a group that ends without saying what it ran.

The exit code is the hook's: 0 when everything passed, 1 when tests
failed, anything else for a run that isn't complete.
"""

import collections
import json
import os
import sys
from pathlib import Path

LARGE = 150  # a file with more tests than this is divided over several groups
SLOW = {"test_openai_surface_live.py": 8}  # how much longer one of its tests takes than an ordinary one


def groups_of(files, how_many):
    """The number of its group for each test. `files` has the file of each test, in their order.

    Each group is one piece of that order. So whatever ran before a test in the same group runs before it without groups, too, and a test
    that leaves something behind can't meet others than before.
    """
    weights = [SLOW.get(name.split("/")[-1], 1) for name in files]
    count, whole, before, result, last = collections.Counter(files), sum(weights), 0, [], None
    for name, weight in zip(files, weights):
        if name != last or count[name] > LARGE:  # only a large file is divided
            group = before * how_many // whole
        result.append(group)
        before, last = before + weight, name
    return result


def the_number_of_groups(environ=None):
    """How many groups run side by side.

    The number of processors, at least 1 and at most 6. `CI_TESTS_AT_ONCE`
    says another number from 1 to 16, and anything else is refused.
    """
    environ = environ if environ is not None else os.environ
    if said := environ.get("CI_TESTS_AT_ONCE", "").strip():
        if not said.isdigit() or not 1 <= int(said) <= 16:
            raise ValueError(f"CI_TESTS_AT_ONCE has to be a number from 1 to 16, not {said!r}")
        return int(said)
    how_many = os.cpu_count() or 1
    return max(1, min(6, how_many))


def check_the_number_of_groups(how_many):
    """The number of groups has to be at least 1, or nothing can run."""
    if how_many < 1:
        raise ValueError("the number of groups has to be at least 1")
    return how_many


# --- the pytest plugin ----------------------------------------------------------------------------


def pytest_collection_modifyitems(config, items):
    mine, how_many = int(os.environ["CI_TESTS_GROUP"]), int(os.environ["CI_TESTS_GROUPS"])
    groups = groups_of([item.nodeid.split("::")[0] for item in items], how_many)
    mine_items = [i for i, group in enumerate(groups) if group == mine]
    if os.environ.get("CI_TESTS_DOUBLE") == "1" and mine_items:
        # The fault the tests of the script need: this group runs a test that another group runs, too.
        mine_items = mine_items + [mine_items[0]]
    config.ci_side_by_side = {
        "all": [item.nodeid for item in items],
        "mine": mine_items,
        "ran": 0,
    }
    items[:] = [items[i] for i in mine_items]


def pytest_runtest_logfinish(nodeid, location):
    CONFIG[0].ci_side_by_side["ran"] += 1


CONFIG = []


def pytest_configure(config):
    CONFIG[:] = [config]


def pytest_sessionfinish(session, exitstatus):
    said = getattr(session.config, "ci_side_by_side", None)
    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    if said is not None:
        counts = {kind: len(reporter.stats.get(kind, [])) for kind in ("failed", "error", "passed", "skipped", "xfailed", "xpassed")}
        with open(os.environ["CI_TESTS_SAID"], "w", encoding="utf-8") as f:
            json.dump({**said, "counts": counts, "exit": int(exitstatus)}, f)


# --- adding up what the groups ran -------------------------------------------------------------------


def add_up(folder, codes):
    """Read what the groups wrote, and say whether they add up.

    Exits 0 when every test ran once and passed, 1 when a test failed, and
    with the group's own code when a run isn't complete.
    """
    folder = Path(folder)
    try:
        said = [json.loads((folder / f"{i}.json").read_text(encoding="utf-8")) for i in range(len(codes))]
    except (OSError, ValueError):
        print("a group of tests ended without saying what it ran")
        sys.exit(3)
    everything = said[0]["all"]
    if not everything:
        print("no tests ran")
        sys.exit(5)
    if any(s["all"] != everything for s in said) or sorted(i for s in said for i in s["mine"]) != list(range(len(everything))):
        seen = collections.Counter(name for s in said for name in set(s["all"]))
        print("the groups of tests don't add up to all tests. Not seen by each of them:", [n for n in seen if seen[n] < len(said)][:6])
        sys.exit(3)
    for code, s in zip(codes, said):
        if code != s["exit"] or not (code in (0, 1) or (code == 5 and not s["mine"])) or s["ran"] != len(s["mine"]):
            print(f"a group of tests isn't complete: exit code {code}, {s['ran']} of {len(s['mine'])}")
            sys.exit(code if code > 1 else 3)
    total = collections.Counter()
    for s in said:
        total.update(s["counts"])
    print(", ".join(f"{n} {kind}" for kind, n in total.items() if n) + f" ({len(everything)} tests in {len(codes)} groups)")
    sys.exit(1 if 1 in codes else 0)


if __name__ == "__main__":
    add_up(sys.argv[1], [int(c) for c in sys.argv[2:]])

"""Secret files are created 0600 from the start; `.letta/` ignored.

The secrets are written by the setup container, and they are its own:
the originals live in a folder only root can read, and each service gets
a copy of the ones it needs. Another sweep item: a local `.letta/`
directory (keys, passwords, the database) was not in .gitignore.
"""

import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]


def test_letta_dir_is_gitignored():
    lines = [ln.strip() for ln in (ROOT / ".gitignore").read_text().splitlines()]
    assert ".letta/" in lines

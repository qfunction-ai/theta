"""Every script a document starts on its own has to be executable in git.

A command like `scripts/theta-backup.sh create …` ends with "Permission
denied" when the file's mode is 644, and the reader has no way to know
that the mode is the reason.
"""

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOCUMENTS = [ROOT / "README.md", ROOT / "docs" / "backup-restore.md", ROOT / "docs" / "owasp.md"]


def the_scripts_the_documents_start():
    """The scripts that a document runs on their own, without `bash` in front."""
    the_names = set()
    for the_document in DOCUMENTS:
        if not the_document.exists():
            continue
        the_text = the_document.read_text(encoding="utf-8")
        for the_block in re.findall(r"```[a-z]*\n(.*?)```", the_text, re.DOTALL):
            for the_line in the_block.splitlines():
                the_match = re.match(r"\s*(?:\$\s*)?((?:[\w./-]+/)*[\w.-]+\.(?:sh|py))\b", the_line)
                if the_match and "bash " not in the_line and "python" not in the_line:
                    the_names.add(the_match.group(1))
    return the_names


def the_mode_in_git(the_name):
    """The mode of a file, as git has it."""
    done = subprocess.run(["git", "ls-files", "--stage", "--", the_name], cwd=ROOT, capture_output=True, text=True, check=True)
    the_line = done.stdout.strip()
    if not the_line:
        return None
    return the_line.split()[0]


def test_every_script_a_document_starts_is_executable():
    """`scripts/theta-backup.sh` is in the documents without `bash` in front."""
    the_names = the_scripts_the_documents_start()
    assert the_names, "the documents start at least one script on its own"
    for the_name in sorted(the_names):
        the_mode = the_mode_in_git(the_name)
        assert the_mode is not None, f"{the_name} is not in git"
        assert the_mode == "100755", f"{the_name} is {the_mode} in git, and a document starts it without `bash`"


@pytest.mark.parametrize("the_name", ["scripts/theta-backup.sh"])
def test_the_script_of_the_backup_is_executable(the_name):
    """The one the documents use the most."""
    assert the_mode_in_git(the_name) == "100755"

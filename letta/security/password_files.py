"""Passwords from files, as LETTA_ENCRYPTION_KEY_FILE does it already: `docker inspect` shows every variable of a container, but no file."""

from typing import Optional

MOST_BYTES = 4096


class PasswordFileError(SystemExit):
    """The program ends with one sentence. It names the setting, and never shows a value."""


def read_password_file(path: str, setting: str) -> str:
    """The file is one line of text. A line end after it doesn't count, spaces do. It stays as it is: the next start needs it, too."""
    try:
        with open(path, "rb") as file:
            content = file.read(MOST_BYTES + 1)
        text = content.decode("utf-8").removesuffix("\n")
    except OSError as error:
        raise PasswordFileError(f"{setting}: {path} can't be read ({error.strerror}).") from None
    except UnicodeDecodeError:
        raise PasswordFileError(f"{setting}: {path} isn't text.") from None
    if not text or len(content) > MOST_BYTES or any(c in text for c in "\r\n\0"):
        raise PasswordFileError(f"{setting}: {path} has to hold one line with the password, of at most {MOST_BYTES} bytes.")
    return text


def password_of(setting: str, value: Optional[str], path: Optional[str]) -> Optional[str]:
    """From the variable `setting` or from the file that `setting`_FILE names. With two different ones, nobody knows which one counts."""
    if not path:
        return value
    from_file = read_password_file(path, f"{setting}_FILE")
    if value and value != from_file:
        raise PasswordFileError(f"{setting} and {setting}_FILE name two different passwords. Set only one of them.")
    return from_file

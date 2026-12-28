"""Makes the passwords and the keys of the services, once at every start.

`theta-setup` runs first, as root with the right CHOWN and nothing else,
without a network. The folder `keys` holds one original of each secret,
which only root can read and which belongs into a backup; each service
gets the copies that it needs. A secret is never replaced: a new
password for an old database would lock everybody out.
"""

import json
import os
import re
import secrets
import sys
from pathlib import Path

SECRETS = ("encryption_key", "database_owner", "database_server", "database_audit", "redis", "admin")
WHO_GETS_WHAT = {
    "server": ("encryption_key", "database_server", "redis", "admin"),
    "migrate": ("encryption_key", "database_owner", "database_server", "database_audit"),
    "audit": ("database_audit",),
    "database": ("database_owner",),
    "redis": ("redis",),
}
FILE_MODE, ORIGINAL_MODE, FOLDER_MODE, ORIGINALS_MODE = 0o440, 0o400, 0o711, 0o700
# 64 hexadecimal characters: no character that SQL, a URL or a shell could read differently
THE_SHAPE = re.compile(r"[0-9a-f]{64}")
# the marker of a first start that was interrupted
BEGUN = ".begun"


def refuse(text):
    print(f"theta-setup: {text}", file=sys.stderr, flush=True)
    sys.exit(1)


def read_file(path):
    try:
        with open(path, "rb") as file:
            content = file.read()
    except OSError as error:
        refuse(f"{path.name} cannot be read ({error.strerror}).")
    try:
        return content.decode("ascii").removesuffix("\n")
    except UnicodeDecodeError:
        refuse(f"{path.name} is not text.")


def give_the_group(path, group):
    if group is None or os.geteuid() != 0:
        return
    try:
        os.chown(path, 0, group)
    except OSError as error:
        refuse(f"the group of {path.name} cannot be set ({error.strerror}).")


def write_file(path, text, mode, group):
    """The content and the mode first, then the group, and then the name, so a half written file never stands under the name of a secret."""
    new = path.with_name(path.name + ".new")
    handle = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(handle, text.encode("ascii"))
        os.fsync(handle)
    finally:
        os.close(handle)
    os.chmod(new, mode)
    give_the_group(new, group)
    os.replace(new, path)
    folder = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


def uids():
    try:
        given = json.loads(os.environ.get("THETA_UIDS", ""))
    except ValueError:
        refuse("THETA_UIDS is not JSON.")
    if not isinstance(given, dict):
        refuse("THETA_UIDS is not a JSON object.")
    numbers = {}
    for name in WHO_GETS_WHAT:
        number = given.get(name)
        if not isinstance(number, int) or isinstance(number, bool) or number < 0:
            refuse(f"THETA_UIDS has no user number for {name}.")
        numbers[name] = number
    return numbers


def new_secrets():
    names = [name for name in os.environ.get("THETA_NEW_SECRETS", "").split(",") if name]
    for name in names:
        if name not in SECRETS:
            refuse(f"THETA_NEW_SECRETS names {name}, which is not a secret of this version.")
    return names


def folders():
    """The folder of the secrets, and what stands in the six folders. Everything is looked at once here, so that no function has to look again."""
    place = os.environ.get("THETA_SECRETS", "")
    if not place:
        refuse("THETA_SECRETS is not set.")
    folder = Path(place)
    if not folder.is_dir():
        refuse(f"THETA_SECRETS ({folder}) is not a folder.")
    listing = {}
    for name in ("keys", *WHO_GETS_WHAT):
        path = folder / name
        if not path.is_dir():
            refuse(f"the folder {name} is missing.")
        try:
            entries = list(path.iterdir())
        except OSError as error:
            refuse(f"the folder {name} cannot be read ({error.strerror}).")
        files = {}
        for entry in entries:
            if entry.name.endswith(".new"):
                entry.unlink()  # what an interrupted start left behind: it is never used
                continue
            if entry.is_symlink():
                refuse(f"{name}/{entry.name} is a link.")
            if not entry.is_file():
                refuse(f"{name}/{entry.name} is not a file.")
            files[entry.name] = entry
        listing[name] = files
    return folder, listing


def missing_ones(listing, added):
    """The originals that are missing, and whether they may be made. Only a first start may make one: it writes the marker `keys/.begun` and removes it when all are there."""
    missing = [name for name in list(SECRETS) + list(added) if name not in listing["keys"]]
    if not missing:
        return []
    the_new = [name for name in missing if name in added]  # a new secret may always be made
    missing = [name for name in missing if name not in added]
    if not missing:
        return the_new
    if BEGUN in listing["keys"]:
        return missing + the_new
    if listing["keys"] or any(name in listing[who] for who in WHO_GETS_WHAT for name in missing):
        refuse(f"the original {', '.join(missing)} in the folder keys is missing, and it belongs in from the backup.")
    return missing + the_new


def main():
    numbers = uids()
    added = new_secrets()
    folder, listing = folders()
    keys = folder / "keys"
    wanted = list(SECRETS) + list(added)

    # the originals: made if they may be, and root's and only root's
    for name, path in listing["keys"].items():
        if name != BEGUN and not THE_SHAPE.fullmatch(read_file(path)):
            refuse(f"the original {name} is broken: it is not 64 hexadecimal characters.")
    missing = missing_ones(listing, added)
    if missing:
        if BEGUN not in listing["keys"]:
            write_file(keys / BEGUN, "", ORIGINAL_MODE, None)
        for name in missing:
            write_file(keys / name, secrets.token_hex(32), ORIGINAL_MODE, None)
    os.chmod(keys, ORIGINALS_MODE)
    give_the_group(keys, 0)
    for name in wanted:
        path = keys / name
        if path.exists():
            os.chmod(path, ORIGINAL_MODE)
            give_the_group(path, 0)
    marker = keys / BEGUN
    if marker.exists() and all((keys / name).exists() for name in wanted):
        marker.unlink()

    # the copies of the secrets that each service needs
    made = 0
    for name, gets in WHO_GETS_WHAT.items():
        path = folder / name
        os.chmod(path, FOLDER_MODE)
        give_the_group(path, numbers[name])
        for secret in gets:
            text = read_file(keys / secret)
            copy = path / secret
            if copy.exists() and read_file(copy) == text and copy.stat().st_mode & 0o777 == FILE_MODE:
                give_the_group(copy, numbers[name])
                continue
            write_file(copy, text, FILE_MODE, numbers[name])
            made += 1

    print(f"theta-setup: the secrets are in place, and {made} copies were written.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

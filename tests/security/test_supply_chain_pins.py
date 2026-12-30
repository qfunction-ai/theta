"""Supply-chain pins: the Dockerfile must not build from mutable upstream
state, and the product's Compose file must not either.

Every FROM and every COPY --from= of a foreign image carries a digest.
The version of Python is complete, and the two places that name it name
the same one. Nothing is loaded from the internet without a checksum.
In `deploy/compose.yaml` the database and Redis carry digests, and our
own image carries a version and never `latest`. The last stage ends as
the user 21001.
"""

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DOCKERFILE = (REPO / "Dockerfile").read_text()
COMPOSE = (REPO / "deploy" / "compose.yaml").read_text()


def test_base_images_are_digest_pinned():
    """Every FROM that pulls an upstream base carries an explicit @sha256:
    index digest (no tag-only base)."""
    froms = re.findall(r"^FROM\s+\S+", DOCKERFILE, flags=re.MULTILINE)
    assert froms, "no FROM lines found"
    for line in froms:
        if line == "FROM scratch":
            continue
        assert "@sha256:" in line, f"FROM without a digest pin: {line}"


def test_every_foreign_copy_carries_a_digest():
    """A COPY --from= of another image pulls that image: it needs the
    same digest pin as a FROM."""
    copies = re.findall(r"^COPY --from=(\S+)", DOCKERFILE, flags=re.MULTILINE)
    assert copies, "no COPY --from= lines found"
    for name in copies:
        if name in ("builder", "runtime"):
            continue
        assert "@sha256:" in name, f"COPY --from= without a digest pin: {name}"


def test_the_version_of_python_is_complete_and_the_same_in_both_places():
    """A bare major checks nothing: the patch version is part of the
    pin. And the two places that name the version name the same one."""
    versions = set(re.findall(r"(\d+\.\d+\.\d+)", DOCKERFILE))
    assert versions, "no version of Python in the Dockerfile"
    for version in versions:
        assert re.match(r"^\d+\.\d+\.\d+$", version), version
    installs = re.findall(r"uv python install (\S+)", DOCKERFILE)
    assert installs, "the Dockerfile must pin the interpreter with uv python install"
    for version in installs:
        assert re.fullmatch(r"\d+\.\d+\.\d+", version), f"the version must be complete, got {version}"
    assert len(set(installs)) == 1, f"the Dockerfile names more than one version: {installs}"
    # the places that name the version name the same one
    named = set(re.findall(r"3\.12\.\d+", DOCKERFILE))
    assert named == set(installs), f"the Dockerfile names {named}, and installs {installs}"


def test_nothing_is_loaded_from_the_internet_without_a_checksum():
    """A download that is not verified is a download of anything.

    A download names a URL; the name of a package in an `apt-get install`
    is not a download.
    """
    downloads = re.findall(r"^\s*(?:RUN\s+)?(?:curl|wget)\s+[^\n]*https?://[^\n]*", DOCKERFILE, re.M)
    assert not downloads, f"the image downloads something: {downloads}"


def test_the_compose_file_pins_the_database_and_redis():
    """The database and Redis are images of their own: they carry a
    digest, so a new tag cannot change what runs."""
    import yaml

    services = yaml.safe_load(COMPOSE)["services"]
    for name in ("theta-db", "theta-redis"):
        image = services[name]["image"]
        assert "@sha256:" in image, f"{name} has no digest pin: {image}"


def test_our_own_image_has_a_version_and_never_latest():
    import yaml

    services = yaml.safe_load(COMPOSE)["services"]
    image = services["theta-server"]["image"]
    assert ":latest" not in image, image
    assert re.search(r":[\w.]+", image), image


def test_the_last_stage_ends_as_the_server_s_user():
    """The image runs as the user of the server: not as root, and with a
    name that the image knows."""
    last = DOCKERFILE[DOCKERFILE.rindex("FROM ") :]
    assert "USER 21001:21001" in last, "the last stage does not end as the server's user"
    assert "USER root" not in last, "the last stage ends as root"
    assert "USER 0:0" not in last, "the last stage ends as root"


def test_the_image_has_no_node_and_no_collector():
    """Node, its tarball, the collector and gosu are gone with the single
    container: each of them is a container of its own, or nothing."""
    for gone in ("nodejs.org", "otel-collector", "gosu", "npm", "corepack"):
        assert gone not in DOCKERFILE, f"the image still carries {gone}"

"""The image never runs without authentication, whatever address it binds. A server from source may, on loopback."""

import os
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from letta.security import server_credentials
from letta.security.server_credentials import check_insecure_bind_host

ROOT = Path(__file__).resolve().parents[2]
HOSTS = ["127.0.0.1", "localhost", "::1", "0.0.0.0", None]


@pytest.fixture
def image(tmp_path, monkeypatch):
    file = tmp_path / "from-the-image"
    file.write_text("")
    monkeypatch.setattr(server_credentials, "THE_IMAGE_FILE", file)
    return file


@pytest.mark.parametrize("host", HOSTS)
def test_in_the_image_every_address_is_refused(image, host):
    with pytest.raises(RuntimeError, match="refused in the container.*Remove LETTA_SERVER_SECURE=false and set LETTA_SERVER_PASSWORD"):
        check_insecure_bind_host(host)


@pytest.mark.parametrize("host", HOSTS[:3])
def test_from_source_loopback_still_works(image, host):
    image.unlink()
    check_insecure_bind_host(host)


def test_a_file_that_can_not_be_looked_at_counts_as_there(monkeypatch):
    class Closed:
        def stat(self):
            raise PermissionError

    monkeypatch.setattr(server_credentials, "THE_IMAGE_FILE", Closed())
    assert server_credentials.runs_from_the_image()


def test_the_dockerfile_makes_exactly_this_file():
    """In the stage that becomes the image, and for root only."""
    last = (ROOT / "Dockerfile").read_text().split(" AS runtime")[1]
    path = re.escape("/etc/letta/from-the-image")
    assert re.search(rf"^    touch {path} ", last, re.M) and re.search(rf"chown root:root {path} ", last) and re.search(rf"chmod 0444 {path} ", last)
    assert str(server_credentials.THE_IMAGE_FILE) == "/etc/letta/from-the-image"


START = """
import sys
from pathlib import Path
from letta.security import server_credentials
server_credentials.THE_IMAGE_FILE = Path(sys.argv.pop(1))
sys.argv = ["letta", "server", *sys.argv[1:]]
from letta.main import app
app()
"""


@pytest.mark.parametrize("spelling", ["false", "False", "FALSE"])
def test_the_server_itself_ends_before_it_opens_a_port(image, tmp_path, spelling):
    """As `docker run --entrypoint python … -m letta.main server` starts it: without the start script."""
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = str(free.getsockname()[1])
    more = {"LETTA_SERVER_SECURE": spelling, "HOST": "127.0.0.1", "LETTA_DIR": str(tmp_path / "data")}
    command = [sys.executable, "-c", START, str(image), "--host", "127.0.0.1", "--port", port]
    done = subprocess.run(command, cwd=ROOT, env={**os.environ, **more}, capture_output=True, text=True, timeout=120)
    said = done.stdout + done.stderr
    assert done.returncode == 1 and "refused in the container" in said, said[-2000:]
    assert "Server running at" not in said


def _the_scripts_check(**settings):
    """The part of the start script that decides, as it stands there."""
    script = (ROOT / "letta/server/startup.sh").read_text()
    part = script[script.index("# The container never runs without authentication") : script.index("# Function to wait for PostgreSQL")]
    done = subprocess.run([shutil.which("sh"), "-euc", part + "\necho goes on"], env={"PATH": os.environ["PATH"], **settings}, capture_output=True, text=True)
    return done.returncode, done.stdout


@pytest.mark.parametrize("setting", ["LETTA_SERVER_SECURE", "SECURE"])
@pytest.mark.parametrize("spelling", ["false", "False", "FALSE"])
@pytest.mark.parametrize("host", ["127.0.0.1", "0.0.0.0"])
def test_the_start_script_ends_on_every_spelling(setting, spelling, host):
    code, said = _the_scripts_check(**{setting: spelling, "HOST": host})
    assert code == 1 and f"{setting}=false" in said and "LETTA_SERVER_PASSWORD" in said and "goes on" not in said


@pytest.mark.parametrize("settings", [{}, {"LETTA_SERVER_SECURE": "true"}, {"SECURE": "true"}, {"LETTA_SERVER_SECURE": "true", "SECURE": "true"}, {"SECURE": ""}])
def test_the_start_script_goes_on_with_authentication(settings):
    assert _the_scripts_check(HOST="0.0.0.0", **settings) == (0, "goes on\n")

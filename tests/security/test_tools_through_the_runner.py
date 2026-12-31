"""With THETA_TOOLS_SOCKET the server runs no tool itself: each one goes through the socket to the container for tools.

Every case runs with a stand-in for the runner, which starts the script as an ordinary process, so this works everywhere. As root on Linux the
important ones run a second time with the real runner and the real sandbox.
"""

import asyncio
import json
import logging
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from letta.schemas.enums import SandboxType
from letta.schemas.sandbox_config import LandlockSandboxConfig, SandboxConfig
from letta.schemas.tool import Tool
from letta.services.sandbox_config_manager import SandboxConfigManager
from letta.settings import file_persistence_settings, tool_settings

sys.path.insert(0, str(Path(__file__).parents[1] / "runner"))
from test_runner_client import BUSY, ENDED, REFUSED, REQUEST, TIME, TOO_MUCH, a_file, an_answer

AGENT = "agent-11111111-2222-4333-8444-555555555555"


def _as_the_tool(request, limit, folder):
    """What the runner does, without any protection."""
    folder.mkdir()
    (folder / "staging").mkdir()
    (folder / "script.py").write_text(request["script"])
    env = request["env"] | {
        "HOME": str(folder),
        "TMPDIR": str(folder),
        "LETTA_STAGING_DIR": str(folder / "staging"),
        "LETTA_SANDBOXED_TOOL_EXECUTION": "1",
    }
    if request.get("agent"):
        env["LETTA_AGENT_FILES_DIR"] = f"{file_persistence_settings.agent_files_dir}/{request['agent']}"
    try:
        ran = subprocess.run([sys.executable, "-I", "-u", "script.py"], env=env, cwd=folder, capture_output=True, timeout=limit)
    except subprocess.TimeoutExpired:
        return an_answer(TIME, -9)
    files = b"".join(
        a_file(str(p.relative_to(folder / "staging")), p.read_bytes()) for p in sorted((folder / "staging").rglob("*")) if p.is_file()
    )
    return an_answer(ENDED, ran.returncode, ran.stdout, ran.stderr, files)


class StandIn:
    def __init__(self, path, folder):
        self.path, self.folder, self.requests, self.heads, self.answer, self.open = str(path), folder, [], [], None, 0

    async def __aenter__(self):
        self._server = await asyncio.start_unix_server(self._one, self.path, limit=1 << 24)
        return self

    async def __aexit__(self, *_):
        self._server.close()
        os.unlink(self.path)

    async def _one(self, reader, writer):
        self.open += 1
        try:
            head = REQUEST.unpack(await reader.readexactly(REQUEST.size))
            self.heads.append(dict(zip(("seconds", "most_output", "most_errors", "most_files"), (head[2] / 1000, *head[3:6]))))
            self.requests.append(json.loads(await reader.readexactly(head[-1])))
            if callable(self.answer):
                answer = await self.answer(reader)
            else:
                answer = self.answer or await asyncio.to_thread(
                    _as_the_tool, self.requests[-1], head[2] / 1000, self.folder / f"{time.monotonic_ns()}-{len(self.requests)}"
                )
            writer.write(answer)
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            self.open -= 1
            writer.close()


@pytest.fixture
def place(tmp_path, monkeypatch):
    """The settings of a server, without its database."""
    import tempfile

    short = Path(tempfile.mkdtemp(dir="/tmp"))  # the path of a socket has to be short
    p = SimpleNamespace(
        files=tmp_path / "agent_files",
        short=short,
        socket=short / "s",
        tmp=tmp_path,
        variables={},
        config=LandlockSandboxConfig(timeout=20),
    )
    monkeypatch.setattr(tool_settings, "tools_socket", str(p.socket))
    monkeypatch.setattr(file_persistence_settings, "agent_files_dir", str(p.files))

    async def variables(self, **_):
        return p.variables

    async def config(self, **_):
        return p.stored()

    monkeypatch.setattr(SandboxConfigManager, "get_sandbox_env_vars_as_dict_async", variables)
    monkeypatch.setattr(SandboxConfigManager, "get_or_create_default_sandbox_config_async", config)
    p.stored = lambda: SandboxConfig(type=SandboxType.LANDLOCK, organization_id="org-1", config=p.config.model_dump())
    return p


def a_sandbox(place, source, args=None, agent=None, env=None):
    from letta.services.tool_sandbox.runner_sandbox import AsyncToolSandboxRunner

    name = source.split("def ", 1)[1].split("(")[0]
    tool = Tool(
        name=name,
        source_code=source,
        json_schema={
            "name": name,
            "parameters": {"properties": {k: {"type": "integer" if isinstance(v, int) else "string"} for k, v in (args or {}).items()}},
        },
    )
    user = SimpleNamespace(id="user-1", organization_id="org-1")
    return AsyncToolSandboxRunner(name, args or {}, user, tool_id=tool.id, agent_id=agent, tool_object=tool, sandbox_env_vars=env)


def run(place, body, answer=None):
    """`body(stand-in)`"""

    async def whole():
        async with StandIn(place.socket, place.tmp / "tools") as stand_in:
            (place.tmp / "tools").mkdir(exist_ok=True)
            stand_in.answer = answer
            return await asyncio.wait_for(body(stand_in), 60)

    return asyncio.run(whole())


# --- the same as today, for the caller ---------------------------------------------------------------------------------------


GREET = """
def greet(name: str) -> dict:
    import os, sys
    print("hello")
    print("to the errors", file=sys.stderr)
    return {"for": name, "key": os.environ["MY_KEY"]}
"""


@pytest.fixture(params=["stand-in", "real"])
def ask(request, place):
    """Runs one tool and gives back its result."""
    if request.param == "stand-in":

        def one(*args, **more):
            async def body(_):
                sandbox = a_sandbox(place, *args, **more)
                result = await sandbox.run()
                await sandbox.promote_staging_files()
                return result

            return run(place, body)

        yield one
        return
    from rig import ROOT, SERVER
    from test_tools_child import HAS_LANDLOCK, Real

    if not ROOT or not HAS_LANDLOCK:
        pytest.skip("the real one needs Linux, root and Landlock")
    folder = place.tmp / "runner"
    folder.mkdir()
    place.files.mkdir(mode=0o755)
    os.chown(place.files, SERVER, SERVER)
    runner = Real(folder, THETA_AGENT_FILES=place.files, LETTA_LANDLOCK_TCP_CONNECT_PORTS="443")
    tool_settings.tools_socket = str(runner.socket)

    def one(*args, **more):
        async def body():
            sandbox = a_sandbox(place, *args, **more)
            os.setresuid(-1, SERVER, 0)  # a call needs only the user that the runner expects
            try:
                result = await sandbox.run()
            finally:
                os.setresuid(0, 0, 0)
            await sandbox.promote_staging_files()
            return result

        return asyncio.run(body())

    yield one
    runner.end()


def test_a_result(ask):
    result = ask(GREET, {"name": "ü"}, env={"MY_KEY": "k-1"})
    assert (result.status, result.func_return) == ("success", {"for": "ü", "key": "k-1"}), result
    assert "".join(result.stdout).strip() == "hello" and "to the errors" in "".join(result.stderr)


def test_a_tool_that_fails(ask):
    result = ask("def fails():\n    return 1 / 0\n")
    assert result.status == "error" and "ZeroDivisionError" in result.func_return and "fails" in result.func_return


def test_a_tool_that_ends_itself(ask):
    result = ask("def ends():\n    import os\n    os._exit(3)\n")
    assert result.status == "error" and result.func_return


def test_the_time_is_over(ask, place):
    place.config.timeout = 1
    started = time.monotonic()
    with pytest.raises(TimeoutError, match=r"slow.* 1 second"):
        ask("def slow():\n    import time\n    time.sleep(30)\n")
    assert time.monotonic() - started < 6


WRITES = """
def writes(n: int):
    import os
    folder = os.environ["LETTA_STAGING_DIR"]
    os.makedirs(folder + "/deep/er")
    open(folder + "/deep/er/ü.txt", "w").write("x" * n)
    open(folder + "/.dot", "w").write("d")
    return sorted(os.listdir(os.environ.get("LETTA_AGENT_FILES_DIR", "/nowhere"))) if os.path.isdir(os.environ.get("LETTA_AGENT_FILES_DIR", "/nowhere")) else None
"""


def test_files_reach_the_folder_of_the_agent(ask, place):
    result = ask(WRITES, {"n": 5}, agent=AGENT)
    assert result.status == "success", result
    folder = place.files / AGENT
    assert (folder / "deep/er/ü.txt").read_text() == "xxxxx" and (folder / ".dot").read_text() == "d"
    assert ask(WRITES, {"n": 7}, agent=AGENT).status == "success" and (folder / "deep/er/ü.txt").read_text() == "xxxxxxx", (
        "a new one takes the place"
    )
    assert sorted(p.name for p in folder.rglob("*")) == [".dot", "deep", "er", "ü.txt"] and [p.name for p in place.files.iterdir()] == [
        AGENT
    ], "nothing else stays"


def test_without_an_agent_no_files(ask, place):
    ask("def tries():\n    import os\n    open(os.environ['LETTA_STAGING_DIR'] + '/a', 'w').write('x')\n")
    assert not place.files.exists() or not list(place.files.iterdir())


# --- what the server asks for --------------------------------------------------------------------------------------------------


FIELDS = {"script", "env", "agent", "network", "ports", "block_fork", "blocked_syscalls", "limits"}
NOTHING = "def nothing():\n    return None\n"


def _asked(place, **more):
    async def body(stand_in):
        await a_sandbox(place, NOTHING, **more).run()
        return stand_in.requests[0], stand_in.heads[0]

    return run(place, body)


def test_the_request(place, monkeypatch):
    monkeypatch.setattr(tool_settings, "tool_rlimit_nofile", 99)
    monkeypatch.setattr(tool_settings, "tool_rlimit_cpu_grace_seconds", 7)
    monkeypatch.setattr(tool_settings, "tool_output_max_stream_bytes", 12345)
    place.config.timeout = 17
    request, head = _asked(place, agent=AGENT)
    assert set(request) <= FIELDS and request["agent"] == AGENT and request.get("network", False) is False
    assert request.get("block_fork", True) is True and request["limits"]["nofile"] == 99 and request["limits"]["cpu"] == 24
    assert (
        request["limits"]["core"] == 0 and request["limits"]["fsize"] == tool_settings.tool_rlimit_fsize and "as" not in request["limits"]
    )
    assert (head["seconds"], head["most_output"], head["most_errors"]) == (17, 12345, 12345)
    assert 0 < head["most_files"] <= min(file_persistence_settings.max_total_size_bytes, 64 << 20)
    monkeypatch.setattr(tool_settings, "tool_rlimit_as_bytes", 1 << 30)
    request, head = _asked(place)
    assert request.get("agent") is None and head["most_files"] == 0 and request["limits"]["as"] == 1 << 30


def test_the_request_follows_the_configuration(place):
    place.config = LandlockSandboxConfig(
        allow_tcp_connect=True, allowed_tcp_connect_ports=[443], block_fork=False, blocked_syscalls=["personality"]
    )
    request, _ = _asked(place)
    assert (request["network"], request["ports"], request["block_fork"], request["blocked_syscalls"]) == (
        True,
        [443],
        False,
        ["personality"],
    )


def test_no_path_of_the_server_goes_to_the_tool(place):
    """The two folders have other places over there, and the runner sets them."""
    request, _ = _asked(place, agent=AGENT)
    assert str(place.files) not in json.dumps(request["env"])
    assert request["env"]["LETTA_AGENT_ID"] == AGENT


@pytest.mark.parametrize(
    "wrong",
    [{"allowed_read_paths": ["/"]}, {"allowed_write_paths": ["/data"]}, {"allowed_execute_paths": ["/data"]}, {"allow_tcp_bind": True}],
    ids=str,
)
def test_what_only_the_container_decides(place, wrong):
    """A stored configuration that wants more is refused with a sentence, and not silently run with less."""
    from letta.services.helpers.tool_execution_helper import SandboxRefusalError

    async def body(stand_in):
        place.config = LandlockSandboxConfig(**wrong)
        with pytest.raises(SandboxRefusalError, match=next(iter(wrong))):
            await a_sandbox(place, NOTHING).run()
        assert stand_in.requests == []

    run(place, body)


def test_the_server_writes_nothing_and_changes_no_user(place, monkeypatch):
    """No folder for the run, no change of an owner, and no question which user the server is."""
    import letta.services.tool_sandbox.landlock_sandbox as old

    def never(*_, **__):
        raise AssertionError("this belongs to the old way")

    monkeypatch.setattr(old, "decide_server_identity", never)
    for name in ("chown", "fchown"):
        monkeypatch.setattr(os, name, never)
    place.config.sandbox_dir = str(place.tmp / "sandbox")
    _asked(place)
    assert not (place.tmp / "sandbox").exists()


# --- when it doesn't work -----------------------------------------------------------------------------------------------------------


def _fails(place, answer, caplog, **more):
    async def body(_):
        with caplog.at_level(logging.DEBUG):
            return await a_sandbox(
                place, "def mine(word: str):\n    return word\n", {"word": "SECRET-ARG"}, env={"A_KEY": "SECRET-ENV"}, **more
            ).run()

    result = run(place, body, answer)
    assert result.status == "error" and "mine" in result.func_return and result.agent_state is None
    said = result.func_return + "".join(result.stderr) + caplog.text
    assert "SECRET-ENV" not in said and "SECRET-ARG" not in said
    return result.func_return


@pytest.mark.parametrize(
    "answer", [an_answer(REFUSED), b"", an_answer(magic=b"HTTP"), an_answer()[:9]], ids=["refused", "nothing", "no runner", "half"]
)
def test_an_answer_that_is_none(place, caplog, answer):
    async def as_it_is(_):
        return answer

    _fails(place, as_it_is, caplog)


def test_no_runner(place):
    async def body():
        return await a_sandbox(place, NOTHING).run()

    result = asyncio.run(body())
    assert result.status == "error" and "theta-tools" in result.func_return


def test_too_much_output(place, caplog):
    """The answer says the limit, as today."""
    text = _fails(place, an_answer(TOO_MUCH, -9, b"x" * 1000), caplog)
    assert str(tool_settings.tool_output_max_stream_bytes) in text


def test_all_places_are_taken(place, caplog, monkeypatch):
    from letta.services.tool_sandbox import runner_client

    real = runner_client.ToolsRunner.run

    async def impatient(self, *args, **more):
        return await real(self, *args, **{**more, "patience": 0.2})

    monkeypatch.setattr(runner_client.ToolsRunner, "run", impatient)
    _fails(place, an_answer(BUSY), caplog)


@pytest.mark.parametrize("output", [b"\xff\xfe\x00", b"plain text"], ids=repr)
def test_output_without_a_result(place, output):
    async def body(_):
        return await a_sandbox(place, NOTHING).run()

    result = run(place, body, an_answer(ENDED, 1, output, b"\xff Boom"))
    assert result.status == "error" and result.func_return


def test_a_cancelled_call_ends_the_tool(place):
    async def body(stand_in):
        async def waits(reader):
            await reader.read()
            return b""

        stand_in.answer = waits
        call = asyncio.create_task(a_sandbox(place, NOTHING).run())
        while not stand_in.requests:
            await asyncio.sleep(0.01)
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call
        await asyncio.sleep(0.1)
        assert stand_in.open == 0

    run(place, body)


# --- the files ---------------------------------------------------------------------------------------------------------------------------


def _files(place, *files, times=1):
    async def body(_):
        async def one():
            sandbox = a_sandbox(place, NOTHING, agent=AGENT)
            await sandbox.run()
            await sandbox.promote_staging_files()

        await asyncio.gather(*(one() for _ in range(times)))

    run(place, body, an_answer(ENDED, 0, files=b"".join(files)))
    folder = place.files / AGENT
    return {str(p.relative_to(folder)): p.read_bytes() for p in folder.rglob("*") if p.is_file()} if folder.exists() else {}


def test_the_limits_for_files_count(place, monkeypatch, caplog):
    monkeypatch.setattr(file_persistence_settings, "max_file_size_bytes", 100)
    monkeypatch.setattr(file_persistence_settings, "max_total_size_bytes", 250)
    got = _files(place, a_file("a", b"1" * 100), a_file("b", b"2" * 101), a_file("c", b"3" * 40), a_file("d", size=9999))
    assert got == {"a": b"1" * 100, "c": b"3" * 40}
    (place.files / AGENT / "old").write_bytes(b"o" * 100)
    assert "e" not in _files(place, a_file("e", b"4" * 90)), "what's there already counts, too"


def test_a_file_in_the_place_of_a_folder(place):
    """One that can't be written doesn't cost the others."""
    assert _files(place, a_file("a", b"1"), a_file("b/c", b"2")) == {"a": b"1", "b/c": b"2"}
    got = _files(place, a_file("a/x", b"3"), a_file("b", b"4"), a_file("good", b"5"))
    assert got["good"] == b"5" and got["a"] == b"1" and got["b/c"] == b"2"


def test_a_link_in_the_folder_of_the_agent_leads_nowhere(place):
    outside = place.tmp / "outside"
    outside.mkdir()
    (place.files / AGENT).mkdir(parents=True)
    (place.files / AGENT / "link").symlink_to(outside)
    _files(place, a_file("link/x", b"1"))
    assert list(outside.iterdir()) == []


def test_two_tools_of_one_agent_at_the_same_time(place):
    """Today they share one folder, and the one that ends first takes the other's files away."""
    place.config.timeout = 40
    many = [a_file(f"f{i}", b"x") for i in range(60)]
    assert len(_files(place, *many, times=8)) == 60


# --- the setting, and what a caller had before ---------------------------------------------------------------------------------


def test_the_variable_switches_it_on(monkeypatch):
    """Without this the server would go on running its tools itself, and nobody would notice. Whatever this machine's kernel can do."""
    from letta.settings import ToolSettings

    monkeypatch.setenv("THETA_TOOLS_SOCKET", "/run/theta-tools/s")
    monkeypatch.setattr(ToolSettings, "landlock_available", property(lambda _: False), raising=False)
    there = ToolSettings()
    assert (there.tools_socket, there.sandbox_type) == ("/run/theta-tools/s", SandboxType.LANDLOCK)
    monkeypatch.delenv("THETA_TOOLS_SOCKET")
    assert ToolSettings().tools_socket is None


def test_a_configuration_with_an_environment_of_its_own_is_refused(place):
    """As in the server's own sandbox. Otherwise the tool would run without the packages that it was promised."""
    from letta.services.helpers.tool_execution_helper import ToolVenvDisabledError

    place.config.use_venv = True

    async def body(stand_in):
        with pytest.raises(ToolVenvDisabledError):
            await a_sandbox(place, NOTHING).run()
        assert not stand_in.requests

    run(place, body)


@pytest.mark.parametrize("answer", [None, an_answer(REFUSED), an_answer(TOO_MUCH, -9)], ids=["fine", "refused", "too much"])
def test_the_result_names_its_configuration(place, answer):
    async def body(_):
        return await a_sandbox(place, NOTHING).run()

    assert run(place, body, answer).sandbox_config_fingerprint == place.stored().fingerprint()


def test_a_failure_reads_as_before(place):
    """The agent gets one line with the kind and the text of the error. The whole listing of Python is in the error output."""
    from letta.utils import get_friendly_error_msg

    async def body(_):
        return await a_sandbox(place, "def fails():\n    raise ValueError('no such table')\n").run()

    result = run(place, body)
    assert result.func_return == get_friendly_error_msg(
        function_name="fails", exception_name="ValueError", exception_message="no such table"
    )
    assert "Traceback" in "".join(result.stderr)


@pytest.mark.parametrize("breaks", [False, True])
@pytest.mark.parametrize("is_set", [True, False])
def test_the_folder_for_the_files_is_in_the_folder_of_all_agents(place, monkeypatch, breaks, is_set):
    """That one can be a disk of its own, and a file moves only within a disk. Nothing stays behind, also after an error."""
    from letta.services.tool_sandbox.base import AsyncToolSandboxBase
    from letta.settings import settings

    if not is_set:
        monkeypatch.setattr(file_persistence_settings, "agent_files_dir", None)
        monkeypatch.setattr(settings, "letta_dir", place.tmp)  # then it is LETTA_DIR/agent_files, which is the same folder here
    seen, real = [], AsyncToolSandboxBase.promote_staging_files

    async def looks(self, agent_state=None, staging_dir=None):
        seen.append(Path(staging_dir))
        assert (seen[0] / "a.txt").read_bytes() == b"x"
        if breaks:
            raise RuntimeError
        await real(self, agent_state, staging_dir=staging_dir)

    monkeypatch.setattr(AsyncToolSandboxBase, "promote_staging_files", looks)

    async def body(_):
        sandbox = a_sandbox(place, NOTHING, agent=AGENT)
        await sandbox.run()
        try:
            await sandbox.promote_staging_files()
        except RuntimeError:
            assert breaks

    run(place, body, an_answer(files=a_file("a.txt", b"x")))
    assert seen[0].parent == place.files and sorted(p.name for p in place.files.iterdir()) == [AGENT]
    assert (place.files / AGENT / "a.txt").exists() is not breaks


def test_a_file_that_does_not_come_is_in_the_log(place, caplog):
    async def body(_):
        sandbox = a_sandbox(place, NOTHING, agent=AGENT)
        await sandbox.run()
        await sandbox.promote_staging_files()

    with caplog.at_level(logging.WARNING):
        run(place, body, an_answer(files=a_file("a", b"x") + a_file("too/large", size=99 << 20)))
    assert "nothing" in caplog.text and (place.files / AGENT / "a").exists()


def test_the_packages_for_tools_are_found(place, monkeypatch):
    """Isolated Python reads no PYTHONPATH, so the script itself says where the operator's packages are."""
    packages = place.tmp / "extra-packages"
    packages.mkdir()
    (packages / "of_the_operator.py").write_text("ANSWER = 42\n")
    monkeypatch.setenv("PYTHONPATH", str(packages))

    async def body(_):
        return await a_sandbox(place, "def uses():\n    import of_the_operator\n    return of_the_operator.ANSWER\n").run()

    assert run(place, body).func_return == 42


@pytest.mark.parametrize("cut", [0, 3, 20, 40], ids=lambda n: f"{n} bytes after the marker")
def test_a_result_that_ends_in_the_middle(place, cut):
    """A tool can print the marker of a result, too. Then the call has failed, and nothing else happens."""
    from letta.services.tool_sandbox.base import AsyncToolSandboxBase

    output = AsyncToolSandboxBase.LOCAL_SANDBOX_RESULT_START_MARKER + (b"\0\0\0\x09" + b"0" * 32 + b"incomplete")[:cut]

    async def body(_):
        return await a_sandbox(place, NOTHING).run()

    result = run(place, body, an_answer(ENDED, 0, output))
    assert result.status == "error" and "nothing" in result.func_return and "corrupted" in result.func_return


def test_a_link_in_the_place_of_the_agents_folder(place, tmp_path):
    """The folder of the agent is never made in another way after the check has refused it."""
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    place.files.mkdir()
    (place.files / AGENT).symlink_to(elsewhere)

    async def body(stand_in):
        with pytest.raises(ValueError, match="symlink"):
            await a_sandbox(place, NOTHING, agent=AGENT).run()
        assert not stand_in.requests

    run(place, body)
    assert not list(elsewhere.iterdir()) and [p.name for p in place.files.iterdir()] == [AGENT]


# --- what the review found -----------------------------------------------------------------------------------------------------


def test_a_new_agent_can_write_its_first_file(ask, place):
    """The built-in tool looks for the folder of its agent, and refuses if it isn't there."""
    import inspect

    from letta.functions.function_sets import file_persistence

    source = inspect.getsource(file_persistence._agent_file_dir)
    result = ask(
        f"def first():\n    import os\n    from pathlib import Path\n{_indented(source)}\n    return str(_agent_file_dir(__import__('types').SimpleNamespace(id='x')))\n",
        agent=AGENT,
    )
    assert result.status == "success" and result.func_return.endswith(AGENT), result


def _indented(source):
    return "".join(f"    {line}" for line in source.splitlines(keepends=True))


@pytest.mark.parametrize("other", ["none", "e2b", "modal", "modal for this tool"])
def test_the_executor_asks_only_the_container(place, monkeypatch, other):
    """Also with the keys of a hosted sandbox: nobody would notice that the tools go somewhere else."""
    from letta.services.tool_executor.sandbox_tool_executor import SandboxToolExecutor

    monkeypatch.setenv("LETTA_ALLOW_UNSANDBOXED", "true")
    monkeypatch.setattr(tool_settings, "e2b_api_key", "x" if other == "e2b" else None)
    for name in ("modal_token_id", "modal_token_secret"):
        monkeypatch.setattr(tool_settings, name, "x" if other.startswith("modal") else None)

    async def as_it_is(self, tool, sandbox_config, actor):
        return sandbox_config, False

    monkeypatch.setattr(SandboxToolExecutor, "_resolve_sandbox_network", as_it_is)
    sandbox = a_sandbox(place, "def adds(a: int):\n    return a + 1\n", {"a": 41})
    if other == "modal for this tool":
        sandbox.tool.metadata_ = {"sandbox": "modal"}
    executor = SandboxToolExecutor(
        message_manager=None, agent_manager=None, block_manager=None, run_manager=None, passage_manager=None, actor=sandbox.user
    )

    async def body(stand_in):
        result = await executor.execute(
            function_name="adds",
            function_args={"a": 41},
            tool=sandbox.tool,
            actor=sandbox.user,
            agent_state=None,
            sandbox_config=place.stored(),
        )
        assert (result.status, result.func_return, len(stand_in.requests)) == ("success", 42, 1), result

    run(place, body)


@pytest.mark.parametrize(
    "result",
    [[1, 2], "no JSON", {"results": 1, "agent_state": {"id": 5}}, b"\xff\xfe", b"[" * 100_000],
    ids=["list", "text", "state", "bytes", "deep"],
)
def test_a_result_of_a_strange_form(place, result):
    """A tool can write between the markers what it likes. The call has failed then, with everything that belongs to it."""
    import hashlib

    from letta.services.tool_sandbox.base import AsyncToolSandboxBase

    raw = result if isinstance(result, bytes) else json.dumps(result).encode()
    marked = (
        AsyncToolSandboxBase.LOCAL_SANDBOX_RESULT_START_MARKER + len(raw).to_bytes(4, "big") + hashlib.md5(raw).hexdigest().encode() + raw
    )

    async def body(_):
        return await a_sandbox(place, NOTHING).run()

    got = run(place, body, an_answer(ENDED, 0, marked, b"said"))
    assert got.sandbox_config_fingerprint == place.stored().fingerprint() and got.agent_state is None
    assert got.status == "success" or (got.stderr == ["said"] and "corrupted" in got.func_return)


def test_a_tool_that_returns_and_fails(place):
    """The code counts, also if there is a result."""

    async def body(_):
        return await a_sandbox(place, "def both():\n    import atexit, os\n    atexit.register(lambda: os._exit(3))\n    return 5\n").run()

    result = run(place, body)
    assert (result.status, result.func_return) == ("error", 5)


def test_nothing_of_the_server_goes_to_the_tool(place, monkeypatch):
    monkeypatch.setenv("A_SECRET_OF_THE_SERVER", "not-for-tools")
    monkeypatch.setenv("TZ", "Asia/Tokyo")

    async def body(stand_in):
        await a_sandbox(place, NOTHING, env={"MINE": "for-tools"}).run()
        assert "for-tools" in json.dumps(stand_in.requests) and "not-for-tools" not in json.dumps(stand_in.requests)
        assert stand_in.requests[0]["env"]["TZ"] == "Asia/Tokyo", "only what stands on the list"

    run(place, body)


def test_only_the_server_can_look_into_the_folder_for_the_files_and_old_ones_go(place, monkeypatch):
    from letta.services.tool_sandbox.base import AsyncToolSandboxBase

    old, new = place.files / ".from-a-tool-old", place.files / ".from-a-tool-new"
    for folder in (old / "deep", new):
        folder.mkdir(parents=True)
    os.utime(old, (1, 1))
    seen = []

    async def looks(self, agent_state=None, staging_dir=None):
        seen.append(os.stat(staging_dir).st_mode & 0o777)

    monkeypatch.setattr(AsyncToolSandboxBase, "promote_staging_files", looks)

    async def body(_):
        sandbox = a_sandbox(place, NOTHING, agent=AGENT)
        await sandbox.run()
        await sandbox.promote_staging_files()

    run(place, body, an_answer(files=a_file("a", b"x")))
    assert seen == [0o700] and new.exists() and not old.exists(), "the new one belongs to a call that is still going on"


def test_what_a_tool_changes_in_its_agent_comes_back(place, monkeypatch):
    from letta.services.tool_sandbox import runner_sandbox

    changed = object()
    monkeypatch.setattr(runner_sandbox, "parse_stdout_best_effort", lambda _: (1, changed))
    monkeypatch.setattr(runner_sandbox, "ToolExecutionResult", SimpleNamespace)

    async def body(_):
        return await a_sandbox(place, NOTHING).run()

    assert run(place, body).agent_state is changed


# --- the places are for everybody ---------------------------------------------------------------------------------------------


def test_slow_tools_of_one_organization_leave_room_for_the_others(place, monkeypatch):
    monkeypatch.setattr(tool_settings, "tools_at_once_per_organization", 2)

    async def body(stand_in):
        async def slowly(reader):
            await asyncio.sleep(1)
            return an_answer(ENDED, 0, b"")

        stand_in.answer = slowly

        def one_for(organization):
            sandbox = a_sandbox(place, "def waits():\n    return 1\n")
            sandbox.user.organization_id = organization
            return asyncio.create_task(sandbox.run())

        greedy = [one_for("org-1") for _ in range(4)]
        await asyncio.sleep(0.4)
        assert stand_in.open == 2, "the other two have to wait"
        other = one_for("org-2")
        await asyncio.sleep(0.2)
        assert stand_in.open == 3, "the tool of the other organization waits, too"
        await asyncio.gather(*greedy, other)
        assert len(stand_in.requests) == 5, "each one got its turn"

    run(place, body)


def test_who_waits_too_long_for_a_place_is_told_why():
    from letta.services.tool_sandbox.runner_client import Shares, ToolsRunnerBusy

    async def body():
        shares = Shares()
        async with shares.a_place_for("org-1", 1):
            with pytest.raises(ToolsRunnerBusy, match="1 tools of this organization run already"):
                async with shares.a_place_for("org-1", 1, patience=0.05):
                    pass
        async with shares.a_place_for("org-1", 1, patience=0.05):
            pass
        assert not shares._of, "nothing is kept of an organization that runs no tool"

    asyncio.run(body())

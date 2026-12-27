"""One tool, all the way: a real server process with THETA_TOOLS_SOCKET, Postgres, and the route that runs a tool. What the posture and the start message say about it is here, too. Needs LETTA_TEST_PG_URI."""

import asyncio

from tests.security.test_restore_for_real import Real
from tests.security.test_tools_through_the_runner import StandIn, place  # noqa: F401

ADD = '''def add(a: int, b: int) -> int:
    """Adds.

    Args:
        a: one
        b: two
    """
    import os
    print(os.getcwd())
    return a + b
'''


def test_the_real_server(place, fresh_pg, tmp_path):  # noqa: F811
    server = Real(tmp_path, fresh_pg())
    server.env["THETA_TOOLS_SOCKET"] = str(place.socket)
    (tmp_path / "tools").mkdir()

    def use():
        server.start()
        return server.ask("/v1/tools/run", {"source_code": ADD, "args": {"a": 2, "b": 40}})

    async def whole():
        async with StandIn(place.socket, tmp_path / "tools") as stand_in:
            code, got = await asyncio.to_thread(use)
            assert code == 200 and (got["status"], got["tool_return"]) == ("success", "42"), got
            assert len(stand_in.requests) == 1 and str(tmp_path / "tools") in "".join(got["stdout"]), "it ran over there and not here"
            posture = (await asyncio.to_thread(server.ask, "/v1/admin/posture"))[1]
            assert (
                posture["tools_runner"] is True
                and posture["sandbox_executor"] == "landlock"
                and posture["sandbox_reduced_isolation"] is False
            )
            assert len(stand_in.requests) == 1, "looking whether it's there runs no tool"
            assert "theta-tools" in next(line for line in server.log().splitlines() if "Tool sandbox:" in line)

        posture = (await asyncio.to_thread(server.ask, "/v1/admin/posture"))[1]
        assert posture["tools_runner"] is False, "nobody is listening any more"
        code, got = await asyncio.to_thread(server.ask, "/v1/tools/run", {"source_code": ADD, "args": {"a": 2, "b": 40}})
        assert code == 200 and got["status"] == "error" and "theta-tools" in got["tool_return"], got

    try:
        asyncio.run(whole())
    finally:
        server.stop()

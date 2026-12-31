"""A server whose Redis is away at the start works with it as soon as it's there, and never with a stand-in in between."""

import asyncio

import pytest
import redis

from letta.data_sources import redis_client as the_module
from letta.data_sources.redis_client import AsyncRedisClient, NoopAsyncRedisClient, get_redis_client

pytestmark = pytest.mark.asyncio


@pytest.fixture
def a_new_server(monkeypatch):
    def with_the_settings(host, port):
        monkeypatch.setattr(the_module.settings, "redis_host", host)
        monkeypatch.setattr(the_module.settings, "redis_port", port)
        monkeypatch.setattr(the_module, "_client_instance", None)

    return with_the_settings


async def _a_small_redis(reader, writer):
    """It answers a PING, and says OK to everything else."""
    while line := await reader.readline():
        words = []
        for _ in range(int(line[1:])):
            await reader.readline()  # how long the word is
            words.append((await reader.readline()).strip().upper())
        writer.write(b"+PONG\r\n" if words[0] == b"PING" else b"+OK\r\n")
    writer.close()


async def test_one_that_was_away_is_used_when_it_is_there(a_new_server):
    server = await asyncio.start_server(_a_small_redis, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    server.close()
    await server.wait_closed()

    a_new_server("127.0.0.1", port)
    the_client = await asyncio.wait_for(get_redis_client(), 1)  # nobody waits for it
    assert type(the_client) is AsyncRedisClient
    with pytest.raises(redis.RedisError):
        await the_client.acquire_conversation_lock("a conversation", "a token")

    async with await asyncio.start_server(_a_small_redis, "127.0.0.1", port):
        assert await get_redis_client() is the_client
        assert await the_client.ping()
        assert await the_client.acquire_conversation_lock("a conversation", "a token") is not None
        await the_client.close()


async def test_none_that_is_configured(a_new_server):
    a_new_server(None, None)
    the_client = await get_redis_client()
    assert isinstance(the_client, NoopAsyncRedisClient) and await get_redis_client() is the_client


@pytest.mark.parametrize("is_there", [True, False])
async def test_the_start_says_whether_it_answers(a_new_server, caplog, is_there):
    from letta.server.rest_api.app import _say_whether_redis_answers

    server = await asyncio.start_server(_a_small_redis, "127.0.0.1", 0)
    a_new_server("127.0.0.1", server.sockets[0].getsockname()[1])
    if not is_there:
        server.close()
        await server.wait_closed()
    with caplog.at_level("INFO"):
        await _say_whether_redis_answers()
    assert ("Redis answers" in caplog.text) is is_there
    assert ("a message gets a 503" in caplog.text) is not is_there
    await (await get_redis_client()).close()
    server.close()

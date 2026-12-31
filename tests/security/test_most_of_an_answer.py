"""An app can name a model server of its own. Its answer mustn't fill the memory of the server that everybody uses."""

import asyncio
import gzip

import httpx
import pytest

from letta.errors import LLMServerError
from letta.llm_api import http_clients


@pytest.fixture(autouse=True)
def a_small_limit(monkeypatch):
    monkeypatch.setattr(http_clients, "MOST_OF_AN_ANSWER", 1 << 20)


def _a_server(pieces, **headers):
    """It gives out as many pieces as somebody takes."""
    given = []

    class Body(httpx.AsyncByteStream, httpx.SyncByteStream):
        def __iter__(self):
            for piece in pieces:
                given.append(piece)
                yield piece

        async def __aiter__(self):
            for piece in self:
                yield piece

    return httpx.MockTransport(lambda request: httpx.Response(200, stream=Body(), headers=headers)), given


FACTORIES = [http_clients.provider_async_http_client, http_clients.provider_async_httpx_client]


@pytest.mark.parametrize("factory", FACTORIES)
@pytest.mark.parametrize("in_pieces", [False, True])
def test_the_connection_ends_at_the_limit(factory, in_pieces):
    transport, given = _a_server([b"x" * 100_000] * 1000)

    async def ask():
        async with factory(transport=transport) as client:
            if not in_pieces:
                return await client.get("http://a-model/v1")
            async with client.stream("GET", "http://a-model/v1") as answer:
                async for _ in answer.aiter_lines():
                    pass

    with pytest.raises(http_clients.AnswerTooLargeError):
        asyncio.run(ask())
    assert len(given) < 15, "it read on"


def test_a_packed_answer_counts_as_it_is_unpacked():
    packed = gzip.compress(b"x" * (50 << 20))
    assert len(packed) < 1 << 20
    transport, _ = _a_server([packed[i : i + 4096] for i in range(0, len(packed), 4096)], **{"content-encoding": "gzip"})
    with pytest.raises(http_clients.AnswerTooLargeError), http_clients.provider_sync_http_client(transport=transport) as client:
        client.get("http://a-model/v1")


@pytest.mark.parametrize("factory", ["provider_async_anthropic_client", "provider_async_mistral_client"])
def test_the_same_holds_for_the_clients_of_the_other_kind(factory):
    """Some libraries bring httpx2. There a decoder gives out what it has unpacked in parts."""
    import httpx2

    packed = gzip.compress(b"x" * (50 << 20))

    class Body(httpx2.AsyncByteStream):
        def __init__(self, content):
            self.content = content

        async def __aiter__(self):
            yield self.content

    async def ask(content):
        client = getattr(http_clients, factory)()
        if not isinstance(client, httpx2.AsyncClient):
            pytest.skip("this one isn't an httpx2 client here")
        client._transport = httpx2.MockTransport(
            lambda request: httpx2.Response(200, stream=Body(content), headers={"content-encoding": "gzip"})
        )
        client._mounts = {}
        async with client:
            return (await client.get("http://a-model/v1")).content

    assert asyncio.run(ask(gzip.compress(b"abc" * 1000))) == b"abc" * 1000
    with pytest.raises(http_clients.AnswerTooLargeError):
        asyncio.run(ask(packed))


@pytest.mark.parametrize("packing", ["zstd", "br", "gzip, gzip", "deflate, br"])
def test_a_packing_that_can_hold_any_size_is_refused(packing):
    """One small piece of it can become gigabytes before anybody can count."""
    transport, given = _a_server([b"x" * 1000] * 5, **{"content-encoding": packing})
    asked = []
    inner = transport.handler
    transport.handler = lambda request: asked.append(request.headers["accept-encoding"]) or inner(request)
    with pytest.raises(LLMServerError, match="nobody asked for"), http_clients.provider_sync_httpx_client(transport=transport) as client:
        client.get("http://a-model/v1")
    assert not given and asked == ["gzip, deflate"]


def test_what_fits_comes_whole():
    packed = gzip.compress(b"abc" * 1000)
    transport, _ = _a_server([packed[:50], packed[50:]], **{"content-encoding": "gzip"})
    with http_clients.provider_sync_httpx_client(transport=transport) as client:
        assert client.get("http://a-model/v1").content == b"abc" * 1000


def test_no_question_to_a_model_server_goes_past_the_limit():
    """Every client for an address that an app can choose comes from http_clients.py."""
    import re
    from pathlib import Path

    letta = Path(http_clients.__file__).parents[1]
    its_own = {
        "llm_api/http_clients.py",
        "llm_api/google_ai_client.py",
        "llm_api/chatgpt_oauth_client.py",
        "schemas/providers/baseten.py",
        "schemas/providers/chatgpt_oauth.py",
    }  # fixed addresses
    found = {
        str(p.relative_to(letta))
        for folder in ("llm_api", "schemas/providers")
        for p in (letta / folder).rglob("*.py")
        if re.search(r"aiohttp|httpx\.(AsyncClient|Client|get|post|stream)\(", p.read_text())
    }
    assert found <= its_own, found - its_own


def test_a_prompt_that_cannot_hold_the_canary_is_not_built_again():
    """Else it would change with every message, and the model server would never know its beginning."""
    from types import SimpleNamespace

    from letta.schemas.enums import AgentType
    from tests.security.test_canary_order import _make_v3_agent

    agent = _make_v3_agent()
    agent.canary_checker.update_canary("CANARY-1")
    message = SimpleNamespace(role="system", content=[SimpleNamespace(text="a prompt")])
    agent.agent_state = SimpleNamespace(agent_type=AgentType.react_agent)
    assert not agent._the_canary_is_missing([message])
    agent.agent_state = SimpleNamespace(agent_type=AgentType.letta_v1_agent)
    assert agent._the_canary_is_missing([message]) and not agent._the_canary_is_missing([message]), "once for a request"

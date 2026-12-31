"""An app can name a model server of its own. Its answer mustn't fill the memory of the server that everybody uses."""

import asyncio
import gzip

import httpx
import pytest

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
        if re.search(r"httpx\.(AsyncClient|Client|get|post|stream)\((?!\")", p.read_text())
    }
    assert found <= its_own, found - its_own

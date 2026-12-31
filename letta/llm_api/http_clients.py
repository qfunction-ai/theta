"""HTTP clients for provider/model traffic: redirects are never
followed. A 3xx must not carry an app-configured or BYOK endpoint to
another host (the provider URL policy judges only the URL that was
configured, not wherever a redirect lands). The openai Default*
wrappers keep the SDK's own limits and timeouts; the bare httpx
variants serve the anthropic SDK, which takes httpx clients
directly."""

from openai import DefaultAsyncHttpxClient, DefaultHttpxClient

from letta.errors import LLMServerError, in_our_own_words
from letta.log import get_logger

logger = get_logger(__name__)

# An app can name a model server of its own. Without a limit, its answer could fill the memory that all others need too
MOST_OF_AN_ANSWER = 64 << 20


class AnswerTooLargeError(LLMServerError):
    the_text_is_our_own = True

    def __init__(self):
        super().__init__(f"The answer of the model server is larger than {MOST_OF_AN_ANSWER >> 20} MB, so the connection was closed.")


class _Counted:
    """Stands in for the decoder of a response. What counts is the text after the unpacking: a small packed one can become very large."""

    def __init__(self, decoder):
        self._decoder, self._left = decoder, MOST_OF_AN_ANSWER

    def _counted(self, data):
        if not isinstance(data, bytes):  # httpx2 gives it out in parts
            return map(self._counted, data)
        self._left -= len(data)
        if self._left < 0:
            logger.warning("The answer of a model server is too large. It was cut off, and the request failed.")
            raise AnswerTooLargeError()
        return data

    def decode(self, data: bytes):
        return self._counted(self._decoder.decode(data))

    def flush(self):
        return self._counted(self._decoder.flush())


# A piece of 64 KB in one of these is at most 66 MB. In others, such as zstd, it can be any number of gigabytes, before anybody could count
_PACKED = ("gzip", "deflate")


def _ask_for_these(request) -> None:
    request.headers["accept-encoding"] = ", ".join(_PACKED)


def _count(response) -> None:
    if response.headers.get("content-encoding", "identity").strip().lower() not in ("", "identity", *_PACKED):
        raise in_our_own_words(LLMServerError("The model server packed its answer in a way that nobody asked for."))
    response._decoder = _Counted(response._get_content_decoder())


async def _ask_for_these_async(request) -> None:
    _ask_for_these(request)


async def _count_async(response) -> None:
    _count(response)


_SYNC = {"request": [_ask_for_these], "response": [_count]}
_ASYNC = {"request": [_ask_for_these_async], "response": [_count_async]}


def provider_sync_http_client(**kwargs):
    """The sync client for the OpenAI-family SDKs."""
    return DefaultHttpxClient(follow_redirects=False, event_hooks=_SYNC, **kwargs)


def provider_async_http_client(**kwargs):
    """The async client for the OpenAI-family SDKs."""
    return DefaultAsyncHttpxClient(follow_redirects=False, event_hooks=_ASYNC, **kwargs)


def provider_sync_httpx_client(**kwargs):
    """The sync httpx client for SDKs that take one directly."""
    import httpx

    return httpx.Client(follow_redirects=False, event_hooks=_SYNC, **kwargs)


def provider_async_httpx_client(**kwargs):
    """The async httpx client for SDKs that take one directly."""
    import httpx

    return httpx.AsyncClient(follow_redirects=False, event_hooks=_ASYNC, **kwargs)


def _transport_kwargs(timeout=None, limits=None):
    """Optional overrides shared by the sync and async factories. Callers
    that managed their own timeouts/limits (the batch agent) pass them here
    so moving to the factory does not silently change their behaviour."""
    kwargs = {}
    if timeout is not None:
        kwargs["timeout"] = timeout
    if limits is not None:
        kwargs["limits"] = limits
    return kwargs


def provider_sync_anthropic_client(timeout=None, limits=None):
    """The sync client for the Anthropic SDK family: the SDK's own
    DefaultHttpxClient subclass keeps the SDK's keepalive and limit
    defaults while turning redirects off."""
    from anthropic import DefaultHttpxClient

    return DefaultHttpxClient(follow_redirects=False, event_hooks=_SYNC, **_transport_kwargs(timeout, limits))


def provider_async_anthropic_client(timeout=None, limits=None):
    """The async client for the Anthropic SDK family (same reasoning)."""
    from anthropic import DefaultAsyncHttpxClient

    return DefaultAsyncHttpxClient(follow_redirects=False, event_hooks=_ASYNC, **_transport_kwargs(timeout, limits))


def provider_async_mistral_client():
    """The async client for the Mistral SDK: its constructor takes any
    object satisfying its AsyncHttpClient protocol and otherwise builds a
    default httpx2.AsyncClient (mistralai 3.x depends on httpx2). The
    default is fine on redirects, but passing ours makes the guard
    explicit and keeps every provider path on a factory-built client: the
    SDK's retry and error wrapping are written against its own transport's
    exception types, so the client must be an httpx2 one."""
    import httpx2

    return httpx2.AsyncClient(follow_redirects=False, event_hooks=_ASYNC)

from letta.llm_api.http_clients import provider_async_httpx_client
from letta.log import get_logger
from letta.utils import smart_urljoin

logger = get_logger(__name__)


async def mistral_get_model_list_async(url: str, api_key: str) -> dict:
    url = smart_urljoin(url, "models")

    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    logger.debug("Requesting the model list")

    async with provider_async_httpx_client(timeout=30.0) as client:
        # TODO add query param "tool" to be true
        response = await client.get(url, headers=headers)
        response.raise_for_status()
        return response.json()

"""A request without tools carries neither `tools` nor `tool_choice`, not even as null.

vLLM 0.31 reads `"tool_choice": null` as "auto", and then an answer in a form isn't held to its form.
"""

import pytest

from letta.llm_api.openai_client import OpenAIClient
from letta.schemas.enums import AgentType
from letta.schemas.letta_message_content import TextContent
from letta.schemas.llm_config import LLMConfig
from letta.schemas.message import Message

A_TOOL = {"name": "look_up", "description": "d", "parameters": {"type": "object", "properties": {}}}


@pytest.mark.parametrize("the_server", ["vllm", "ollama", "openai"])
@pytest.mark.parametrize("tools", [None, [], [A_TOOL]])
def test_both_fields_come_together_or_not_at_all(the_server, tools):
    the_config = LLMConfig(
        model="a-model",
        model_endpoint_type=the_server,
        model_endpoint="http://localhost:8000",
        context_window=8192,
        tool_calling_mode="native",
    )
    the_body = OpenAIClient().build_request_data(
        agent_type=AgentType.letta_v1_agent,
        messages=[Message(role="user", content=[TextContent(text="ping")])],
        llm_config=the_config,
        tools=tools,
    )
    assert [name for name in ("tools", "tool_choice") if name in the_body] == (["tools", "tool_choice"] if tools else [])
    assert not tools or (the_body["tools"] and the_body["tool_choice"])

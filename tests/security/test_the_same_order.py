"""Equal agents give the model the same text: only the marker, the id and the time of the agent differ."""

import re

from tests.security import test_openai_surface_live as live

the_live_app = live.the_live_app
the_live_identity = live.the_live_identity
the_live_registry = live.the_live_registry
the_live_world = live.the_live_world
the_stub_model_server = live.the_stub_model_server
the_vllm_world = live.the_vllm_world

LABELS = ("persona", "human", "case", "zone", "alpha", "notes")
A_TOOL = "def {0}(word: str) -> str:\n    '''Does {0}.\n\n    Args:\n        word (str): a word\n    '''\n    return word\n"


def _what_the_model_reads(the_world, name, tools):
    body = {
        "name": name,
        "model": "vllm/the-stub",
        "memory_blocks": [{"label": a, "value": f"value of {a}"} for a in LABELS],
        "tool_ids": tools,
        "include_base_tools": False,
    }
    template = live._the_call(the_world, "GET", f"/v1/agents/{live._a_vllm_agent(the_world)}").json()
    body |= {"llm_config": template["llm_config"], "embedding_config": template["embedding_config"]}
    body.pop("model")
    answer = live._the_call(the_world, "POST", "/v1/agents/", json=body)
    assert answer.status_code == 200, answer.text[:900]
    live._STATE.requests, live._STATE.answers = [], [{"text": "a word"}] * 9
    live._ask(the_world, answer.json()["id"], "native plain", "hello")
    request = live._STATE.requests[-1]
    system = re.sub(r"CANARY-\S+|agent-[0-9a-f-]{36}|\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [AP]M", "…", request["messages"][0]["content"])
    return system, [a["function"]["name"] for a in request["tools"]]


def test_equal_agents_give_the_model_the_same_text(the_vllm_world):
    tools = []
    for name in ("zebra", "ant", "mole", "bee", "yak"):
        answer = live._the_call(the_vllm_world, "POST", "/v1/tools/", json={"source_code": A_TOOL.format(name)})
        assert answer.status_code == 200, answer.text[:900]
        tools.append(answer.json()["id"])
    seen = [_what_the_model_reads(the_vllm_world, f"agent {i}", tools[i:] + tools[:i]) for i in range(4)]
    assert all(one == seen[0] for one in seen)
    assert seen[0][1] == sorted(seen[0][1]) and len(seen[0][1]) == 5

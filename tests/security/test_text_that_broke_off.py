"""A text that the model server broke off is no answer, and what it wrote in another form goes nowhere."""

import json

import pytest

from tests.security import test_openai_surface_live as live

the_live_app = live.the_live_app
the_live_identity = live.the_live_identity
the_live_registry = live.the_live_registry
the_live_world = live.the_live_world
the_stub_model_server = live.the_stub_model_server
the_vllm_world = live.the_vllm_world

THE_ROUTES = ("native plain", "native stream", "surface plain", "surface stream")
THE_TEXT = "half-a-text that nobody finished"
A_FORM = {
    "id": "x",
    "created": 1,
    "model": "m",
    "choices": [{"index": 0, "finish_reason": 12, "message": {"role": "assistant", "content": THE_TEXT}}],
}


def the_turn(the_world, the_route, answers=None, raw=None):
    """The status, everything the caller sees, and the run."""
    the_agent = live._a_vllm_agent(the_world)
    live._STATE.requests, live._STATE.answers, live._STATE.a_raw_answer = [], (answers or [{"text": "a word"}]) * 9, raw
    try:
        the_status, the_seen = live._ask(the_world, the_agent, the_route, "hello")
    finally:
        live._STATE.a_raw_answer = None
    (the_run,) = live._the_run_row(the_agent)
    return the_agent, the_status, the_seen, the_run


def it_failed(the_world, the_route, the_agent, the_status, the_seen, the_run):
    assert (the_run.status, the_run.stop_reason) == ("failed", "llm_api_error")
    if the_route.endswith("plain"):
        assert the_status >= 500, (the_status, the_seen[-600:])
    else:
        assert "An error occurred with the LLM request." in the_seen, the_seen[-600:]
    assert "half-a-text" not in json.dumps(the_run.metadata_)
    assert not [a_row for a_row in live._the_messages_of(the_agent) if "half-a-text" in str(a_row.content)], "it is stored"
    live._STATE.answers = [{"text": "all is well"}]
    the_status, the_seen = live._ask(the_world, the_agent, the_route, "and now?")
    assert the_status == 200 and "all is well" in the_seen, the_seen[-600:]


@pytest.mark.parametrize("the_route", THE_ROUTES)
@pytest.mark.parametrize("the_reason", ["abort", "error", "content_filter", "repetition", "a word of tomorrow"])
def test_a_text_that_broke_off(the_vllm_world, the_route, the_reason):
    the_turns = the_turn(the_vllm_world, the_route, [{"text": THE_TEXT, "finish": the_reason, "pieces": 5}])
    it_failed(the_vllm_world, the_route, *the_turns)


@pytest.mark.parametrize("the_route", ["native stream", "surface stream"])
@pytest.mark.parametrize("what_comes", ["no reason and no count", "nothing", "a page"])
def test_a_stream_without_an_end(the_vllm_world, the_route, what_comes):
    if what_comes == "no reason and no count":
        the_turns = the_turn(the_vllm_world, the_route, [{"text": THE_TEXT, "finish": None, "tokens": 0, "pieces": 5}])
    else:
        the_turns = the_turn(the_vllm_world, the_route, raw=(200, b"" if what_comes == "nothing" else b"<html>half-a-text</html>"))
    it_failed(the_vllm_world, the_route, *the_turns)


@pytest.mark.parametrize("the_route", ["native plain", "surface plain"])
@pytest.mark.parametrize(
    "the_body", [b"", b"<html>half-a-text</html>", json.dumps(A_FORM).encode(), b'{"choices": "half-a-text"}', b'["half-a-text"]']
)
def test_a_whole_answer_in_another_form(the_vllm_world, the_route, the_body):
    the_turns = the_turn(the_vllm_world, the_route, raw=(200, the_body))
    it_failed(the_vllm_world, the_route, *the_turns)
    assert "half-a-text" not in the_turns[2] and "input_value" not in the_turns[2], the_turns[2]


@pytest.mark.parametrize("the_route", ["native plain", "surface plain"])
def test_a_whole_answer_without_a_reason_is_complete(the_vllm_world, the_route):
    _, the_status, the_seen, the_run = the_turn(the_vllm_world, the_route, [{"text": "all of it", "finish": None}])
    assert the_status == 200 and "all of it" in the_seen and (the_run.status, the_run.stop_reason) == ("completed", "end_turn")

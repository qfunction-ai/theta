"""A run in the background ends with the same words as the same run of a plain request."""

import pytest

from letta.settings import settings
from tests.security import test_openai_surface_live as live
from tests.security.test_error_words import _send_it

the_live_app = live.the_live_app
the_live_identity = live.the_live_identity
the_live_registry = live.the_live_registry
the_live_world = live.the_live_world
the_stub_model_server = live.the_stub_model_server
the_vllm_world = live.the_vllm_world

_A_CUT_CALL = {"calls": [("core_memory_append", '{"label": "human", "content": "10.20.30.4')], "finish": "length"}


@pytest.mark.parametrize("the_way", ["native plain", "async"])
@pytest.mark.parametrize(
    "what_happens, the_end",
    [
        ("a complete answer", ("completed", "end_turn")),
        ("a call that was cut off", ("failed", "max_tokens_exceeded")),
        ("the model server fails", ("failed", "llm_api_error")),
        ("the time of the run is over", ("failed", "max_wall_clock_exceeded")),
    ],
)
def test_both_ways_end_alike(the_vllm_world, monkeypatch, the_way, what_happens, the_end):
    the_agent = live._a_vllm_agent(the_vllm_world)
    live._STATE.requests, live._STATE.answers = [], [{"text": "a word"}] * 9
    if what_happens == "a call that was cut off":
        live._STATE.answers = [_A_CUT_CALL] * 9
    elif what_happens == "the model server fails":
        monkeypatch.setattr(live._STATE, "a_raw_answer", live._a_failure(500, "a failure"))
    elif what_happens == "the time of the run is over":
        monkeypatch.setattr(settings, "run_wall_clock_seconds", 1)
        live._STATE.answers = [{"text": "a word", "seconds": 3}] * 9
    _send_it(the_vllm_world, the_agent, the_way)
    (the_run,) = live._the_run_row(the_agent)
    assert (the_run.status, the_run.stop_reason) == the_end

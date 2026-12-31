"""A tool brings its own schema for its arguments: the title in it is only a title."""

import asyncio
import subprocess
import sys

import pytest

from letta.schemas.tool import Tool
from letta.services.tool_sandbox.local_sandbox import AsyncToolSandboxLocal

A_PART = {"type": "object", "properties": {"number": {"type": "integer"}}, "required": ["number"]}


def the_tool_runs(schema, args, source):
    tool = Tool(
        id="tool-11111111-1111-4111-8111-111111111111", name="the_tool", args_json_schema=schema, source_code=source, tool_type="custom"
    )
    tool.json_schema = {"name": "the_tool", "description": "", "parameters": {k: v for k, v in schema.items() if k != "title"}}
    sandbox = AsyncToolSandboxLocal(tool_name="the_tool", args=args, user=None, tool_id=tool.id, tool_object=tool)
    script = asyncio.run(sandbox.generate_execution_script(agent_state=None))
    return subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("title", [None, "the_answer", "TheAnswer", "Two words; and more", ""])
def test_any_title_or_none(title):
    schema = {
        "type": "object",
        "properties": {"count": {"type": "integer"}, "word": {"type": "string", "default": None}},
        "required": ["count"],
    }
    if title is not None:
        schema["title"] = title
    done = the_tool_runs(
        schema, {"count": "3"}, "import sys\n\ndef the_tool(count, word=None):\n    print(f'count {count + 1}', file=sys.stderr)\n"
    )
    assert done.returncode == 0 and "count 4" in done.stderr, done.stderr[-900:]


def test_a_schema_with_parts():
    schema = {
        "type": "object",
        "$defs": {"part": A_PART},
        "properties": {"parts": {"type": "array", "items": {"$ref": "#/$defs/part"}}},
        "required": ["parts"],
    }
    source = "import sys\n\ndef the_tool(parts):\n    print('sum', sum(a.number for a in parts), file=sys.stderr)\n"
    done = the_tool_runs(schema, {"parts": [{"number": 2}, {"number": 3}]}, source)
    assert done.returncode == 0 and "sum 5" in done.stderr, done.stderr[-900:]


def test_a_wrong_argument_is_refused():
    schema = {"type": "object", "properties": {"count": {"type": "integer"}}, "required": ["count"]}
    done = the_tool_runs(schema, {"count": "three"}, "def the_tool(count):\n    pass\n")
    assert done.returncode != 0 and "valid integer" in done.stderr

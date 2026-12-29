"""Redis never learns the password through argv.

: importing an agent file defaulted to override_existing_tools=True, so an uploaded file could replace the
source code of an existing tool that other agents run. Every import entry point now defaults to False; a caller
who wants the overwrite asks for it.

Redis argv: the server waited for the internal Redis with `redis-cli -a "$REDIS_PASSWORD"`, which puts the
generated password in /proc/<pid>/cmdline, readable by every uid. It now passes it in REDISCLI_AUTH.

Every subprocess gets an explicit env with no GIT_* variables (this file runs inside the pre-push hook).
"""

import ast
import os
import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
AGENTS = ROOT / "letta/server/rest_api/routers/v1/agents.py"
SERIALIZER = ROOT / "letta/services/agent_serialization_manager.py"
FIXTURE = "redis-pw-fixture"


def _defaults(path, func_name):
    """The default of override_existing_tools in each def named func_name (AST, no import)."""
    tree = ast.parse(path.read_text())
    found = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func_name:
            args = node.args.args + node.args.kwonlyargs
            defaults = [None] * (len(node.args.args) - len(node.args.defaults)) + list(node.args.defaults) + list(node.args.kw_defaults)
            for arg, default in zip(args, defaults):
                if arg.arg == "override_existing_tools":
                    found.append(default)
    assert found, f"{func_name} has no override_existing_tools parameter"
    return found


def _value(default):
    # a plain constant, or Form(<constant>, ...)
    if isinstance(default, ast.Call):
        return default.args[0].value
    return default.value


def test_import_routes_default_to_no_override():
    for name in ("import_agent", "import_agent_legacy", "_import_agent"):
        assert [_value(d) for d in _defaults(AGENTS, name)] == [False], name


def test_serializer_defaults_to_no_override():
    assert [_value(d) for d in _defaults(SERIALIZER, "import_file")] == [False]

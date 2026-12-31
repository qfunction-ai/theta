"""The schema of a tool's arguments comes from a caller. It can refer to its own parts, and to nothing outside."""

import json
import sys

import pytest

from letta.services.helpers.tool_execution_helper import add_imports_and_pydantic_schemas_for_args

A_PART = {"type": "object", "properties": {"b": {"type": "string"}}}


def _with(reference, **more):
    return {"type": "object", "title": "Args", "properties": {"a": reference}, **more}


@pytest.mark.parametrize("name", ["$defs", "definitions"])
def test_its_own_parts_work(name):
    code = add_imports_and_pydantic_schemas_for_args(_with({"$ref": f"#/{name}/Part"}, **{name: {"Part": A_PART}}))
    assert "class Part" in code and "class ThetaToolArguments" in code


@pytest.mark.parametrize("name", ["$defs", "definitions"])
def test_a_part_cannot_take_the_name_of_the_whole(name):
    with pytest.raises(ValueError, match="can't have a part named ThetaToolArguments"):
        add_imports_and_pydantic_schemas_for_args(_with({"$ref": f"#/{name}/ThetaToolArguments"}, **{name: {"ThetaToolArguments": A_PART}}))


@pytest.mark.parametrize(
    "form", ["{0}", "{0}#/part", "file://{0}#/part", "../../../../../../../../../..{0}#/part", "by id", "deep", "in a list"]
)
def test_nothing_outside_is_opened(tmp_path, form):
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"title": "Outside", "part": A_PART | {"title": "of-the-server"}, "secret": "of-the-server", **A_PART}))
    if form == "by id":
        schema = _with({"$ref": "outside.json#/part"}, **{"$id": f"file://{tmp_path}/mine.json"})
    elif form == "deep":
        schema = _with(
            {"$ref": "#/$defs/Part"}, **{"$defs": {"Part": {"type": "object", "properties": {"c": {"$ref": f"{outside}#/secret"}}}}}
        )
    elif form == "in a list":
        schema = _with({"anyOf": [{"type": "string"}, {"type": "array", "items": {"$ref": str(outside)}}]})
    else:
        schema = _with({"$ref": form.format(outside)})
    opened = []
    watching = [True]
    sys.addaudithook(lambda event, args: opened.append(args[0]) if watching[0] and event == "open" and "outside" in str(args[0]) else None)
    try:
        with pytest.raises(ValueError, match="its own parts") as error:
            add_imports_and_pydantic_schemas_for_args(schema)
    finally:
        watching[0] = False
    assert not opened and "of-the-server" not in str(error.value)


@pytest.mark.parametrize("address", ["http://127.0.0.1:9/x.json", "https://example.com/x.json#/a"])
def test_no_address_is_asked(address):
    asked = []
    watching = [True]
    sys.addaudithook(lambda event, args: asked.append(args) if watching[0] and event in ("socket.connect", "socket.getaddrinfo") else None)
    try:
        with pytest.raises(ValueError, match="its own parts"):
            add_imports_and_pydantic_schemas_for_args(_with({"$ref": address}))
    finally:
        watching[0] = False
    assert not asked

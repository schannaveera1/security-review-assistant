"""JSON-schema helpers for local models.

``strict_schema`` produces a self-contained schema for Ollama's ``format``
parameter: ``$ref``s inlined (no reliance on $defs support in the grammar
converter), every property required (Optional fields become nullable, so a
small model can't "forget" a field), no extra properties.

``schema_brief`` renders the same model as a readable outline with field
descriptions. Grammar-constrained decoding forces the *shape* of the output,
but the model never sees the schema's descriptions — so we put the brief in
the prompt to tell it what each field means.
"""

from __future__ import annotations

import types
import typing
from typing import Any, Literal, Union, get_args, get_origin

from pydantic import BaseModel

_DROP_KEYS = {"title", "default", "examples"}


def strict_schema(model: type[BaseModel]) -> dict[str, Any]:
    raw = model.model_json_schema()
    defs = raw.pop("$defs", {})

    def resolve(node: Any, stack: tuple[str, ...] = ()) -> Any:
        if isinstance(node, list):
            return [resolve(n, stack) for n in node]
        if not isinstance(node, dict):
            return node
        if "$ref" in node:
            name = node["$ref"].rsplit("/", 1)[-1]
            if name in stack:
                raise ValueError(f"recursive schema reference {name!r} is not supported")
            merged = {**defs[name], **{k: v for k, v in node.items() if k != "$ref"}}
            return resolve(merged, stack + (name,))
        out = {k: resolve(v, stack) for k, v in node.items() if k not in _DROP_KEYS}
        if out.get("type") == "object" and "properties" in out:
            out["required"] = list(out["properties"].keys())
            out["additionalProperties"] = False
        return out

    return resolve(raw)


def schema_brief(model: type[BaseModel]) -> str:
    lines: list[str] = []
    _brief(model, lines, indent=0, seen=set())
    return "\n".join(lines)


def _brief(model: type[BaseModel], lines: list[str], indent: int, seen: set[type]) -> None:
    pad = "  " * indent
    for name, field in model.model_fields.items():
        label, nested = _type_label(field.annotation)
        desc = f" — {field.description}" if field.description else ""
        lines.append(f"{pad}- {name}: {label}{desc}")
        if nested is not None and nested not in seen:
            _brief(nested, lines, indent + 1, seen | {nested})


def _type_label(tp: Any) -> tuple[str, type[BaseModel] | None]:
    origin = get_origin(tp)
    if origin is Literal:
        return "one of " + " | ".join(f'"{a}"' for a in get_args(tp)), None
    if origin in (Union, types.UnionType):
        args = [a for a in get_args(tp) if a is not type(None)]
        label, nested = _type_label(args[0]) if len(args) == 1 else (" or ".join(_type_label(a)[0] for a in args), None)
        return f"{label} or null", nested
    if origin in (list, typing.List):
        inner, nested = _type_label(get_args(tp)[0])
        return f"list of {inner}", nested
    if origin is dict:
        return "object", None
    if isinstance(tp, type) and issubclass(tp, BaseModel):
        return f"object ({tp.__name__}) with:", tp
    return {str: "string", int: "integer", float: "number", bool: "boolean"}.get(tp, getattr(tp, "__name__", str(tp))), None


_NO_FILL = object()


def fill_missing_text(model: type[BaseModel], data: Any) -> Any:
    """Fill *missing required* str/list/Optional fields with empty values, recursively.

    Used only after a repair turn fails. Integers, enums, booleans, and code
    locations (``CodeRef``) are never invented, so validation still fails for
    anything that would need real content, and the evidence firewall still
    rejects locations that don't exist.
    """
    from ..schemas import CodeRef, ValidatedRef

    if not isinstance(data, dict) or model in (CodeRef, ValidatedRef):
        return data
    out = dict(data)
    for name, field in model.model_fields.items():
        if name not in out:
            if not field.is_required():
                continue
            filler = _filler(field.annotation)
            if filler is _NO_FILL:
                continue
            out[name] = filler
        out[name] = _descend(field.annotation, out[name])
    return out


def _filler(tp: Any) -> Any:
    origin = get_origin(tp)
    if origin in (Union, types.UnionType) and type(None) in get_args(tp):
        return None
    if origin in (list, typing.List):
        return []
    if tp is str:
        return ""
    return _NO_FILL


def _descend(tp: Any, value: Any) -> Any:
    origin = get_origin(tp)
    if origin in (Union, types.UnionType):
        args = [a for a in get_args(tp) if a is not type(None)]
        return _descend(args[0], value) if len(args) == 1 and value is not None else value
    if origin in (list, typing.List) and isinstance(value, list):
        inner = get_args(tp)[0]
        return [_descend(inner, v) for v in value]
    if isinstance(tp, type) and issubclass(tp, BaseModel):
        return fill_missing_text(tp, value)
    return value

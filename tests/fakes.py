"""Scripted stand-in for ClaudeClient (same .turn() contract, no network)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, Callable

from pydantic import BaseModel


def text_block(text: str):
    return SimpleNamespace(type="text", text=text)


def tool_block(name: str, args: dict, block_id: str):
    return SimpleNamespace(type="tool_use", id=block_id, name=name, input=args)


def thinking_block(text: str):
    return SimpleNamespace(type="thinking", thinking=text, signature="sig")


def message(content: list, stop_reason: str = "end_turn", stop_details=None):
    usage = SimpleNamespace(input_tokens=100, output_tokens=50, cache_read_input_tokens=10)
    return SimpleNamespace(content=content, stop_reason=stop_reason, stop_details=stop_details, usage=usage)


def final(model: BaseModel | dict | str):
    if isinstance(model, BaseModel):
        payload = model.model_dump_json()
    elif isinstance(model, dict):
        payload = json.dumps(model)
    else:
        payload = model
    return message([thinking_block("summarized reasoning"), text_block(payload)])


def tool_turn(*calls: tuple[str, dict]):
    blocks = [tool_block(name, args, f"tu_{i}_{name}") for i, (name, args) in enumerate(calls)]
    return message(blocks, stop_reason="tool_use")


@dataclass
class FakeClient:
    """``script[agent]`` is a list of messages (or callables taking the request kwargs)."""

    script: dict[str, list[Any]]
    calls: dict[str, list[dict]] = field(default_factory=dict)

    def turn(self, *, settings, system, messages, tools, tool_choice, output_schema):
        agent = settings.agent
        record = {"system": system, "messages": list(messages), "tools": tools, "tool_choice": tool_choice, "schema": output_schema}
        self.calls.setdefault(agent, []).append(record)
        queue = self.script.get(agent)
        if not queue:
            raise AssertionError(f"FakeClient: no scripted turn left for agent {agent!r}")
        item = queue.pop(0)
        return item(record) if isinstance(item, Callable) else item

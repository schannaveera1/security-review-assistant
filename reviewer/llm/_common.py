"""Provider-neutral pieces of the agent loop: errors, usage, tool execution."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

from pydantic import ValidationError

Emit = Callable[[dict[str, Any]], None]


class AgentRefused(Exception):
    def __init__(self, agent: str, category: str | None, explanation: str | None):
        self.agent = agent
        self.category = category
        self.explanation = explanation
        super().__init__(f"{agent} was declined by the model (category={category}): {explanation or ''}")


class AgentOutputError(Exception):
    pass


@dataclass
class AgentUsage:
    turns: int = 0
    tool_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0

    def add(self, usage: Any) -> None:
        if usage is None:
            return
        self.input_tokens += int(getattr(usage, "input_tokens", 0) or 0)
        self.output_tokens += int(getattr(usage, "output_tokens", 0) or 0)
        self.cache_read_tokens += int(getattr(usage, "cache_read_input_tokens", 0) or 0)


@dataclass
class AgentResult:
    output: Any
    usage: AgentUsage = field(default_factory=AgentUsage)


class ToolBox(Protocol):
    def definitions(self) -> list[dict[str, Any]]: ...
    def execute(self, name: str, args: dict[str, Any]) -> tuple[str, bool]: ...


def execute_tool(
    *, agent: str, tools: ToolBox | None, name: str, args: dict[str, Any], step: int, emit: Emit, max_chars: int,
) -> tuple[str, bool]:
    """Run one tool call with tracing; tool bugs never kill the agent."""
    from ..guardrails.policy import PASSIVE_TOOLS

    emit({"type": "tool_call", "agent": agent, "step": step, "tool": name, "args": args})
    if name not in PASSIVE_TOOLS:
        message = (f"BLOCKED by passive-only policy: '{name}' is not an approved read-only tool. "
                   "This review never tests or contacts running systems.")
        emit({"type": "policy", "policy": "passive_only", "status": "blocked", "agent": agent, "tool": name, "message": message})
        emit({"type": "tool_result", "agent": agent, "step": step, "tool": name, "status": "error", "output": message, "took_ms": 0})
        return message, True
    started = time.monotonic()
    try:
        output, is_error = tools.execute(name, args) if tools else ("No tools available.", True)
    except Exception as exc:
        output, is_error = f"Tool error: {exc}", True
    if len(output) > max_chars:
        output = output[:max_chars] + "\n…[truncated to fit the context budget]"
    emit({
        "type": "tool_result", "agent": agent, "step": step, "tool": name,
        "status": "error" if is_error else "done", "output": output[:2000],
        "took_ms": int((time.monotonic() - started) * 1000),
    })
    return output, is_error


def compact_errors(exc: ValidationError) -> str:
    return json.dumps(
        [{"loc": ".".join(str(p) for p in e["loc"]), "msg": e["msg"]} for e in exc.errors()[:20]],
        indent=1,
    )

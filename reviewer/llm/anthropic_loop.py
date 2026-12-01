"""Claude (Anthropic API) client + its bounded structured-output agent loop.

Design notes
------------
* One loop for every agent. Agents without tools finish in one turn; the
  repo-reading agents get a tool box and a turn budget. On the final budgeted
  turn we send ``tool_choice: none`` so the model must answer.
* Output is constrained with ``output_config.format`` (JSON schema generated
  from the Pydantic model by ``anthropic.transform_schema``) and validated
  here with Pydantic — one repair turn is allowed on validation failure.
* The conversation is append-only: every assistant ``content`` list goes back
  unchanged, which keeps thinking blocks and the prompt cache valid.
* Security review content can trip safety classifiers. Server-side refusal
  fallbacks are on by default (``REVIEW_FALLBACKS=false`` disables) and a
  final ``refusal`` stop reason raises ``AgentRefused`` so the pipeline can
  degrade instead of crashing.
"""

from __future__ import annotations

from typing import Any, Protocol, TypeVar

from pydantic import BaseModel, ValidationError

from ..budget import GENEROUS, ContextBudget
from ..config import AgentSettings
from ._common import AgentOutputError, AgentRefused, AgentResult, AgentUsage, Emit, ToolBox, compact_errors, execute_tool

T = TypeVar("T", bound=BaseModel)

FALLBACK_BETA = "server-side-fallback-2026-07-01"
MAX_TOOL_RESULT_CHARS = 40_000


class LLMClient(Protocol):
    def turn(
        self,
        *,
        settings: AgentSettings,
        system: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        tool_choice: dict[str, Any] | None,
        output_schema: dict[str, Any],
    ) -> Any:
        """Run one model turn and return the final message object."""


class ClaudeClient:
    """Real client: one streamed Messages API request per turn."""

    provider = "anthropic"

    def budget(self, model: str) -> ContextBudget:
        return GENEROUS

    def __init__(self) -> None:
        import anthropic

        # Credentials resolve from ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN /
        # an `ant auth login` profile. Extra retries ride out 529 overloads.
        self._client = anthropic.Anthropic(max_retries=5)

    def turn(self, *, settings, system, messages, tools, tool_choice, output_schema):
        kwargs: dict[str, Any] = {
            "model": settings.model,
            "max_tokens": settings.max_tokens,
            # Stable system prompt first so the cache prefix survives turns.
            "system": [{"type": "text", "text": system}],
            "messages": messages,
            "thinking": {"type": "adaptive", "display": "summarized"},
            "output_config": {
                "effort": settings.effort,
                "format": {"type": "json_schema", "schema": output_schema},
            },
            "cache_control": {"type": "ephemeral"},
        }
        if tools:
            kwargs["tools"] = tools
        if tool_choice:
            kwargs["tool_choice"] = tool_choice
        if settings.fallbacks:
            kwargs["betas"] = [FALLBACK_BETA]
            kwargs["fallbacks"] = "default"
        # Streaming avoids HTTP timeouts on long, high-effort turns.
        with self._client.beta.messages.stream(**kwargs) as stream:
            return stream.get_final_message()


def output_schema_for(model: type[BaseModel]) -> dict[str, Any]:
    from anthropic import transform_schema

    return transform_schema(model)


def run_anthropic_agent(
    *,
    agent: str,
    client: LLMClient,
    settings: AgentSettings,
    system: str,
    user_content: str,
    output_model: type[T],
    emit: Emit,
    tools: ToolBox | None = None,
) -> AgentResult:
    """Drive one agent to a validated ``output_model`` instance."""
    schema = output_schema_for(output_model)
    messages: list[dict[str, Any]] = [{"role": "user", "content": user_content}]
    tool_defs = tools.definitions() if tools else None
    usage = AgentUsage()
    max_turns = max(1, settings.max_turns) if tools else 1
    repairs_left = 1
    step = 0
    # +2 leaves room for one forced-answer turn and one repair turn.
    for turn_index in range(max_turns + 2):
        force_answer = bool(tools) and turn_index >= max_turns
        msg = client.turn(
            settings=settings,
            system=system,
            messages=messages,
            tools=tool_defs,
            tool_choice={"type": "none"} if force_answer else None,
            output_schema=schema,
        )
        usage.turns += 1
        usage.add(getattr(msg, "usage", None))
        content = list(getattr(msg, "content", []) or [])
        stop = getattr(msg, "stop_reason", None)

        for block in content:
            btype = getattr(block, "type", None)
            if btype == "thinking" and getattr(block, "thinking", ""):
                emit({"type": "thinking", "agent": agent, "text": block.thinking})
            elif btype == "fallback":
                emit({"type": "warning", "agent": agent, "message": "Primary model declined; server-side fallback model continued."})

        if stop == "refusal":
            details = getattr(msg, "stop_details", None)
            raise AgentRefused(agent, getattr(details, "category", None), getattr(details, "explanation", None))

        messages.append({"role": "assistant", "content": content})
        tool_uses = [b for b in content if getattr(b, "type", None) == "tool_use"]

        if stop == "pause_turn":
            continue

        if tool_uses:
            if stop == "max_tokens":
                # A truncated tool input parses as a partial object: never run it.
                raise AgentOutputError(f"{agent}: output truncated mid tool call (max_tokens)")
            results = []
            for block in tool_uses:
                step += 1
                usage.tool_calls += 1
                args = block.input if isinstance(block.input, dict) else {}
                output, is_error = execute_tool(agent=agent, tools=tools, name=block.name, args=args, step=step,
                                                emit=emit, max_chars=MAX_TOOL_RESULT_CHARS)
                results.append({
                    "type": "tool_result",
                    "tool_use_id": block.id,
                    "content": output,
                    "is_error": is_error,
                })
            # All results go back in ONE user message (keeps parallel tool use healthy).
            user_blocks: list[dict[str, Any]] = list(results)
            if turn_index + 1 >= max_turns:
                user_blocks.append({
                    "type": "text",
                    "text": "Tool budget exhausted. Do not call more tools; return your final JSON answer now based on what you have read.",
                })
            messages.append({"role": "user", "content": user_blocks})
            continue

        if stop == "max_tokens":
            raise AgentOutputError(f"{agent}: final answer truncated (max_tokens={settings.max_tokens})")

        text = "".join(getattr(b, "text", "") for b in content if getattr(b, "type", None) == "text").strip()
        try:
            return AgentResult(output=output_model.model_validate_json(text), usage=usage)
        except ValidationError as exc:
            if repairs_left <= 0:
                raise AgentOutputError(f"{agent}: output failed schema validation: {exc}") from exc
            repairs_left -= 1
            emit({"type": "warning", "agent": agent, "message": "Output failed validation; requesting a corrected answer."})
            messages.append({
                "role": "user",
                "content": "Your JSON did not validate against the schema:\n"
                + compact_errors(exc)
                + "\nReturn the corrected, complete JSON answer only.",
            })
    raise AgentOutputError(f"{agent}: did not produce a final answer within the turn budget")

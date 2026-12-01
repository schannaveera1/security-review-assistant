"""Ollama client + agent loop for local models (default: gemma4:12b).

Loop shape (two phases, because grammar-constrained JSON output and tool
calls don't mix in one request):

1. Explore (only if the agent has tools AND the model supports tool calling):
   plain chat turns with ``tools``; tool results go back as ``role: tool``.
   Stops when the model answers without tool calls, the turn budget runs
   out, or the context window is ~85% full.
2. Answer: one request with ``format=<strict JSON schema>`` and no tools.
   Validated with Pydantic; one repair attempt.

Context safety: Ollama silently truncates over-long prompts from the start
(dropping the system prompt). Every request is size-checked against the
effective window first; old tool outputs are elided to make room, and if the
prompt still can't fit we fail loudly instead of sending it.
"""

from __future__ import annotations

import ipaddress
import json
import re
import threading
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import requests
from pydantic import BaseModel, ValidationError

from ..budget import ContextBudget, compact_budget, estimate_tokens
from ..config import (
    LLM_CONCURRENCY, OLLAMA_HOST, OLLAMA_KEEP_ALIVE, OLLAMA_NUM_CTX, OLLAMA_NUM_PREDICT,
    OLLAMA_NOTES, OLLAMA_RETRY_TEMPERATURE, OLLAMA_TEMPERATURE, OLLAMA_THINK, OLLAMA_THINK_ON_ANSWER, OLLAMA_THINK_TOKENS,
    OLLAMA_TIMEOUT_S, OLLAMA_TOOLS, OLLAMA_USE_PROXY,
    AgentSettings,
)
from ._common import AgentOutputError, AgentResult, AgentUsage, Emit, ToolBox, compact_errors, execute_tool
from .schema import fill_missing_text, schema_brief, strict_schema

MAX_CALLS_PER_TURN = 6
_ELIDED = "[earlier tool output elided to fit the context window]"
_NOTES_INSTRUCTION = (
    "Before the final answer, write your working notes in plain text (no JSON, under 300 words): "
    "the evidence you will rely on (files with line numbers, document section IDs), your conclusion on each point "
    "and why, and anything you are unsure about. Use only evidence shown above."
)
_FINAL_INSTRUCTION = (
    "Now write your final answer as ONE JSON object that follows the response format in the system prompt. "
    "Use only evidence shown above: cite files and line numbers exactly as they appear in the numbered excerpts or tool output, "
    "and only document section IDs that exist. Do not wrap the JSON in markdown."
)


class OllamaError(RuntimeError):
    pass


def looping(text: str, min_repeats: int = 6) -> bool:
    """Heuristic: the model is repeating itself (a line, or a chunk of one long line, many times)."""
    lines = [re.sub(r"\s+", " ", l).strip() for l in (text or "").splitlines()]
    lines = [l for l in lines if len(l) >= 15]
    if lines:
        top = max(lines.count(l) for l in set(lines))
        if top >= min_repeats and top * 4 >= len(lines):
            return True
    tail = (text or "")[-4000:]
    if len(tail) >= 1200:
        probe = tail[-80:]
        if tail.count(probe) >= min_repeats:
            return True
    return False


class OllamaToolsUnsupported(OllamaError):
    pass


@dataclass
class ModelInfo:
    name: str
    capabilities: set[str] = field(default_factory=set)
    context_length: int | None = None
    details: dict[str, Any] = field(default_factory=dict)


def normalize_host(host: str) -> str:
    host = host.strip().rstrip("/")
    if "://" not in host:
        host = "http://" + host
    parsed = urlparse(host)
    hostname = parsed.hostname or "127.0.0.1"
    if hostname in {"0.0.0.0", "::"}:  # bind-all addresses are server-side only
        hostname = "127.0.0.1"
    port = parsed.port or 11434
    return f"{parsed.scheme}://{hostname}:{port}"


def is_loopback(url: str) -> bool:
    hostname = urlparse(url).hostname or ""
    if hostname == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


class OllamaClient:
    provider = "ollama"

    def __init__(self, host: str | None = None, session: requests.Session | None = None):
        self.host = normalize_host(host or OLLAMA_HOST)
        self.session = session or requests.Session()
        if is_loopback(self.host) and not OLLAMA_USE_PROXY:
            # Loopback traffic can't be served by an HTTP(S)_PROXY; skip env proxies
            # for the local Ollama daemon only (remote hosts keep normal proxy rules).
            self.session.trust_env = False
        self._sem = threading.BoundedSemaphore(max(1, LLM_CONCURRENCY))
        self._info: dict[str, ModelInfo] = {}
        self._lock = threading.Lock()
        self._active: dict[str, int] = {}   # agent → requests being answered now
        self._queued: dict[str, int] = {}   # agent → requests waiting for a free slot
        self.tools_disabled: set[str] = set()

    # ── HTTP ──────────────────────────────────────────────────────────────

    def _request(self, method: str, path: str, body: dict | None = None, timeout: float = 30) -> dict:
        try:
            resp = self.session.request(method, self.host + path, json=body, timeout=(10, timeout))
        except requests.ConnectionError as exc:
            raise OllamaError(f"Cannot reach Ollama at {self.host}. Is it running (`ollama serve`)? Set OLLAMA_HOST if it is elsewhere.") from exc
        except requests.Timeout as exc:
            raise OllamaError(f"Ollama request to {path} timed out after {timeout:.0f}s (REVIEW_OLLAMA_TIMEOUT_S).") from exc
        if resp.status_code >= 400:
            try:
                message = resp.json().get("error", resp.text)
            except ValueError:
                message = resp.text
            if "does not support tools" in str(message):
                raise OllamaToolsUnsupported(str(message))
            if resp.status_code == 404 and body and body.get("model"):
                raise OllamaError(f"Model {body['model']!r} is not available in Ollama. Run: ollama pull {body['model']}")
            raise OllamaError(f"Ollama {path} returned {resp.status_code}: {str(message)[:300]}")
        try:
            return resp.json()
        except ValueError as exc:
            raise OllamaError(f"Ollama {path} returned non-JSON output") from exc

    def model_info(self, model: str) -> ModelInfo:
        with self._lock:
            if model in self._info:
                return self._info[model]
        data = self._request("POST", "/api/show", {"model": model})
        ctx = None
        for key, value in (data.get("model_info") or {}).items():
            if key.endswith(".context_length") and isinstance(value, int):
                ctx = value
                break
        info = ModelInfo(name=model, capabilities=set(data.get("capabilities") or []), context_length=ctx, details=data.get("details") or {})
        with self._lock:
            self._info[model] = info
        return info

    def chat(self, *, agent: str, payload: dict) -> dict:
        self._count(self._queued, agent, +1)
        with self._sem:
            self._count(self._queued, agent, -1)
            self._count(self._active, agent, +1)
            try:
                return self._request("POST", "/api/chat", {**payload, "stream": False}, timeout=OLLAMA_TIMEOUT_S)
            finally:
                self._count(self._active, agent, -1)

    def _count(self, table: dict[str, int], agent: str, delta: int) -> None:
        with self._lock:
            table[agent] = table.get(agent, 0) + delta
            if table[agent] <= 0:
                table.pop(agent, None)

    def activity(self) -> tuple[list[str], list[str]]:
        """(agents the model is answering now, agents waiting for it) — for progress displays."""
        with self._lock:
            return sorted(self._active), sorted(self._queued)

    # ── policy ────────────────────────────────────────────────────────────

    def budget(self, model: str) -> ContextBudget:
        info = self.model_info(model)
        ctx = min(OLLAMA_NUM_CTX, info.context_length) if info.context_length else OLLAMA_NUM_CTX
        # Small windows can't afford a fixed 8k output reserve; cap it at a quarter of the window.
        return compact_budget(ctx, min(OLLAMA_NUM_PREDICT, ctx // 4))

    def tools_enabled(self, model: str) -> bool:
        if OLLAMA_TOOLS == "false" or model in self.tools_disabled:
            return False
        if OLLAMA_TOOLS == "true":
            return True
        caps = self.model_info(model).capabilities
        return "tools" in caps if caps else True  # older Ollama: try, fall back on error

    def think_setting(self, model: str, effort: str) -> bool | None:
        if OLLAMA_THINK == "false":
            return False if "thinking" in self.model_info(model).capabilities else None
        if OLLAMA_THINK == "true":
            return True
        if "thinking" in self.model_info(model).capabilities:
            return effort != "low"
        return None

    def health(self, model: str) -> dict[str, Any]:
        out: dict[str, Any] = {"host": self.host, "reachable": False, "model": model, "model_available": False}
        try:
            out["version"] = self._request("GET", "/api/version").get("version")
            out["reachable"] = True
            info = self.model_info(model)
            out.update(model_available=True, capabilities=sorted(info.capabilities), model_context_length=info.context_length,
                       effective_num_ctx=self.budget(model).context_tokens, parameter_size=info.details.get("parameter_size"),
                       quantization=info.details.get("quantization_level"), tools=self.tools_enabled(model))
        except OllamaError as exc:
            out["error"] = str(exc)
        return out


# ── agent loop ───────────────────────────────────────────────────────────────


def _tokens(messages: list[dict]) -> int:
    total = 0
    for m in messages:
        total += estimate_tokens(m.get("content") or "") + 8
        if m.get("tool_calls"):
            total += estimate_tokens(json.dumps(m["tool_calls"]))
    return total


def _elide_to_fit(messages: list[dict], limit: int) -> int:
    """Blank out the oldest tool outputs until the conversation fits. Returns tokens."""
    for m in messages:
        if _tokens(messages) <= limit:
            break
        if m.get("role") == "tool" and m.get("content") != _ELIDED:
            m["content"] = _ELIDED
    return _tokens(messages)


def _to_ollama_tool(d: dict) -> dict:
    return {"type": "function", "function": {"name": d["name"], "description": d["description"], "parameters": d["input_schema"]}}


def _strip_fences(text: str) -> str:
    text = text.strip()
    m = re.match(r"^```(?:json)?\s*(.*?)\s*```$", text, re.S)
    return m.group(1) if m else text


def run_ollama_agent(
    *,
    agent: str,
    client: OllamaClient,
    settings: AgentSettings,
    system: str,
    user_content: str,
    output_model: type[BaseModel],
    emit: Emit,
    tools: ToolBox | None = None,
) -> AgentResult:
    model = settings.model
    budget = client.budget(model)
    max_out = min(settings.max_tokens, budget.output_tokens)
    think = client.think_setting(model, settings.effort)
    use_tools = tools is not None and client.tools_enabled(model)
    if tools is not None and not use_tools:
        emit({"type": "warning", "agent": agent, "message": f"{model} has no tool-calling support here; the agent works from the pre-read evidence pack only."})

    system_text = system + "\n\n## Response format\nYour final answer is one JSON object with these fields:\n" + schema_brief(output_model)
    messages: list[dict[str, Any]] = [{"role": "system", "content": system_text}, {"role": "user", "content": user_content}]
    limit = budget.prompt_tokens
    initial = _tokens(messages)
    if initial > limit:
        raise AgentOutputError(
            f"{agent}: prompt is ~{initial} tokens but only {limit} fit in the {budget.context_tokens}-token window "
            f"(num_ctx). Raise REVIEW_OLLAMA_NUM_CTX if the model supports it, or provide shorter documents."
        )

    usage = AgentUsage()
    step = 0
    explored = False

    def call(**extra: Any) -> dict:
        think_value = extra.pop("think", think)
        temperature = extra.pop("temperature", OLLAMA_TEMPERATURE)
        body: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "keep_alive": OLLAMA_KEEP_ALIVE,
            "options": {"num_ctx": budget.context_tokens, "num_predict": extra.pop("num_predict"), "temperature": temperature},
            **extra,
        }
        if think_value is not None:
            body["think"] = think_value
        resp = client.chat(agent=agent, payload=body)
        usage.turns += 1
        usage.input_tokens += int(resp.get("prompt_eval_count") or 0)
        usage.output_tokens += int(resp.get("eval_count") or 0)
        msg = resp.get("message") or {}
        if msg.get("thinking"):
            emit({"type": "thinking", "agent": agent, "text": msg["thinking"]})
        return resp

    # ── phase 1: explore with tools ──
    if use_tools:
        defs = [_to_ollama_tool(d) for d in tools.definitions()]
        for _turn in range(max(1, settings.max_turns)):
            try:
                resp = call(tools=defs, num_predict=max(1024, min(max_out // 2, OLLAMA_THINK_TOKENS)))
            except OllamaToolsUnsupported:
                client.tools_disabled.add(model)
                emit({"type": "warning", "agent": agent, "message": f"{model} rejected tool calls; continuing with the evidence pack only."})
                break
            msg = resp.get("message") or {}
            calls = (msg.get("tool_calls") or [])[:MAX_CALLS_PER_TURN]
            messages.append({"role": "assistant", "content": msg.get("content") or "", **({"tool_calls": calls} if calls else {})})
            if not calls:
                # The model stopped exploring. If it already answered in JSON, accept it.
                try:
                    return AgentResult(output=output_model.model_validate_json(_strip_fences(msg.get("content") or "")), usage=usage)
                except ValidationError:
                    break
            explored = True
            for c in calls:
                fn = c.get("function") or {}
                name = str(fn.get("name") or "")
                args = fn.get("arguments") or {}
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except json.JSONDecodeError:
                        args = {}
                step += 1
                usage.tool_calls += 1
                output, _err = execute_tool(agent=agent, tools=tools, name=name, args=args if isinstance(args, dict) else {},
                                            step=step, emit=emit, max_chars=budget.tool_result_chars)
                messages.append({"role": "tool", "tool_name": name, "content": output})
            if _elide_to_fit(messages, int(limit * 0.85)) > limit * 0.85:
                emit({"type": "warning", "agent": agent, "message": "Context window nearly full; stopping exploration."})
                break

    # ── phase 2: scratchpad notes, then structured answer ──
    def add_user(text: str) -> None:
        if explored or messages[-1]["role"] != "user":
            messages.append({"role": "user", "content": text})
        else:
            messages[-1] = {"role": "user", "content": messages[-1]["content"] + "\n\n" + text}

    schema = strict_schema(output_model)
    # Thinking-capable model: answer with thinking explicitly off unless configured otherwise.
    answer_think = think if (OLLAMA_THINK_ON_ANSWER or think is None) else False
    # Scratchpad: if the answer call can't think, reason first in a notes call (thinking on,
    # no schema) and then format from the notes, so single-call agents still reason.
    take_notes = OLLAMA_NOTES == "true" or (OLLAMA_NOTES == "auto" and answer_think is not True and settings.effort != "low")
    if take_notes:
        add_user(_NOTES_INSTRUCTION)
        if _elide_to_fit(messages, limit) > limit:
            raise AgentOutputError(f"{agent}: conversation no longer fits the {budget.context_tokens}-token window")
        resp = call(num_predict=min(max_out, OLLAMA_THINK_TOKENS))
        notes = ((resp.get("message") or {}).get("content") or "").strip()
        if looping(notes):
            emit({"type": "warning", "agent": agent, "message": "Working notes were repeating themselves; discarded them."})
            notes = ""
        elif not notes and resp.get("done_reason") == "length":
            emit({"type": "warning", "agent": agent, "message": f"Reasoning hit the {min(max_out, OLLAMA_THINK_TOKENS)}-token thinking budget "
                  "(REVIEW_OLLAMA_THINK_TOKENS); answering without notes."})
        if notes:
            emit({"type": "notes", "agent": agent, "text": notes})
            messages.append({"role": "assistant", "content": notes[:6000]})
        messages.append({"role": "user", "content": _FINAL_INSTRUCTION + " Base it on your working notes above."})
    else:
        add_user(_FINAL_INSTRUCTION)
    retry_hot = False
    for attempt in range(2):
        if _elide_to_fit(messages, limit) > limit:
            raise AgentOutputError(f"{agent}: conversation no longer fits the {budget.context_tokens}-token window")
        hot = {"temperature": max(OLLAMA_TEMPERATURE, OLLAMA_RETRY_TEMPERATURE)} if retry_hot else {}
        try:
            resp = call(format=schema, num_predict=max_out, think=answer_think, **hot)
        except OllamaError as exc:
            if "repeat limit" not in str(exc) or attempt == 1:
                raise
            # Ollama aborted a repetition loop; same remedy as a truncated loop.
            resp = {"message": {"content": ""}, "done_reason": "length"}
            emit({"type": "warning", "agent": agent, "message": "Ollama stopped a repetition loop in the answer."})
        text = _strip_fences((resp.get("message") or {}).get("content") or "")
        truncated = resp.get("done_reason") == "length"
        retry_hot = truncated or looping(text)
        try:
            if truncated:
                raise AgentOutputError("truncated")
            return AgentResult(output=output_model.model_validate_json(text), usage=usage)
        except (ValidationError, AgentOutputError) as exc:
            if attempt == 1 and not truncated:
                # Last resort: fill only missing text/list fields (never code locations or enums).
                try:
                    repaired = output_model.model_validate(fill_missing_text(output_model, json.loads(text)))
                    emit({"type": "warning", "agent": agent, "message": "Model omitted some required text/list fields; filled them with empty values."})
                    return AgentResult(output=repaired, usage=usage)
                except (ValueError, ValidationError):
                    pass
            if attempt == 1:
                reason = f"hit num_predict={max_out}" if truncated else f"failed validation: {exc}"
                raise AgentOutputError(f"{agent}: final answer {reason}") from exc
            emit({"type": "warning", "agent": agent, "message": "Output " + ("was truncated" if truncated else "failed validation")
                  + ("; it was repeating itself — retrying at a higher temperature" if retry_hot else "") + "; requesting a corrected answer."})
            messages.append({"role": "assistant", "content": text[:3000]})
            fix = ("Your answer was cut off. Return a shorter, complete JSON object: fewer items, shorter text."
                   if truncated else "That JSON did not validate:\n" + compact_errors(exc) + "\nReturn the corrected, complete JSON object.")
            messages.append({"role": "user", "content": fix})
    raise AgentOutputError(f"{agent}: no valid answer")

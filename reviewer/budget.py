"""Context budgets: how much of each input an agent may put in its prompt.

Claude has a 1M-token window, so the defaults are generous. A local model
served by Ollama typically runs with a 16k–64k window, and Ollama silently
drops the *start* of an over-long prompt (where the system prompt lives).
So for local models every prompt section gets an explicit character budget
derived from the effective ``num_ctx``, and the agent loop refuses to send a
request that would not fit.
"""

from __future__ import annotations

from dataclasses import dataclass

# Conservative chars-per-token for mixed English + source code.
CHARS_PER_TOKEN = 3.0


@dataclass(frozen=True)
class ContextBudget:
    context_tokens: int          # effective window for one request
    output_tokens: int           # reserved for the model's answer
    doc_chars: int               # ERD/PRD text per document agent
    initial_chars: int           # first user message for repo-reading agents
    evidence_pack_chars: int     # pre-read code excerpts (0 = disabled)
    upstream_json_chars: int     # each upstream agent output passed downstream
    tool_result_chars: int
    read_file_lines: int
    grep_results: int
    tree_paths: int
    routes: int
    hotspots: int
    scanner_hits: int
    lead_findings: int

    @property
    def prompt_tokens(self) -> int:
        return max(2048, self.context_tokens - self.output_tokens - 1024)

    @property
    def prompt_chars(self) -> int:
        return int(self.prompt_tokens * CHARS_PER_TOKEN)


# Claude: effectively unconstrained for this workload.
GENEROUS = ContextBudget(
    context_tokens=1_000_000, output_tokens=64_000, doc_chars=400_000, initial_chars=600_000,
    evidence_pack_chars=0, upstream_json_chars=200_000, tool_result_chars=40_000, read_file_lines=400,
    grep_results=80, tree_paths=600, routes=250, hotspots=80, scanner_hits=60, lead_findings=200,
)


def compact_budget(context_tokens: int, output_tokens: int) -> ContextBudget:
    """Budget for a small local window, scaled from the effective num_ctx."""
    prompt_chars = int(max(2048, context_tokens - output_tokens - 1024) * CHARS_PER_TOKEN)
    scale = max(0.5, min(4.0, context_tokens / 32_768))
    return ContextBudget(
        context_tokens=context_tokens,
        output_tokens=output_tokens,
        doc_chars=int(prompt_chars * 0.70),
        initial_chars=int(prompt_chars * 0.55),
        evidence_pack_chars=int(prompt_chars * 0.30),
        upstream_json_chars=int(prompt_chars * 0.15),
        tool_result_chars=int(min(12_000, prompt_chars * 0.06)),
        read_file_lines=int(120 * min(scale, 2)),
        grep_results=int(30 * min(scale, 2)),
        tree_paths=int(120 * scale),
        routes=int(50 * scale),
        hotspots=int(20 * scale),
        scanner_hits=int(25 * scale),
        lead_findings=int(25 * scale),
    )


def estimate_tokens(text: str) -> int:
    return int(len(text) / CHARS_PER_TOKEN) + 1

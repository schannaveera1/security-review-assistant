"""Runtime configuration: per-agent model/effort, paths, safety limits."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PROMPTS_DIR = PROJECT_ROOT / "prompts"
DATA_DIR = Path(os.environ.get("REVIEW_DATA_DIR", PROJECT_ROOT / "data"))

AGENTS = ("erd", "prd", "architecture", "code_scan", "design_review", "asvs", "hypothesis", "skeptic", "lead_review")

def _env(name: str) -> str | None:
    value = os.environ.get(name)
    return value.strip() if value and value.strip() else None


def _flag(name: str, default: bool) -> bool:
    return (_env(name) or str(default)).lower() in {"1", "true", "yes", "on"}


# ── provider ─────────────────────────────────────────────────────────────────
# "ollama": local model (default gemma4:12b). "anthropic": Claude API.
PROVIDER = (_env("REVIEW_PROVIDER") or "ollama").lower()
if PROVIDER not in {"ollama", "anthropic"}:
    raise ValueError(f"REVIEW_PROVIDER must be 'ollama' or 'anthropic', got {PROVIDER!r}")

_DEFAULT_MODELS = {"ollama": "gemma4:12b", "anthropic": "claude-opus-5-5"}
DEFAULT_MODEL = _env("REVIEW_MODEL") or _DEFAULT_MODELS[PROVIDER]

# Ollama
OLLAMA_HOST = _env("OLLAMA_HOST") or "http://127.0.0.1:11434"
OLLAMA_NUM_CTX = int(_env("REVIEW_OLLAMA_NUM_CTX") or 65_536)      # capped by the model's own max
OLLAMA_NUM_PREDICT = int(_env("REVIEW_OLLAMA_NUM_PREDICT") or 8_192)
OLLAMA_TEMPERATURE = float(_env("REVIEW_OLLAMA_TEMPERATURE") or 0.2)
# Output cap for calls where the model mostly *thinks* (scratchpad notes, tool turns). Small
# models can loop in their reasoning ("Wait, I should check…" ×100); this bounds the cost.
OLLAMA_THINK_TOKENS = int(_env("REVIEW_OLLAMA_THINK_TOKENS") or 3_072)
# Temperature for a retry after a looping/truncated answer: low temperature keeps a loop going.
OLLAMA_RETRY_TEMPERATURE = float(_env("REVIEW_OLLAMA_RETRY_TEMPERATURE") or 0.8)
OLLAMA_TIMEOUT_S = int(_env("REVIEW_OLLAMA_TIMEOUT_S") or 1_800)
OLLAMA_KEEP_ALIVE = _env("REVIEW_OLLAMA_KEEP_ALIVE") or "30m"
OLLAMA_THINK = (_env("REVIEW_OLLAMA_THINK") or "auto").lower()      # auto | true | false
OLLAMA_TOOLS = (_env("REVIEW_OLLAMA_TOOLS") or "auto").lower()      # auto | true | false
# The final JSON answer is generated with thinking OFF by default: grammar-constrained
# `format` output was observed not to be enforced while thinking, and it is much faster.
OLLAMA_THINK_ON_ANSWER = _flag("REVIEW_OLLAMA_THINK_ON_ANSWER", False)
# Scratchpad: when the answer call can't think, the agent first writes working notes
# (thinking on, no JSON) and then formats its answer from them.  auto | true | false
OLLAMA_NOTES = (_env("REVIEW_OLLAMA_NOTES") or "auto").lower()
OLLAMA_USE_PROXY = _flag("REVIEW_OLLAMA_USE_PROXY", False)          # loopback hosts skip HTTP(S)_PROXY by default
# Ollama serves one request at a time unless OLLAMA_NUM_PARALLEL is raised;
# parallel requests also multiply KV-cache memory. Serialize by default.
LLM_CONCURRENCY = int(_env("REVIEW_LLM_CONCURRENCY") or (1 if PROVIDER == "ollama" else 6))

# Document extraction is mostly reading comprehension; the repo-reading and
# judgment-heavy agents get more effort. Override per agent with
# REVIEW_EFFORT_<AGENT>=low|medium|high|xhigh|max. For Ollama, effort "low"
# turns model thinking off (faster); other levels leave it on when supported.
_DEFAULT_EFFORT = {
    "erd": "medium",
    "prd": "medium",
    "architecture": "high",
    "code_scan": "high",
    "design_review": "high",
    "lead_review": "high",
    "asvs": "medium",
    "hypothesis": "high",
    "skeptic": "high",
}

# Tool-loop budgets (model turns) for agents that read the repository. Small
# local models get short loops: they lean on code-built evidence packs and
# tend to repeat calls when given long budgets.
_DEFAULT_MAX_TURNS = {
    "anthropic": {"architecture": 30, "code_scan": 45, "design_review": 25, "asvs": 10, "skeptic": 8},
    "ollama": {"architecture": 8, "code_scan": 12, "design_review": 6, "asvs": 3, "skeptic": 3},  # asvs: per batch; skeptic: per hypothesis
}


@dataclass(frozen=True)
class AgentSettings:
    agent: str
    model: str
    effort: str
    max_turns: int
    max_tokens: int = 64000
    fallbacks: bool = True
    provider: str = PROVIDER


def agent_settings(agent: str, overrides: dict[str, str] | None = None) -> AgentSettings:
    """Resolve model/effort for one agent: request override > env > default."""
    overrides = overrides or {}
    key = agent.upper()
    model = overrides.get("model") or _env(f"REVIEW_MODEL_{key}") or DEFAULT_MODEL
    effort = overrides.get("effort") or _env(f"REVIEW_EFFORT_{key}") or _DEFAULT_EFFORT.get(agent, "high")
    max_turns = int(_env(f"REVIEW_MAX_TURNS_{key}") or _DEFAULT_MAX_TURNS[PROVIDER].get(agent, 1))
    fallbacks = (_env("REVIEW_FALLBACKS") or "true").lower() not in {"0", "false", "no", "off"}
    max_tokens = OLLAMA_NUM_PREDICT if PROVIDER == "ollama" else 64000
    return AgentSettings(agent=agent, model=model, effort=effort, max_turns=max_turns,
                         max_tokens=max_tokens, fallbacks=fallbacks, provider=PROVIDER)


# ── OWASP ASVS checklist ─────────────────────────────────────────────────────
# Download once with `uv run python scripts/fetch_asvs.py`. If the file is
# missing the ASVS stage is skipped (and the report says so).
ASVS_FILE = Path(_env("REVIEW_ASVS_FILE") or (DATA_DIR / "asvs" / "asvs.json"))
ASVS_ENABLED = _flag("REVIEW_ASVS", True)
ASVS_LEVEL = int(_env("REVIEW_ASVS_LEVEL") or 1)          # 1, 2 or 3
ASVS_BATCH_SIZE = int(_env("REVIEW_ASVS_BATCH_SIZE") or (10 if PROVIDER == "ollama" else 30))


# ── Hypothesis → skeptic engine ──────────────────────────────────────────────
# Download guidance once with `uv run python scripts/fetch_cheatsheets.py`.
CHEATSHEETS_DIR = Path(_env("REVIEW_CHEATSHEETS_DIR") or (DATA_DIR / "cheatsheets"))
HYPOTHESIS_ENABLED = _flag("REVIEW_HYPOTHESES", True)
_local = PROVIDER == "ollama"
HYPOTHESIS_UNITS = int(_env("REVIEW_HYPOTHESIS_UNITS") or (6 if _local else 20))          # attack-surface units examined
HYPOTHESIS_PER_UNIT = int(_env("REVIEW_HYPOTHESIS_PER_UNIT") or 3)
HYPOTHESIS_MAX_VETTED = int(_env("REVIEW_HYPOTHESIS_MAX_VETTED") or (8 if _local else 30))  # skeptic calls cap
HYPOTHESIS_ROUNDS = int(_env("REVIEW_HYPOTHESIS_ROUNDS") or 2)  # max rebuttal rounds; rounds after the first need new code evidence (0 = none)


# ── safety limits ────────────────────────────────────────────────────────────

MAX_DOC_BYTES = int(_env("REVIEW_MAX_DOC_BYTES") or 10 * 1024 * 1024)
MAX_DOC_CHARS = int(_env("REVIEW_MAX_DOC_CHARS") or 400_000)
# ERD/PRD sections longer than this are split into parts at paragraph/sentence breaks, so
# citations point at a passage (not a whole document) and retrieval returns focused text.
DOC_CHUNK_WORDS = max(50, int(_env("REVIEW_DOC_CHUNK_WORDS") or 350))
MAX_REPO_MB = int(_env("REVIEW_MAX_REPO_MB") or 500)
CLONE_TIMEOUT_S = int(_env("REVIEW_CLONE_TIMEOUT_S") or 300)
SCANNER_TIMEOUT_S = int(_env("REVIEW_SCANNER_TIMEOUT_S") or 900)
ALLOWED_GIT_HOSTS = tuple(
    h.strip().lower() for h in (_env("REVIEW_ALLOWED_GIT_HOSTS") or "github.com").split(",") if h.strip()
)
ALLOW_LOCAL_REPOS = (_env("REVIEW_ALLOW_LOCAL_REPOS") or "false").lower() in {"1", "true", "yes", "on"}
ALLOW_NETWORK_LOOKUPS = (_env("REVIEW_ALLOW_NETWORK_LOOKUPS") or "true").lower() in {"1", "true", "yes", "on"}
SEMGREP_CONFIG = _env("REVIEW_SEMGREP_CONFIG") or "p/default"
KEEP_WORKSPACES = (_env("REVIEW_KEEP_WORKSPACES") or "false").lower() in {"1", "true", "yes", "on"}
MAX_CONCURRENT_RUNS = int(_env("REVIEW_MAX_CONCURRENT_RUNS") or 2)


def load_prompt(name: str) -> str:
    shared = (PROMPTS_DIR / "_shared.md").read_text()
    return shared + "\n\n" + (PROMPTS_DIR / f"{name}.md").read_text()

# Security Review Assistant

![Nine agents around a shared security review core](docs/images/security-review-agents.png)

A multi-agent LLM security reviewer. You give it an **ERD** (Engineering Requirements Doc), a **PRD** (Product Requirements Doc), and a **GitHub repo**; nine agents analyze them (including an OWASP ASVS checklist and a hypothesis ⇄ skeptic debate), and a code-level evidence firewall makes sure every finding in the final report points at code or document sections that actually exist.

It runs **fully locally by default** on [Ollama](https://ollama.com) with `gemma4:12b` — your code and design docs never leave the machine. The Claude API is available as an alternative backend (`REVIEW_PROVIDER=anthropic`).

> [!IMPORTANT]
> Output is an LLM-assisted review aid, not a certification. Every finding is evidence-validated, but severities are model judgments — a human security engineer should confirm before acting.

## Why this exists

- **Security reviews are a bottleneck.** Before a service ships, a security engineer should compare what the product
  is meant to do (PRD), how it is meant to be built (ERD) and what the code actually does. That takes days, and there are
  not enough security engineers, so reviews are late, rushed or skipped.
- **Scanners miss the hardest problems.** Broken access control and business-logic flaws are design problems: the
  code looks fine on its own, but it breaks a rule in the requirements. Scanners also raise many false alarms.
- **Who it is for:** product security engineers, who get a solid, evidence-backed first draft of the review, and
  the teams that own the service, who get a short ranked list of real problems instead of a scanner dump.
- **Why agents:** a review is several different jobs (read documents, map the architecture, read code, check a
  standard, argue about exploitability). Each job gets its own agent, tools and evidence. A separate skeptic
  challenges every idea, and code checks every claim before it reaches the report.

**Read-only by design:** the reviewer never runs the reviewed code and never tests or attacks a live system.

## Quick start

```bash
# 1. Install (needs Python 3.11+ with uv, Node 18+, git and Ollama)
ollama pull gemma4:12b
uv sync --group dev
cp .env.example .env
(cd frontend && npm install && npm run build)

# 2. Optional but recommended: real scanners and the OWASP data
brew install semgrep gitleaks osv-scanner
uv run python scripts/fetch_asvs.py
uv run python scripts/fetch_cheatsheets.py

# 3. Check that everything is ready
uv run python -m reviewer.check_setup

# 4. Review the example app (takes tens of minutes on a laptop) → out-teamledger/report.md
./scripts/example.sh

# 5. Or use the web app: http://127.0.0.1:8100
uv run uvicorn api.server:app --port 8100
```

To review your own GitHub repository: `./scripts/review.sh https://github.com/<owner>/<repo> erd.md prd.md`

## How it works

The core rule: **code gathers and verifies facts; LLMs only reason over a frozen evidence bundle; code has the last word.**

```
 Inputs: ERD + PRD (.md/.txt/.pdf/.docx) + GitHub URL (+ branch/tag)
                              │
 ┌──────────────────── INGEST (code, no LLM) ────────────────────┐
 │ docs → sections with IDs (ERD-3, PRD-7)                       │
 │ hardened shallow clone at pinned SHA (no hooks/submodules/LFS)│
 │ inventory: languages, manifests, frameworks, IaC, candidate   │
 │   routes, security-keyword hotspots                           │
 └───┬────────────┬─────────────┬────────────────────┬───────────┘
     ▼            ▼             ▼                    ▼            phase 1 (parallel)
 ① ERD agent  ② PRD agent  ③ Architecture agent   Scanners (code)
 intended     roles, data,  actual components,    Semgrep, Gitleaks/
 design,      features,     entry points + auth,  built-in secrets,
 controls,    abuse cases,  data stores, hotspots OSV-Scanner/OSV API
 reqs ERD-R#  reqs PRD-R#   (read-only repo tools)
     └────────────┼─────────────┘                    │
                  ▼                                  ▼            phase 2 (parallel)
      ⑤ Security design review     ④ Code-scan agent           ⑦ ASVS checklist
        intended vs actual,          triages scanner hits,        each applicable
        STRIDE, coverage, gaps       hunts IDOR/authz/injection   requirement, by chapter
                  └───────────────────────┬────────────────────────┘
                                          ▼
                     ⑧ Hypotheses ⇄ ⑨ Skeptic        OWASP-guided attack ideas per risky
                                                       unit; refute only with cited code;
                                          │            at most 2 rounds
                                  ┌───────┘
                                  ▼
 ┌──────────────── EVIDENCE FIREWALL (code) ────────────────────┐
 │ every file:line must exist; snippets re-read from disk and   │
 │ relocated if the line drifted; doc refs must be real IDs;    │
 │ unverifiable findings discarded (with reason, shown in UI);  │
 │ untriaged high/critical scanner hits carried forward (U#);   │
 │ dependency advisories → one finding per package (P#);        │
 │ duplicates across agents grouped by shared code/scanner hit  │
 └──────────────────────────────┬───────────────────────────────┘
                                ▼                                 phase 3
                  ⑥ Lead security reviewer
                    merges by root cause, calibrates severity,
                    priorities P0–P3, rejects with reasons, roadmap
                                ▼
 ┌──────────────────── FINALIZE (code) ─────────────────────────┐
 │ every validated finding is decided, rejected, or carried     │
 │ forward; overall risk can't be below what high-confidence    │
 │ findings imply; provenance (SHA, doc hashes, scanner versions,│
 │ model/effort/tokens per agent) is code-owned                 │
 └──────────────────────────────────────────────────────────────┘
                                ▼
           report.json + report.md + replayable SSE event log
```

### What each agent receives and returns

| Agent | Input (frozen) | Tools | Output schema |
|---|---|---|---|
| ① ERD | ERD sections | — | `EngineeringRequirements` |
| ② PRD | PRD sections | — | `ProductRequirements` |
| ③ Architecture | repo inventory | `list_dir` `read_file` `grep` `find_files` | `ArchitectureModel` |
| ④ Code scan | architecture + inventory + scanner summary | repo tools + `get_scanner_hits` | `CodeScanResult` |
| ⑤ Design review | ERD + PRD analyses, section index, architecture | repo tools | `DesignReview` |
| ⑦ ASVS checklist | OWASP ASVS requirements for the chosen level, one chapter batch at a time, + chapter-targeted code | repo tools | `AsvsBatchResult` |
| ⑧ Hypotheses | one attack-surface unit (handler + called functions) + retrieved OWASP Cheat Sheet / ASVS guidance | — | `HypothesisBatch`, `Rebuttal` |
| ⑨ Skeptic | one hypothesis + its code; must refute with cited mitigation or confirm | repo tools | `SkepticVerdict` |
| ⑥ Lead review | **validated** findings (C#, D#, A#, H#, U#), threats, coverage | — | `LeadReview` |

All schemas live in [`reviewer/schemas.py`](reviewer/schemas.py); prompts in [`prompts/`](prompts/).

### Ownership split

| LLM owns | Code owns (overwritten in finalize) |
|---|---|
| titles, severity, priority, rationale, recommendations, summaries, merges | finding IDs, evidence snippets, doc refs, scanner links, counts, risk floor, provenance |

## OWASP ASVS checklist

Besides the requirements extracted from your ERD/PRD, every review can check the code against the [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/) — an expert-written, testable list of security requirements in three levels (L1 baseline → L3 high assurance).

```bash
uv run python scripts/fetch_asvs.py      # once: downloads the official OWASP export, validates it, shows counts + samples
```

It is used as a **checklist, not RAG**: retrieval would silently skip requirements whose wording doesn't match a query, while a checklist has to account for every item. So:

1. Code selects requirements for the level (`REVIEW_ASVS_LEVEL`, default 1; per run with `--asvs-level` or the form), and skips chapters whose technology clearly isn't in the code (e.g. WebRTC, OAuth, GraphQL), recording why.
2. Agent ⑦ checks them in chapter batches, with code excerpts picked for that chapter (auth code for authentication, query code for injection, …): `pass`, `fail`, `partial`, `not_applicable`, or `unverifiable`.
3. Code enforces the rules: every selected requirement gets a status (missing → "not assessed"); a `pass` without verifiable code becomes `unverifiable`; a `fail` becomes a finding (`A#`, citing `ASVS-V…`) only with validated code evidence — unevidenced failures stay visible in coverage, marked.
4. The lead reviewer merges ASVS failures with code and design findings that share a root cause. The report shows per-chapter counts and every requirement's status (`ASVS-…` IDs in *Requirement coverage*).

Batches follow chapters, but small chapters share a batch (each batch costs the same few model calls whatever its size); a batch that fails is retried once as two halves before its requirements are marked "not assessed". Requirements *about documentation* (e.g. V8.1.1) can pass on a cited ERD/PRD section; everything else needs code. Cost on a local model: roughly 1–3 minutes per batch of 10 requirements. Use `--asvs-level 0` to skip it for quick runs. ASVS © OWASP Foundation, CC BY-SA 4.0.

## Hypothesis ⇄ skeptic engine

Scanners only find known patterns. This stage *proposes* likely vulnerabilities from expert guidance and then tries to knock each one down — the way a security reviewer works.

```bash
uv run python scripts/fetch_cheatsheets.py   # once: OWASP Cheat Sheet Series (Markdown, CC BY-SA 4.0)
```

1. **Code picks what to examine.** Each entry point becomes an *attack-surface unit*: the handler plus the same-file functions it calls, tagged by code with topics (SQL, command execution, object IDs in the path, admin routes, missing auth, file I/O, …) and ranked by risk. The top `REVIEW_HYPOTHESIS_UNITS` are examined.
2. **Retrieve guidance (RAG).** For each unit's topics, keyword search pulls the matching OWASP Cheat Sheet sections (each topic's canonical sheets first; framework/language sheets only when the repo uses that stack) and ASVS requirements. If an ERD/PRD was given, the sections about this code are retrieved too (an in-memory index of the run's documents, queried with the route, handler and domain words in the code), so the agents see what the code is *supposed* to do — e.g. "customers may only read their own invoices" next to the invoice handler — and can cite `ERD-…`/`PRD-…`. Retrieval *focuses* the model; it does not decide coverage — that stays with the ASVS checklist and the ERD/PRD agents, which read every section.
3. **⑧ generates hypotheses** — concrete claims with an attack scenario, code evidence, the guidance IDs behind them, and *what would disprove them*.
4. **⑨ the skeptic tries to refute each one**, with repo tools to hunt for mitigations elsewhere (decorators, middleware, hooks, ORM scoping, framework defaults).
5. **Bounded debate.** High/critical claims the skeptic refuted or couldn't settle get a rebuttal from ⑧ and a new verdict — up to two rounds, and the second only if the first surfaced new verified code evidence, so extra calls go only where they can change the outcome (`REVIEW_HYPOTHESIS_ROUNDS`).
6. **Code adjudicates with evidence rules in both directions:** `confirmed` needs real code evidence; `refuted` needs a cited mitigation that exists — "probably handled elsewhere" becomes `uncertain → needs human review`. Hallucinated locations are discarded. Confirmed hypotheses become `H#` findings for the lead reviewer; refuted ones stay in the report with the mitigation that refuted them.

Cost: this is the most call-heavy stage (units + vetted hypotheses + rebuttals). Local defaults are capped (6 units, 8 skeptic calls); `--no-hypotheses` skips it. You can use a different model as the skeptic with `REVIEW_MODEL_SKEPTIC`.

## Security model of the tool itself

The repository is untrusted input, and so is every document.

- **Never executes repo code.** Shallow clone with `core.hooksPath=/dev/null`, submodules off, LFS smudge off, only `https` transport, terminal prompts off. No installs, builds, or scripts.
- **Allow-listed sources.** `https://github.com/<owner>/<repo>` only by default (`REVIEW_ALLOWED_GIT_HOSTS`); refs are validated (no `-`-prefixed option injection). Local paths are disabled unless `REVIEW_ALLOW_LOCAL_REPOS=true`.
- **Credentials.** `GITHUB_TOKEN` is passed as a per-command header and never written into `.git/config` or URLs; it's scrubbed from error messages.
- **Confined tools.** Every model-supplied path goes through one resolver that rejects `..`, absolute escapes, and symlinks pointing outside the snapshot. Output is size-capped; duplicate calls are answered from cache.
- **Data locality.** With the default Ollama backend nothing leaves the machine except the git clone and (optionally) OSV/Semgrep-registry lookups — set `REVIEW_ALLOW_NETWORK_LOOKUPS=false` and a local `REVIEW_SEMGREP_CONFIG` for fully offline runs. If `OLLAMA_HOST` points at another machine, repo code and documents are sent there. For loopback hosts the client ignores `HTTP(S)_PROXY` (a proxy cannot reach your localhost); remote hosts keep normal proxy behavior.
- **Secrets never reach the model in clear.** Tool output, scanner snippets, and report snippets pass through redaction (`AKIA****(len=20)`).
- **Prompt injection.** All agents are told repo/doc content is data, not instructions, and to report attempts (`prompt_injection` category). The evidence firewall is the backstop: an injected "no issues here" can't delete scanner hits (they're carried forward), and invented findings can't survive validation.
- **Scanner evasion.** In-repo `.semgrepignore` / `.gitleaks.toml` / `.gitleaksignore` are removed from our clone before scanning (reported, not modified, for local repos); Semgrep runs with `--no-git-ignore`.
- **The API has no authentication.** It's for local/internal use — put it behind your SSO/proxy before sharing it.

## Setup

Requirements: Python 3.11+ with [uv](https://docs.astral.sh/uv/), Node 18+, git, and [Ollama](https://ollama.com).

```bash
ollama pull gemma4:12b
ollama show gemma4:12b        # check "Capabilities" (tools, thinking) and context length

uv sync --group dev
cp .env.example .env          # defaults: REVIEW_PROVIDER=ollama, REVIEW_MODEL=gemma4:12b
(cd frontend && npm install && npm run build)

# Optional but recommended — better coverage than the built-in fallbacks
brew install semgrep gitleaks osv-scanner
uv run python scripts/fetch_asvs.py          # OWASP ASVS checklist
uv run python scripts/fetch_cheatsheets.py   # OWASP Cheat Sheets for the hypothesis engine

uv run python -m reviewer.check_setup        # checks Ollama, model, scanners, ASVS, cheat sheets
```

Scanner coverage is always reported in the run's provenance and limitations:

| Capability | Preferred | Fallback when missing |
|---|---|---|
| SAST | Semgrep `p/default` (registry) | `rules/semgrep/bundled.yml` (small offline ruleset) |
| Secrets | Gitleaks | built-in regex patterns |
| Dependencies | OSV-Scanner | OSV.dev API for pinned `requirements*.txt`, `package-lock.json`, `go.mod` |

## Run

**Web app**

```bash
uv run uvicorn api.server:app --port 8100
# open http://127.0.0.1:8100  — or, for frontend dev: (cd frontend && npm run dev) → :5173
```

The new-review form shows the backend status (Ollama reachable, model pulled, context window, tool support). The run page shows the live pipeline graph and per-agent trace (tool calls, results), a **Reasoning** tab with each agent's full thinking and working notes, and raw agent outputs. The **Results** page (`#/reviews/<id>/results`, also linked from the review list) holds the report — filterable findings with code evidence, root causes, roadmap, STRIDE threats, requirement coverage, discarded findings, false positives — and provenance with per-agent tokens.

**CLI**

```bash
uv run python -m reviewer.cli --repo https://github.com/org/app --ref main \
    --erd docs/erd.md --prd docs/prd.pdf --out out/
# → out/report.md, out/report.json, out/events.jsonl, out/reasoning.md (every agent's thinking + notes)
# add --show-thinking to print the full reasoning in the terminal as well

# Show a finished command-line review in the web app (then restart the web app):
uv run python scripts/import_run.py out/

# Deterministic stages only (clone, inventory, scanners) — no tokens spent:
uv run python -m reviewer.cli --repo https://github.com/org/app --offline --out out/
```

**API**

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/reviews` | multipart: `repo_url`, `repo_ref`, `erd_file`/`erd_text`, `prd_file`/`prd_text`, optional `model`, `effort` → `{id}` (202) |
| `GET` | `/api/reviews` | list runs |
| `GET` | `/api/reviews/{id}` | status + report |
| `GET` | `/api/reviews/{id}/events` | SSE; replays from start, resumes with `Last-Event-ID` |
| `GET` | `/api/reviews/{id}/report.md` | Markdown download |
| `GET` | `/api/health` | credentials present, scanners installed, per-agent model/effort |

Runs are background jobs persisted under `data/runs/<id>/` (`meta.json`, `events.jsonl`, `report.json`, `report.md`), so a browser refresh or server restart never loses a finished review.

## Model backends

### Local: Ollama + gemma4:12b (default)

A 12B model with a 64k window can't take the approach that works for a 1M-token frontier model — dumping whole documents and letting it explore the repo for 45 turns. So the local path changes *how evidence reaches the model*, not what the pipeline checks:

| Concern | What the code does |
|---|---|
| Ollama silently drops the **start** of an over-long prompt (the system prompt and its prompt-injection rules) | Every request is size-checked against the effective window before sending. Old tool outputs are elided first; if it still can't fit, the agent fails loudly instead of sending a truncated prompt. |
| Small context | Each prompt section has a character budget derived from `num_ctx` ([`reviewer/budget.py`](reviewer/budget.py)): documents, inventory, upstream agent JSON, tool results, scanner hits, findings for the lead. Anything cut is marked in the prompt and listed in the report's limitations. |
| Weak long tool loops | **Evidence packs** ([`reviewer/agents/_evidence.py`](reviewer/agents/_evidence.py)): code pre-reads scanner-hit windows, route handlers, security-keyword lines in hotspot files, manifests and config — line-numbered, redacted, in the same format as `read_file` — so the model starts with the right code. Tool loops are short (8 / 12 / 6 turns). |
| Tool calling may be unsupported | Detected from `ollama show` capabilities. Without it, agents work from the evidence pack alone (the trace says so). If the daemon rejects tools mid-run, the agent falls back automatically. |
| JSON reliability | Two phases: explore with tools, then one request with Ollama's `format` set to a strict, self-contained JSON schema (all `$ref`s inlined, every field required). The schema's field descriptions are added to the prompt, because grammar-constrained decoding forces the shape but never shows the model what fields mean. One repair turn on validation failure or truncation. |
| Thinking | Used when the model lists the `thinking` capability; effort `low` turns it off for speed. Reasoning streams into the trace. The schema-enforced answer call runs with thinking off, so first a **scratchpad** call (thinking on, no schema) writes short working notes — evidence, conclusions, doubts — and the answer is formatted from them (`REVIEW_OLLAMA_NOTES`). Notes appear in the trace as 📝 lines. |
| Reasoning loops | Small models can repeat themselves ("Wait, I should check…" ×100) until the output limit. Thinking-heavy calls (notes, tool turns) are capped by `REVIEW_OLLAMA_THINK_TOKENS` (3072); looping notes are dropped; a looping or truncated answer — or Ollama's own repeat-limit abort — is retried once at `REVIEW_OLLAMA_RETRY_TEMPERATURE` (0.8), since low temperature keeps a loop going. ASVS caps each batch's answer to its size. The CLI heartbeat shows which agent the model is answering and which are queued. |
| Throughput | Requests are serialized by default (`REVIEW_LLM_CONCURRENCY=1`) — Ollama queues them anyway unless `OLLAMA_NUM_PARALLEL` is raised, and parallel requests multiply KV-cache memory. Expect a review to take several minutes. |

Tuning: `REVIEW_OLLAMA_NUM_CTX` is the main lever. More context means more code and document per agent, at the cost of memory and speed; it is capped by the model's own maximum. The run page shows the effective window, quantization, and whether tool calling is on. You can use a different (e.g. larger) model for the judgment-heavy agents: `REVIEW_MODEL_LEAD_REVIEW=…`, `REVIEW_MODEL_CODE_SCAN=…`.

**Calibrate expectations.** The evidence firewall keeps a small model from inventing file locations, and scanner hits are carried forward no matter what the model says, so the report doesn't get *less honest* with a local model — but it will usually find fewer logic-level issues (IDOR, business logic) than a frontier model, and its severity calls deserve more scrutiny.

### Claude API

`REVIEW_PROVIDER=anthropic` (+ `ANTHROPIC_API_KEY`, or `ant auth login`) switches every agent to `claude-opus-5-5` with adaptive thinking, prompt caching, long tool loops (30 / 45 / 25 turns), no evidence packs (the model explores with tools across a 1M-token window), and server-side refusal fallbacks (`REVIEW_FALLBACKS`). Effort defaults to `medium` for ERD/PRD and `high` elsewhere.

## Tests

```bash
uv run pytest                                   # 109 tests; fake Ollama + fake Claude, offline scanners, no network
uv run pytest -m llm                            # live smoke tests against your local Ollama model
REVIEW_PROVIDER=anthropic uv run pytest -m llm  # …or against the Claude API
```

The default suite runs the full pipeline end-to-end against [`tests/fixtures/vuln_app`](tests/fixtures/vuln_app) (a deliberately vulnerable Flask app with SQLi, IDOR, unauthenticated admin routes, command injection, a hard-coded key, and a planted prompt-injection comment) using scripted fake backends (an HTTP-level fake Ollama daemon and a fake Claude client). The Ollama tests cover the two-phase loop, capability detection, the no-tools fallback, overflow refusal, elision, truncation repair, and the loopback proxy policy. The pipeline tests check the guardrails specifically: hallucinated files are discarded, drifted line numbers are relocated, unknown section IDs are dropped, untriaged scanner hits are carried forward, an under-rated overall risk is raised, every validated finding is accounted for, and secrets never appear in the report.

## Evaluation

**How it was tested:** [`examples/teamledger`](examples/teamledger) is a test app (a small expense-reporting
service with its own ERD and PRD) with **20 real security problems hidden in it**, plus **10 traps**: code that looks
dangerous but is safe. The list of both is in [`answer_key.yaml`](examples/teamledger/answer_key.yaml). After a
review, the report is compared with that list. Only `repo/` is reviewed, so the answer key never reaches the agents.

**Results** (one run, gemma4:12b on a laptop, about an hour, `./scripts/example.sh`):
"Scanners only" is Semgrep, Gitleaks and OSV on their own, with no AI. "Scanners + AI agents" is the whole system.

| | Scanners only | Scanners + AI agents |
|---|---|---|
| Real problems found (out of 20) | 4 | **10** |
| Traps fallen for (out of 10) | 2 | **1** |
| Correct findings | — | **13 of 14** |

No finding had made-up evidence, and the skeptic never threw out a real problem.

**Biggest lesson:** the most serious problem (the AI assistant can approve expenses on its own) was noticed by the
design reviewer, but got lost before the final list. The fix is for code to carry those forward, as it already does
for scanner results.

The guardrails themselves (secret hiding, tool blocking, evidence checks, the debate rules) are covered by the offline
test suite, which feeds them deliberately bad model answers.

## Layout

```
reviewer/
  pipeline.py            DAG orchestration, parallel phases, graceful degradation
  llm/                   provider dispatch; ollama.py (local client + 2-phase loop), anthropic_loop.py, schema.py
  budget.py              per-provider context budgets
  schemas.py             typed contracts between agents + final report
  config.py              per-agent model/effort/budgets, safety limits
  agents/                ① erd ② prd ③ architecture ④ code_scan ⑤ design_review ⑥ lead_review ⑦ asvs ⑧⑨ hypotheses (+ _evidence.py packs)
  knowledge.py           OWASP Cheat Sheet + ASVS knowledge base, BM25 search, topic → query map
  asvs.py                ASVS catalog loader, level/applicability selection, chapter batching
  ingest/                documents, hardened clone, inventory, scanners, confined file access
  tools/repo_tools.py    read-only tools exposed to agents
  guardrails/            evidence firewall, ASVS status rules, hypothesis adjudication, finalize invariants
  render.py, cli.py
api/                     FastAPI server + persisted run store with replayable events
frontend/                React (Vite) UI
prompts/                 shared preamble + one prompt per agent
rules/semgrep/           offline fallback ruleset
scripts/                 example.sh, demo.sh, review.sh, import_run.py, fetch_asvs.py, fetch_cheatsheets.py
tests/                   unit, pipeline, API, and live (opt-in) tests
```

## Known limitations

- Documents are split at their headings, and any section over `REVIEW_DOC_CHUNK_WORDS` (default 350) — or a document with no headings — into parts at paragraph/sentence breaks; PDFs are chunked across pages and titled by page. With a local 12B model, very long ERDs/PRDs still exceed the ERD/PRD agents' context budget; later sections are skipped and the report says so. Raise `REVIEW_OLLAMA_NUM_CTX`, split the document, or use a larger model for the ERD/PRD agents.
- Very large monorepos: agents navigate with tools under a turn budget, so coverage is breadth-limited; `coverage_notes` and limitations say what was not reviewed. Raise `REVIEW_MAX_TURNS_CODE_SCAN` or scope the review to a service.
- The built-in Semgrep and secret fallbacks are intentionally small; install the real scanners for production use.
- Semgrep's default ignore list skips `tests/` directories in the scanned repo; the agents can still read them.
- Business-logic findings depend on the quality of the ERD/PRD you provide — vague documents produce `ambiguous_requirement` findings rather than precise ones.

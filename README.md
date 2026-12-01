# Security Review Assistant

![Nine agents around a shared security review core](docs/images/security-review-agents.png)

A multi-agent AI system that does a first security review of a software service. You give it the **PRD** (what the
product should do), the **ERD** (how it will be built) and a **GitHub repository**. Nine agents review them, and code
checks every claim, so each problem in the report points to a real file and line.

It runs **locally** on [Ollama](https://ollama.com) with `gemma4:12b`, so your code never leaves the machine. The
Claude API can be used instead.

> [!IMPORTANT]
> This is a review aid, not a certification. A human security engineer should confirm the findings before acting.

## Why this exists

- **Security reviews are slow.** A security engineer has to compare the PRD, the ERD and the code. That takes days,
  so reviews are often late, rushed or skipped.
- **Scanners miss design problems.** A missing permission check looks like normal code. You only see it by comparing
  the code with the requirements. Scanners also raise many false alarms.
- **Who it's for:** security engineers who want a strong first draft, and the teams that own the service.

## How it works

```
PRD + ERD + GitHub repo
        │
1. Ingest          (code)    safe copy of the repo, read the documents, run Semgrep, Gitleaks and OSV
2. Understand      (agents)  ERD analyst · PRD analyst · Architecture analyst          ← in parallel
3. Find problems   (agents)  Code reviewer · Design reviewer · ASVS checklist          ← in parallel
4. Challenge       (agents)  Hypothesis agent proposes attacks ⇄ Skeptic tries to disprove them
5. Evidence check  (code)    every file, line, document section and ASVS ID must exist
6. Decide          (agent)   Lead reviewer merges everything into one ranked list
7. Finalize        (code)    adds back serious scanner hits nobody reviewed, sets the minimum risk level
        │
report.md · report.json · events.jsonl · reasoning.md
```

The rule throughout: **agents reason, code checks.**

| Agent | Job |
|---|---|
| ① ERD analyst | Finds the planned design, security controls and requirements |
| ② PRD analyst | Finds user roles, sensitive data and ways the product could be misused |
| ③ Architecture analyst | Maps how the system is really built: entry points, login, data stores |
| ④ Code reviewer | Checks scanner results and looks for problems scanners miss |
| ⑤ Design reviewer | Compares the plan with the code, builds a STRIDE threat model |
| ⑦ ASVS checklist | Checks the code against each relevant [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) requirement |
| ⑧ Hypothesis agent | Proposes likely attacks, using the OWASP Cheat Sheets as guidance |
| ⑨ Skeptic | Tries to disprove each attack. It must show the code that blocks it. |
| ⑥ Lead reviewer | Merges, ranks and explains the final list |

A few design choices:
- **ASVS is a checklist, not a search,** so no requirement is silently skipped.
- **OWASP guidance is found with keyword search (BM25),** not embeddings, because security terms must match exactly.
- **The skeptic debate is capped at two rounds.** The second round only runs if the first found new evidence in the code.

## Safety

- **Read-only.** It never runs the reviewed code and never tests or attacks a live system. Agents only get read-only
  tools (list, read, search). The system refuses to start if any other tool exists, and blocks and logs any request
  for one.
- **No made-up evidence.** A finding that cites a file, line, document section or ASVS ID that doesn't exist is
  removed, and the report says why.
- **Scanner results can't vanish.** Serious scanner hits that no agent reviewed are added back to the report.
- **The repo is untrusted.** Safe clone (no hooks or submodules), files that tell scanners to skip code are removed,
  and secrets are hidden before any model sees them.
- **No silent truncation.** A prompt that is too big for the model is refused, not cut off.
- **Local web app only.** The web app has no login, so don't expose it to a network.

## How to run

### Step 1: Set up (once)

You need Python 3.11+ with [uv](https://docs.astral.sh/uv/), Node 18+, git and [Ollama](https://ollama.com).

```bash
ollama pull gemma4:12b
uv sync --group dev
cp .env.example .env
(cd frontend && npm install && npm run build)
```

Recommended: install the real scanners and download the OWASP data. Without them, small built-in fallbacks are used
and the report says so.

```bash
brew install semgrep gitleaks osv-scanner
uv run python scripts/fetch_asvs.py
uv run python scripts/fetch_cheatsheets.py
```

### Step 2: Check the setup

Start the Ollama app (or run `ollama serve`), then:

```bash
uv run python -m reviewer.check_setup
```

Every line should show ✓. Anything with ✗ comes with a hint on how to fix it.

### Step 3: Run a review

Run these from the project folder. A review with a local model takes **30–60 minutes**. Leave the terminal open:
it prints each stage as it starts and finishes, and a "still working" line every 30 seconds.

**First time? Start with the example app:**

```bash
./scripts/example.sh
```

**A GitHub repository:**

```bash
./scripts/review.sh https://github.com/<owner>/<repo>
./scripts/review.sh https://github.com/<owner>/<repo> --erd erd.md --prd prd.pdf
```

**A folder on your machine:**

```bash
./scripts/review.sh ~/code/my-service --erd docs/erd.md --prd docs/prd.md
```

- The ERD and PRD are optional, but without them the review can't find design problems. They can be `.md`, `.txt`,
  `.pdf` or `.docx`.
- For a private GitHub repo, add `GITHUB_TOKEN=<your token>` to `.env`.
- Only review code you are allowed to review.

Options you can add to any of these commands:

| Option | What it does |
|---|---|
| `--out <folder>` | Save the results in this folder, so the next review doesn't overwrite them |
| `--ref <branch>` | Review a specific branch or tag (GitHub only) |
| `--show-thinking` | Print the agents' full reasoning in the terminal |
| `--no-hypotheses` | Skip the attack-and-skeptic debate (faster) |
| `--asvs-level 0` | Skip the ASVS checklist (much faster) |

### Step 4: Read the results

The results are in `out/`, or `out-teamledger/` for the example app, or the folder you gave with `--out`:

| File | What's in it |
|---|---|
| `report.md` | **The report.** Start here. |
| `reasoning.md` | Every agent's thinking and working notes |
| `events.jsonl` | Every step, tool call and decision (the full log) |
| `report.json` | The report as data |
| `error.md` | Only if the review failed: what went wrong |

### Optional: use the web app

```bash
uv run uvicorn api.server:app --port 8100
```

Open **http://127.0.0.1:8100**. From there you can:
- **start a review** from a form,
- **watch it live:** the pipeline view shows each agent's tool calls, and the **Reasoning** tab shows its thinking,
- **open the results:** findings with their code evidence, the threat model, requirement coverage, and the attack
  ideas the skeptic rejected.

To see a review you ran in the terminal, import it and restart the web app:

```bash
uv run python scripts/import_run.py out-teamledger
```

The web app has no login. Only run it on your own machine.

## Evaluation

**How it was tested:** [`examples/teamledger`](examples/teamledger) is a small expense-reporting app with its own
ERD and PRD. It has **20 real security problems hidden in it**, plus **10 traps**: code that looks dangerous but is
safe. Both are listed in [`answer_key.yaml`](examples/teamledger/answer_key.yaml). After a review, the report is
compared with that list. Only `repo/` is reviewed, so the agents never see the answer key.

**Results** (one run, gemma4:12b on a laptop, about an hour):

| | Scanners only | Scanners + AI agents |
|---|---|---|
| Real problems found (out of 20) | 4 | **10** |
| Traps fallen for (out of 10) | 2 | **1** |
| Correct findings | — | **13 of 14** |

"Scanners only" is Semgrep, Gitleaks and OSV on their own. No finding had made-up evidence, and the skeptic never
threw out a real problem.

**Biggest lesson:** the most serious problem (the AI assistant can approve expenses on its own) was noticed by the
design reviewer, but got lost before the final list. The next fix is for code to carry those forward, as it already
does for scanner results.

## Settings

Settings live in `.env`. See [`.env.example`](.env.example) for the full list. The main ones:

| Setting | Default | Meaning |
|---|---|---|
| `REVIEW_PROVIDER` | `ollama` | `ollama` (local) or `anthropic` (Claude API, needs `ANTHROPIC_API_KEY`) |
| `REVIEW_MODEL` | `gemma4:12b` | Model for all agents. Override one agent with e.g. `REVIEW_MODEL_LEAD_REVIEW`. |
| `REVIEW_OLLAMA_NUM_CTX` | `65536` | Context window for the local model |
| `REVIEW_ASVS_LEVEL` | `1` | OWASP ASVS level to check (1–3) |
| `REVIEW_HYPOTHESES` | `true` | Run the hypothesis ⇄ skeptic debate |
| `REVIEW_ALLOW_LOCAL_REPOS` | `false` | Allow local folders in the web app (the scripts turn it on for their own run) |

## Tests

```bash
uv run pytest            # offline: scripted fake models, no network
uv run pytest -m llm     # optional: short live tests against your local model
```

The offline tests run the whole pipeline on a small vulnerable app in `tests/fixtures/` and check the guardrails:
made-up evidence is removed, secrets never reach the report, blocked tools are refused, and scanner hits are carried
forward.

## Project layout

```
reviewer/            the system
  pipeline.py          runs the stages in order, in parallel where possible
  agents/              one module per agent
  guardrails/          evidence check, read-only policy, debate rules, final checks
  llm/                 model clients (Ollama, Claude)
  ingest/              safe clone, documents, scanners
  knowledge.py         OWASP Cheat Sheet search (BM25)
  asvs.py              OWASP ASVS checklist
prompts/             one prompt per agent, plus shared rules
api/, frontend/      the web app (FastAPI + React)
examples/teamledger/ the evaluation app and its answer key
scripts/             one-command runs and data downloads
tests/               offline test suite
```

OWASP ASVS and the OWASP Cheat Sheet Series are © OWASP Foundation, CC BY-SA 4.0. They are downloaded at setup
and not included in this repository.

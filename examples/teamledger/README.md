# TeamLedger example

A larger, deliberately vulnerable Flask app for evaluating the reviewer. It is more realistic than
the small test fixture in `tests/fixtures/vuln_app`: 17 Python files (about 470 lines) in blueprints and services,
four roles, an AI assistant, a payment webhook, and an ERD/PRD that the code partly breaks.

**Never run or deploy this app.**

| Path | What it is |
|---|---|
| `repo/` | The app. This is the only folder the reviewer sees. |
| `docs/erd.md`, `docs/prd.md` | Engineering and product requirements |
| `answer_key.yaml` | Ground truth: 20 real problems and 10 decoys (safe code that looks risky) |

What the answer key covers:

- **Real problems by type:** 8 visible in the code, 10 that need the ERD/PRD or a missing control
  (design), and 2 specific to the AI assistant.
- **Scanner coverage:** the bundled Semgrep rules flag only 3 of the 20 real problems (V05, V10, V11),
  plus OSV for dependencies (V20) when it has network access. They also raise 2 false alarms on decoys
  (D01, D02). Gitleaks finds nothing. Everything else has to come from the agents.

Run it (takes tens of minutes on a local model):

```bash
./scripts/example.sh                      # full review → out-teamledger/report.md
./scripts/example.sh --no-hypotheses      # without the debate stage, for comparison
uv run python scripts/import_run.py out-teamledger   # then open it in the web app
```

Score each run by matching its findings to the answer key by file and function, then count:
real problems found (recall), findings that are real (precision), decoys reported (false alarms),
and whether the severity matches.


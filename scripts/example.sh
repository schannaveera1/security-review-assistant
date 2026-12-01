#!/usr/bin/env bash
# Review the larger TeamLedger example app with its ERD/PRD.
# Usage: ./scripts/example.sh [extra reviewer flags]     (writes out-teamledger/report.md)
# Score the result against examples/teamledger/answer_key.yaml (kept out of the reviewed folder).
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf /tmp/teamledger && cp -r examples/teamledger/repo /tmp/teamledger   # only the app, never the answer key
export REVIEW_ALLOW_LOCAL_REPOS=true
exec uv run python -m reviewer.cli \
  --repo-path /tmp/teamledger \
  --erd examples/teamledger/docs/erd.md \
  --prd examples/teamledger/docs/prd.md \
  --out out-teamledger "$@"

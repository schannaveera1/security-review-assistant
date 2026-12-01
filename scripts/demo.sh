#!/usr/bin/env bash
# Review the bundled vulnerable Flask app with the bundled ERD/PRD.
# Usage: ./scripts/demo.sh            (writes out/report.md)
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf /tmp/vuln_app && cp -r tests/fixtures/vuln_app /tmp/vuln_app   # outside tests/ so Semgrep scans it
export REVIEW_ALLOW_LOCAL_REPOS=true
exec uv run python -m reviewer.cli \
  --repo-path /tmp/vuln_app \
  --erd tests/fixtures/docs/erd.md \
  --prd tests/fixtures/docs/prd.md \
  --out out "$@"

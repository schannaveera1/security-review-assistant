#!/usr/bin/env bash
# Review a GitHub repo.
# Usage: ./scripts/review.sh <github-url> [erd-file] [prd-file] [branch]
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -ge 1 ] || { echo "usage: $0 <github-url> [erd-file] [prd-file] [branch]"; exit 2; }
args=(--repo "$1" --out out)
[ -n "${2:-}" ] && args+=(--erd "$2")
[ -n "${3:-}" ] && args+=(--prd "$3")
[ -n "${4:-}" ] && args+=(--ref "$4")
exec uv run python -m reviewer.cli "${args[@]}"

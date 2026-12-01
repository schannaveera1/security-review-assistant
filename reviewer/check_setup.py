"""Environment check:  uv run python -m reviewer.check_setup"""

from __future__ import annotations

import shutil
import sys

from .config import DEFAULT_MODEL, PROVIDER, OLLAMA_HOST


def main() -> int:
    ok = True
    print(f"provider: {PROVIDER}   model: {DEFAULT_MODEL}")
    if PROVIDER == "ollama":
        from .llm import OllamaClient

        h = OllamaClient().health(DEFAULT_MODEL)
        if not h["reachable"]:
            ok = False
            print(f"✗ Ollama not reachable at {h['host']} (OLLAMA_HOST={OLLAMA_HOST})\n  → start the Ollama app or run `ollama serve`\n  {h.get('error', '')}")
        elif not h["model_available"]:
            ok = False
            print(f"✓ Ollama {h.get('version')} at {h['host']}\n✗ model {DEFAULT_MODEL} not available\n  → ollama pull {DEFAULT_MODEL}")
        else:
            print(f"✓ Ollama {h.get('version')} at {h['host']}")
            print(f"✓ {DEFAULT_MODEL}: {h.get('parameter_size')} {h.get('quantization') or ''} · capabilities {', '.join(h.get('capabilities') or []) or 'unknown'}")
            print(f"  context: model max {h.get('model_context_length')}, using {h.get('effective_num_ctx')} · tool calling {'on' if h.get('tools') else 'off (evidence packs only)'}")
    else:
        import os

        has_key = bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))
        print(("✓" if has_key else "!") + " Anthropic credentials " + ("found" if has_key else "not in env (an `ant auth login` profile also works)"))
    for tool in ("git", "semgrep", "gitleaks", "osv-scanner"):
        found = shutil.which(tool)
        if tool == "git" and not found:
            ok = False
        print(("✓" if found else "–") + f" {tool}" + ("" if found else " not installed" + (" (required)" if tool == "git" else " (built-in fallback will be used)")))
    from .asvs import AsvsError, load_catalog
    from .config import ASVS_ENABLED, ASVS_LEVEL

    try:
        cat = load_catalog()
        if not ASVS_ENABLED:
            print("– ASVS checklist disabled (REVIEW_ASVS=false)")
        elif cat is None:
            print("– ASVS catalog not installed → uv run python scripts/fetch_asvs.py")
        else:
            lv = cat.counts_by_level()
            print(f"✓ ASVS {cat.version}: checking level {ASVS_LEVEL} ({lv[min(max(ASVS_LEVEL, 1), 3)]} requirements before applicability filtering)")
    except AsvsError as exc:
        print(f"✗ ASVS catalog unreadable: {exc}")
    from .config import CHEATSHEETS_DIR, HYPOTHESIS_ENABLED

    n_cs = len(list(CHEATSHEETS_DIR.glob("*.md"))) if CHEATSHEETS_DIR.exists() else 0
    if not HYPOTHESIS_ENABLED:
        print("– hypothesis engine disabled (REVIEW_HYPOTHESES=false)")
    elif n_cs:
        print(f"✓ OWASP Cheat Sheets: {n_cs} installed (hypothesis engine guidance)")
    else:
        print("– OWASP Cheat Sheets not installed → uv run python scripts/fetch_cheatsheets.py (hypotheses will rely on model knowledge)")
    print("\nready" if ok else "\nnot ready — fix the ✗ items above")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

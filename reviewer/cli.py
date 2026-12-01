"""Command-line entry point.

    uv run python -m reviewer.cli --repo https://github.com/org/app --ref main \\
        --erd docs/erd.md --prd docs/prd.pdf --out out/

``--offline`` runs only the deterministic stages (clone, inventory, scanners)
— useful to check scanner coverage before spending tokens.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

from .ingest.documents import DocumentError, load_document
from .ingest.repo import RepoError
from .llm import OllamaError


def _notes_preview(text: str, limit: int = 160) -> str:
    """One informative line from the scratchpad notes: the first conclusion if there is a
    "Conclusions" part, otherwise the first line with content (headings and labels are skipped)."""
    lines = []
    for raw in text.splitlines():
        line = raw.replace("**", "").replace("__", "").strip().lstrip("-*•").strip()
        if line and not line.startswith(("#", "---", "===")):
            lines.append(line)
    is_label = lambda l: l.endswith(":") and len(l) <= 40
    pick = next((l for l in lines if not is_label(l)), None)
    for k, l in enumerate(lines):
        if is_label(l) and "conclusion" in l.lower():
            pick = next((m for m in lines[k + 1:] if not is_label(m)), pick)
            break
    if not pick:
        return "(empty)"
    return pick[:limit] + ("…" if len(pick) > limit else "")


def _indent(text: str) -> str:
    return "\n".join("      " + line for line in text.strip().splitlines())


class _ReasoningLog:
    """Writes every agent's thinking and working notes to reasoning.md as the run goes."""

    def __init__(self, path: Path):
        self.fh = path.open("w")
        self.fh.write("# Agent reasoning\n\nThe model's thinking and working notes, in the order they happened.\n")
        self.fh.flush()

    def add(self, ev: dict) -> None:
        if ev.get("type") not in ("thinking", "notes"):
            return
        kind = "📝 Working notes" if ev["type"] == "notes" else "💭 Thinking"
        step = f" · step {ev['step']}" if ev.get("step") is not None else ""
        self.fh.write(f"\n## {ev.get('agent', '?')} — {kind}{step}\n\n{ev['text'].strip()}\n")
        self.fh.flush()

    def close(self) -> None:
        self.fh.close()


def _print_event(ev: dict, show_thinking: bool = False) -> None:
    t = ev.get("type")
    if t == "stage":
        status = ev.get("status")
        mark = {"started": "…", "done": "✓", "error": "✗", "skipped": "–"}.get(status, "?")
        extra = f" ({ev['took_ms'] / 1000:.1f}s)" if ev.get("took_ms") is not None else ""
        model = f" [{ev['model']} · {ev['effort']}]" if ev.get("model") else ""
        summary = f" — {ev['summary']}" if ev.get("summary") else (f" — {ev['error']}" if ev.get("error") else "")
        print(f"{mark} {ev['stage']}{model}{extra}{summary}", file=sys.stderr)
    elif t == "tool_call":
        args = json.dumps(ev.get("args", {}))[:120]
        print(f"    {ev['agent']} → {ev['tool']} {args}", file=sys.stderr)
    elif t == "notes":
        print(f"  📝 {ev['agent']} notes: {_notes_preview(ev['text'])}", file=sys.stderr)
        if show_thinking:
            print(_indent(ev["text"]), file=sys.stderr)
    elif t == "thinking":
        if show_thinking:
            print(f"  💭 {ev['agent']} thinking:\n{_indent(ev['text'])}", file=sys.stderr)
        else:
            print(f"  💭 {ev['agent']} thinking ({len(ev['text']):,} chars): {_notes_preview(ev['text'], 120)}", file=sys.stderr)
    elif t == "policy":
        print(f"  🛡 policy {ev['policy']}: {ev['status']}" + (f" — blocked tool {ev['tool']}" if ev.get("tool") else ""), file=sys.stderr)
    elif t == "progress":
        print(f"  ▸ {ev['agent']}: {ev['message']}", file=sys.stderr)
    elif t == "warning":
        print(f"  ! {ev.get('agent', '')}: {ev['message'].splitlines()[-1][:200]}", file=sys.stderr)
    elif t == "discarded":
        print(f"  ⊘ discarded ({ev['agent']}): {ev['title']} — {ev['reason'][:120]}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    # Create the output folder first so every run leaves something behind.
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "error.md").unlink(missing_ok=True)
    try:
        return _main(args)
    except Exception as exc:
        expected = isinstance(exc, (RepoError, DocumentError, OllamaError, OSError))
        detail = f"{type(exc).__name__}: {exc}"
        (args.out / "error.md").write_text(
            "# Security review did not complete\n\n"
            f"```\n{detail if expected else traceback.format_exc()}\n```\n\n"
            "See events.jsonl in this folder for the stages that did run.\n"
        )
        print(f"\nerror: {exc}\n(details written to {args.out / 'error.md'})", file=sys.stderr)
        return 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Multi-agent LLM security review")
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--repo", help="https://github.com/<owner>/<repo>")
    src.add_argument("--repo-path", help="local directory (requires REVIEW_ALLOW_LOCAL_REPOS=true)")
    parser.add_argument("--ref", help="branch or tag")
    parser.add_argument("--erd", type=Path, help="Engineering Requirements Doc (.md/.txt/.pdf/.docx)")
    parser.add_argument("--prd", type=Path, help="Product Requirements Doc (.md/.txt/.pdf/.docx)")
    parser.add_argument("--out", type=Path, default=Path("out"))
    parser.add_argument("--offline", action="store_true", help="deterministic stages only; no LLM calls")
    parser.add_argument("--asvs-level", type=int, choices=[0, 1, 2, 3], help="OWASP ASVS level to check (0 = skip; default REVIEW_ASVS_LEVEL)")
    parser.add_argument("--no-hypotheses", action="store_true", help="skip the hypothesis ⇄ skeptic engine (faster)")
    parser.add_argument("--keep-workspace", action="store_true")
    parser.add_argument("--show-thinking", action="store_true", help="print the model's full reasoning in the terminal (it is always saved to reasoning.md)")
    return parser


def _main(args: argparse.Namespace) -> int:
    print(f"Output folder: {args.out.resolve()}", file=sys.stderr)
    erd = load_document("erd", args.erd.name, args.erd.read_bytes()) if args.erd else None
    prd = load_document("prd", args.prd.name, args.prd.read_bytes()) if args.prd else None

    if args.offline:
        return _offline(args)

    from .llm import make_client
    from .pipeline import ReviewInputs, run_review
    from .render import render_markdown

    inputs = ReviewInputs(repo_url=args.repo, repo_ref=args.ref, repo_path=args.repo_path, erd=erd, prd=prd, asvs_level=args.asvs_level,
                          hypotheses=False if args.no_hypotheses else None)
    # Stream events to disk as they happen so a crash or Ctrl-C still leaves a trace.
    log = (args.out / "events.jsonl").open("w")
    reasoning = _ReasoningLog(args.out / "reasoning.md")
    lock = threading.Lock()
    running: dict[str, float] = {}
    stop = threading.Event()

    def emit(ev: dict) -> None:
        with lock:
            log.write(json.dumps(ev, default=str) + "\n")
            log.flush()
            reasoning.add(ev)
            if ev.get("type") == "stage":
                if ev.get("status") == "started":
                    running[ev["stage"]] = time.monotonic()
                else:
                    running.pop(ev["stage"], None)
        _print_event(ev, show_thinking=args.show_thinking)

    client = make_client()

    def heartbeat() -> None:
        # Local models answer one request at a time and calls take minutes; show liveness, and
        # which agent the model is actually answering — stage timers include time spent queued.
        while not stop.wait(30):
            with lock:
                items = [f"{name} {int(time.monotonic() - t0)}s" for name, t0 in running.items()]
            if not items:
                continue
            line = f"  ⏳ still working: {', '.join(items)}"
            if hasattr(client, "activity"):
                active, queued = client.activity()
                if active:
                    line += f" · model answering: {', '.join(active)}"
                if queued:
                    line += f" · queued: {', '.join(queued)}"
            print(line, file=sys.stderr)

    threading.Thread(target=heartbeat, daemon=True).start()

    try:
        with tempfile.TemporaryDirectory(prefix="secreview-") as ws:
            report = run_review(inputs, client=client, workspace=Path(ws), emit=emit, keep_workspace=args.keep_workspace)
    finally:
        stop.set()
        log.close()
        reasoning.close()
    (args.out / "report.json").write_text(report.model_dump_json(indent=2))
    (args.out / "report.md").write_text(render_markdown(report))
    print(f"\nOverall risk: {report.overall_risk.upper()} · {len(report.findings)} findings → {(args.out / 'report.md').resolve()}")
    return 0


def _offline(args) -> int:
    from .ingest.inventory import build_inventory
    from .ingest.repo import clone_repo, open_local_repo
    from .ingest.scanners import run_all_scanners

    with tempfile.TemporaryDirectory(prefix="secreview-") as ws:
        snap = open_local_repo(args.repo_path) if args.repo_path else clone_repo(args.repo, args.ref, Path(ws))
        inv = build_inventory(snap.root)
        hits, runs, notes = run_all_scanners(snap.root, owned=snap.owned)
        result = {
            "commit_sha": snap.commit_sha,
            "inventory": {k: v for k, v in inv.to_dict().items() if k != "tree"},
            "scanners": [r.model_dump() for r in runs],
            "hits": [h.to_dict() for h in hits],
            "notes": notes,
        }
        snap.cleanup()
    (args.out / "offline.json").write_text(json.dumps(result, indent=2))
    for r in runs:
        print(f"{r.name:16} {r.status:12} {r.hit_count:4} hits  {r.error or ''}", file=sys.stderr)
    print(f"{len(hits)} scanner hits, {inv.file_count} files → {args.out}/offline.json", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

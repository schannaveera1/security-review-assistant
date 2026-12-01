"""Shared context object and helpers for the six agents."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from ..ingest.documents import Document
from ..ingest.inventory import Inventory
from ..ingest.scanners import ScannerHit
from ..schemas import ScannerRunInfo


@dataclass
class ReviewContext:
    """Frozen evidence bundle shared by all agents (built by code before any LLM call)."""

    repo_root: Path
    repo_url: str | None
    commit_sha: str | None
    inventory: Inventory
    erd: Document | None = None
    prd: Document | None = None
    scanner_hits: list[ScannerHit] = field(default_factory=list)
    scanner_runs: list[ScannerRunInfo] = field(default_factory=list)

    def doc_section_ids(self) -> set[str]:
        ids: set[str] = set()
        for doc in (self.erd, self.prd):
            if doc:
                ids |= doc.section_ids()
        return ids


def as_json(value: Any, max_chars: int | None = None) -> str:
    """Serialize for a prompt; with ``max_chars``, progressively trim long lists/strings to fit."""
    data = value.model_dump() if isinstance(value, BaseModel) else value
    if isinstance(data, list):
        data = [d.model_dump() if isinstance(d, BaseModel) else d for d in data]
    text = json.dumps(data, ensure_ascii=False, default=str)
    if max_chars is None or len(text) <= max_chars:
        return text
    for list_cap, str_cap in ((40, 800), (20, 400), (12, 240), (6, 140), (3, 80), (2, 40)):
        text = json.dumps(_trim(data, list_cap, str_cap), ensure_ascii=False, default=str)
        if len(text) <= max_chars:
            return text
    return text[:max_chars] + "…[truncated]"


def _trim(node: Any, list_cap: int, str_cap: int) -> Any:
    if isinstance(node, dict):
        return {k: _trim(v, list_cap, str_cap) for k, v in node.items()}
    if isinstance(node, list):
        out = [_trim(v, list_cap, str_cap) for v in node[:list_cap]]
        if len(node) > list_cap:
            out.append(f"…{len(node) - list_cap} more omitted")
        return out
    if isinstance(node, str) and len(node) > str_cap:
        return node[:str_cap] + "…"
    return node


def block(tag: str, body: str, **attrs: str) -> str:
    attr = "".join(f' {k}="{v}"' for k, v in attrs.items())
    return f"<{tag}{attr}>\n{body}\n</{tag}>"


def scanner_summary(ctx: ReviewContext, limit: int = 60, include_dependencies: bool = True) -> str:
    """Scanner runs + top hits. With ``include_dependencies=False`` dependency advisories are
    summarized in one line (code triages them per package), leaving room for code hits."""
    deps = [h for h in ctx.scanner_hits if h.category == "dependency" and h.package]
    shown = ctx.scanner_hits if include_dependencies else [h for h in ctx.scanner_hits if h not in deps]
    by_sev: dict[str, int] = {}
    for h in shown:
        by_sev[h.severity] = by_sev.get(h.severity, 0) + 1
    runs = [f"- {r.name}: {r.status}" + (f" ({r.hit_count} hits)" if r.status == "ok" else f" — {r.error or ''}") for r in ctx.scanner_runs]
    top = "\n".join(h.compact() for h in shown[:limit])
    more = f"\n… {len(shown) - limit} more (use get_scanner_hits)" if len(shown) > limit else ""
    dep_note = ""
    if deps and not include_dependencies:
        packages = sorted({f"{h.package} {h.version}" for h in deps})
        dep_note = (f"\n\nDependency advisories: {len(deps)} hit(s) in {len(packages)} package(s) ({', '.join(packages[:8])}"
                    f"{'…' if len(packages) > 8 else ''}). Code triages these per package — do not disposition them.")
    return (
        "Scanner runs:\n" + "\n".join(runs)
        + f"\n\nHits by severity: {json.dumps(by_sev)}\n\nTop hits:\n" + (top or "(none)") + more + dep_note
    )

"""Evidence packs: code pre-reads the most relevant code for small-context models.

Large models explore the repo with tools. A local 12B model with a 64k window
does better when code hands it a focused, line-numbered excerpt set up front
(gather deterministically, then reason) and uses tools
only to fill gaps. Excerpts use the same ``<file path lines>`` + ``NNN| ``
format as the ``read_file`` tool, so citations validate identically.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..ingest.files import PathError, read_lines
from ..ingest.inventory import _HOTSPOT_PATTERNS
from ..ingest.scanners import redact_line
from ._base import ReviewContext

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Window:
    file: str
    start: int
    end: int
    why: str
    anchor: int | None = None  # the line this window is about (handler, hit, keyword); labels follow it

    def __post_init__(self) -> None:
        if self.anchor is None:
            self.anchor = max(1, self.start)


def build_evidence_pack(ctx: ReviewContext, focus: str, max_chars: int, architecture=None, labels: set[str] | None = None) -> str:
    if max_chars <= 0:
        return ""
    windows = list(_windows(ctx, focus, architecture, labels))
    return render_windows(ctx, windows, max_chars)


def _windows(ctx: ReviewContext, focus: str, architecture, labels: set[str] | None = None):
    inv = ctx.inventory
    if focus == "asvs":
        # Chapter-targeted: keyword lines for this chapter's topic first, then handlers.
        for spot in inv.hotspot_files:
            yield from _keyword_windows(ctx, spot["file"], labels)
        if architecture is not None:
            for ep in architecture.entry_points:
                yield Window(ep.handler.file, ep.handler.start_line - 3, ep.handler.end_line + 12, f"entry point {ep.route or ep.kind}",
                             ep.handler.start_line)
        for route in inv.candidate_routes:
            yield Window(route["file"], route["line"] - 2, route["line"] + 10, f"route {route['route']}", route["line"])
        for path in (inv.config_files + inv.iac_files)[:6]:
            yield Window(path, 1, 40, "deployment/config")
        return
    if focus == "code":
        for hit in sorted(ctx.scanner_hits, key=lambda h: _SEV_RANK.get(h.severity, 5)):
            if hit.category == "dependency":
                continue  # triaged by code per package; the manifest line adds nothing here
            yield Window(hit.file, hit.start_line - 8, hit.end_line + 8, f"scanner hit {hit.id} {hit.rule_id}", hit.start_line)
    if focus in {"code", "design"} and architecture is not None:
        for ep in architecture.entry_points:
            yield Window(ep.handler.file, ep.handler.start_line - 4, ep.handler.end_line + 18, f"entry point {ep.route or ep.kind}",
                         ep.handler.start_line)
    if focus in {"architecture", "code", "design"}:
        for route in inv.candidate_routes:
            yield Window(route["file"], route["line"] - 2, route["line"] + (14 if focus != "architecture" else 4), f"route {route['route']}",
                         route["line"])
    if focus == "architecture":
        for path in inv.manifests[:6]:
            yield Window(path, 1, 60, "dependency manifest")
        for path in (inv.iac_files + inv.config_files)[:8]:
            yield Window(path, 1, 40, "deployment/config")
    labels = {"architecture": None, "code": None, "design": {"authentication", "authorization", "crypto", "secrets_config"}}[focus]
    for spot in inv.hotspot_files:
        yield from _keyword_windows(ctx, spot["file"], labels)


def _keyword_windows(ctx: ReviewContext, path: str, labels: set[str] | None, per_file: int = 6):
    try:
        lines = read_lines(ctx.repo_root, path)
    except PathError:
        return
    count = 0
    for n, line in enumerate(lines, start=1):
        if len(line) > 1000:
            continue
        for label, pattern in _HOTSPOT_PATTERNS.items():
            if (labels is None or label in labels) and pattern.search(line):
                yield Window(path, n - 5, n + 7, f"{label} keyword", n)
                count += 1
                break
        if count >= per_file:
            return


def _reasons(windows: list[Window], w: Window, start: int, end: int) -> str:
    """Label a rendered excerpt by every window whose anchor it contains.

    Excerpts are trimmed to lines not shown yet, so a window's own label can be
    wrong for what remains (the tail of a login handler window is really the next
    route). Labelling by anchors inside the range keeps the label true.
    """
    inside = [x.why for x in windows if x.file == w.file and start <= (x.anchor or 0) <= end]
    labels = list(dict.fromkeys(inside))
    if not labels:
        return f"context after {w.why}" if (w.anchor or 0) < start else w.why
    return "; ".join(labels[:4]) + (f"; +{len(labels) - 4} more" if len(labels) > 4 else "")


def render_windows(ctx: ReviewContext, windows: list[Window], max_chars: int) -> str:
    covered: dict[str, set[int]] = {}
    blocks: list[str] = []
    used = 0
    omitted = 0
    for w in windows:
        try:
            lines = read_lines(ctx.repo_root, w.file)
        except PathError:
            continue
        start, end = max(1, w.start), min(len(lines), w.end)
        if start > end:
            continue
        seen = covered.setdefault(w.file, set())
        new = [n for n in range(start, end + 1) if n not in seen]
        if len(new) < 3:
            continue
        start, end = new[0], new[-1]
        body = "\n".join(f"{n:>5}| {redact_line(lines[n - 1])[:400]}" for n in range(start, end + 1))
        reason = _reasons(windows, w, start, end).replace('"', "'")
        block = f'<file path="{w.file}" lines="{start}-{end}" reason="{reason}">\n{body}\n</file>'
        if used + len(block) > max_chars:
            omitted += 1
            continue
        blocks.append(block)
        used += len(block)
        seen.update(range(start, end + 1))
    if not blocks:
        return ""
    note = f"\n[{omitted} more excerpt(s) omitted to fit the context budget — use tools to read further if available]" if omitted else ""
    return (
        "Pre-read excerpts selected by code (line-numbered; cite these exact numbers). "
        "They are a starting point, not the whole repository.\n\n" + "\n\n".join(blocks) + note
    )

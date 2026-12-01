"""Correlate validated findings by evidence before the lead reviewer (code, no model).

Different agents often report one bug separately — the code scan, the design
review, a failed ASVS requirement and a confirmed hypothesis all pointing at the
same SQL line. A small lead model given 30 loose findings merges few of them, so
code groups the unambiguous cases itself:

* **Strong** (one issue): findings that share a scanner hit; or have the same
  category and a *precise* reference (≤ 3 lines) overlapping the other's
  reference; or both pin the very same line(s) (≤ 2-line references) whatever
  the category. The lead sees these groups, and anything it leaves undecided is
  merged by code instead of being listed once per agent.
* **Related** (maybe one issue): same category and largely the same handler-sized
  span. One handler can hold several distinct weaknesses (brute force *and*
  session expiry in a login function), so these are only shown to the lead as
  hints — never merged by code.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..schemas import SEVERITY_ORDER, ReviewFinding

PRECISE = 3       # lines: a reference this tight points at one statement
PINPOINT = 2      # lines: both refs this tight on the same lines = same statement
SPAN = 12         # lines: ignore broad references for matching
RELATED_OVERLAP = 0.6


@dataclass
class Correlation:
    groups: list[list[str]] = field(default_factory=list)     # strong, in input order
    related: list[list[str]] = field(default_factory=list)    # hints only
    why: dict[tuple[str, ...], str] = field(default_factory=dict)


def _refs(f: ReviewFinding):
    return [(r.file, r.start_line, r.end_line) for r in f.evidence if r.end_line - r.start_line + 1 <= SPAN]


def _size(r) -> int:
    return r[2] - r[1] + 1


def _overlap(a, b) -> int:
    return max(0, min(a[2], b[2]) - max(a[1], b[1]) + 1) if a[0] == b[0] else 0


def _strong(a: ReviewFinding, b: ReviewFinding) -> str | None:
    if set(a.scanner_hits) & set(b.scanner_hits):
        return "shared scanner hit"
    if "dependency" in (a.category, b.category):
        return None  # one finding per package already; a manifest line says nothing about sameness
    for ra in _refs(a):
        for rb in _refs(b):
            if not _overlap(ra, rb):
                continue
            if _size(ra) <= PINPOINT and _size(rb) <= PINPOINT:
                return f"same line(s) {ra[0]}:{max(ra[1], rb[1])}"
            if a.category == b.category and min(_size(ra), _size(rb)) <= PRECISE:
                return f"same code {ra[0]}:{max(ra[1], rb[1])}-{min(ra[2], rb[2])}"
    return None


def _related(a: ReviewFinding, b: ReviewFinding) -> str | None:
    if a.category != b.category or a.category == "dependency":
        return None
    for ra in _refs(a):
        for rb in _refs(b):
            ov = _overlap(ra, rb)
            if ov and ov / max(_size(ra), _size(rb)) >= RELATED_OVERLAP:
                return f"same handler {ra[0]}:{min(ra[1], rb[1])}-{max(ra[2], rb[2])}"
    return None


def _clusters(findings: list[ReviewFinding], edge) -> tuple[list[list[str]], dict[tuple[str, ...], str]]:
    parent = {f.id: f.id for f in findings}

    def root(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    reasons: dict[str, str] = {}
    for i, a in enumerate(findings):
        for b in findings[i + 1:]:
            why = edge(a, b)
            if why:
                ra, rb = root(a.id), root(b.id)
                if ra != rb:
                    parent[rb] = ra
                    reasons.setdefault(ra, why)
    groups: dict[str, list[str]] = {}
    for f in findings:
        groups.setdefault(root(f.id), []).append(f.id)
    out = [ids for ids in groups.values() if len(ids) > 1]
    return out, {tuple(ids): reasons.get(root(ids[0]), "") for ids in out}


def correlate(findings: list[ReviewFinding]) -> Correlation:
    # Dependency findings are already one per package; scanner-hit links are their only tie.
    groups, why = _clusters(findings, _strong)
    in_group = {i for g in groups for i in g}
    loose = [f for f in findings if f.id not in in_group]
    related, rwhy = _clusters(loose, _related)
    return Correlation(groups=groups, related=related, why={**why, **rwhy})


def describe(corr: Correlation, by_id: dict[str, ReviewFinding]) -> str:
    """Prompt block for the lead reviewer."""
    lines = []
    for g in corr.groups:
        lines.append(f"- SAME ISSUE ({corr.why.get(tuple(g), 'shared evidence')}): {', '.join(g)}")
    for g in corr.related:
        lines.append(f"- POSSIBLY RELATED ({corr.why.get(tuple(g), 'same handler')}): {', '.join(g)} — decide whether these are one issue")
    return "\n".join(lines)


def most_severe(ids: list[str], by_id: dict[str, ReviewFinding]) -> ReviewFinding:
    return max((by_id[i] for i in ids), key=lambda f: (SEVERITY_ORDER.get(f.severity, 0), {"high": 2, "medium": 1}.get(f.confidence, 0)))

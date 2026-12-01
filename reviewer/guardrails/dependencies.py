"""Dependency advisories → one finding per vulnerable package (code, no model).

A dependency advisory needs no code reading to triage: the pinned version is
either in the advisory's affected range or not, and the scanner already decided
that. What a reviewer needs is the action — "upgrade flask 0.12.2 to ≥ X" — not
one finding per advisory. So code:

* groups hits by manifest + package + version;
* merges duplicate advisories (OSV lists the same vulnerability under several
  IDs — GHSA-…, PYSEC-…, CVE-… — and only some carry a severity), keeping the
  highest severity among the aliases;
* computes the lowest version that fixes every advisory with a published fix;
* emits one ``P#`` finding per package, with every hit ID linked so nothing is lost.

Whether the app actually reaches the vulnerable code is not analysed; the
finding says so and confidence stays ``medium``.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from ..ingest.scanners import ScannerHit
from ..schemas import SEVERITY_ORDER, CodeRef, ReviewFinding
from .evidence import validate_code_ref

MAX_LISTED = 12


def _vkey(version: str) -> tuple[int, ...]:
    """Loose version ordering (numeric parts only) — enough to compare fixed versions of one package."""
    return tuple(int(x) for x in re.findall(r"\d+", version or "")) or (0,)


def _advisories(hits: list[ScannerHit]) -> list[list[ScannerHit]]:
    """Cluster hits that are the same vulnerability under different IDs (shared alias)."""
    clusters: list[tuple[set[str], list[ScannerHit]]] = []
    for h in hits:
        ids = set(h.aliases or [h.rule_id])
        overlapping = [c for c in clusters if c[0] & ids]
        merged_ids, merged_hits = set(ids), [h]
        for c in overlapping:
            merged_ids |= c[0]
            merged_hits = c[1] + merged_hits
            clusters.remove(c)
        clusters.append((merged_ids, merged_hits))
    return [c[1] for c in clusters]


def _label(cluster: list[ScannerHit]) -> str:
    ids = list(dict.fromkeys(i for h in cluster for i in (h.aliases or [h.rule_id])))
    cves = [i for i in ids if i.startswith("CVE-")]
    others = [i for i in ids if not i.startswith("CVE-")]
    return " / ".join((cves[:2] + others[:1]) or ids[:1])


def _upgrade_target(current: str, clusters: list[list[ScannerHit]]) -> tuple[str | None, int]:
    """Lowest version ≥ every advisory's nearest fix above ``current``; also how many advisories have no fix."""
    need: list[str] = []
    unfixed = 0
    cur = _vkey(current)
    for cluster in clusters:
        fixes = sorted({f for h in cluster for f in h.fixed if _vkey(f) > cur}, key=_vkey)
        if fixes:
            need.append(fixes[0])
        else:
            unfixed += 1
    return (max(need, key=_vkey) if need else None), unfixed


def dependency_findings(root: Path, hits: list[ScannerHit], start: int = 1) -> list[ReviewFinding]:
    groups: dict[tuple[str, str, str], list[ScannerHit]] = {}
    for h in hits:
        if h.category == "dependency" and h.package:
            groups.setdefault((h.file, h.package, h.version), []).append(h)
    findings: list[ReviewFinding] = []
    for (file, package, version), group in sorted(groups.items(), key=lambda kv: (-max(SEVERITY_ORDER.get(h.severity, 0) for h in kv[1]), kv[0])):
        clusters = _advisories(group)
        sev_of = {id(c): max((h.severity for h in c), key=lambda s: SEVERITY_ORDER.get(s, 0)) for c in clusters}
        clusters.sort(key=lambda c: -SEVERITY_ORDER.get(sev_of[id(c)], 0))
        severity = sev_of[id(clusters[0])]
        counts = Counter(sev_of[id(c)] for c in clusters)
        count_text = ", ".join(f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low") if counts.get(s))
        target, unfixed = _upgrade_target(version, clusters)

        lines = []
        for c in clusters[:MAX_LISTED]:
            first = c[0]
            fixes = sorted({f for h in c for f in h.fixed}, key=_vkey)
            summary = first.message.split(": ", 1)[-1]
            lines.append(f"- {_label(c)} [{sev_of[id(c)]}] {summary[:160]}" + (f" (fixed in {', '.join(fixes[:3])})" if fixes else " (no fixed version published)"))
        if len(clusters) > MAX_LISTED:
            lines.append(f"- … and {len(clusters) - MAX_LISTED} more advisories (see the scanner hits)")

        direct = any(h.direct for h in group)
        ref = None
        if direct:
            ref, _ = validate_code_ref(root, CodeRef(file=file, start_line=group[0].start_line, end_line=group[0].end_line))
        if target and direct:
            rec = f"Upgrade {package} from {version} to {target} or later — the lowest version that fixes every advisory with a published fix."
        elif target:
            rec = (f"{package} is not declared in {file}; another dependency pulls it in. Upgrade that dependency, or pin "
                   f"{package}>={target} (the lowest version that fixes every advisory with a published fix).")
        else:
            rec = f"No fixed version of {package} is published for these advisories; replace the package or apply the advisories' workarounds."
        if target and unfixed:
            rec += f" {unfixed} advisory(ies) have no published fix; check their workarounds."
        cwes = Counter(c for h in group for c in h.cwe)
        findings.append(ReviewFinding(
            id=f"P{start + len(findings)}", source="scanner",
            title=f"Vulnerable {'' if direct else 'transitive '}dependency: {package} {version} "
                  f"({len(clusters)} known advisor{'y' if len(clusters) == 1 else 'ies'}: {count_text})",
            category="dependency", cwe=cwes.most_common(1)[0][0] if cwes else None, severity=severity, confidence="medium",
            description=(f"{package} {version}, pinned in {file}" if direct else
                         f"{package} {version}, not declared in {file} but resolved from its dependency tree,")
                        + f" matches {len(clusters)} published advisories:\n" + "\n".join(lines),
            impact="Depends on whether the application uses the affected functionality of the package; this was not analysed.",
            recommendation=rec,
            evidence=[ref] if ref else [],
            scanner_hits=[h.id for h in group],
            notes=[f"Grouped by code from {len(group)} scanner hit(s) ({len(clusters)} distinct advisories after merging aliases); "
                   "reachability of the vulnerable code was not analysed."],
        ))
    return findings

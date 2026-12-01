"""Finalize: turn the lead reviewer's decisions + validated findings into the report.

Code-owned (always overwritten here): finding IDs, evidence, doc refs,
scanner links, sources, counts, provenance. LLM-owned: titles, severity,
priority, rationale, recommendations, summaries.

Enforced invariants:
* Every validated input finding ends up in the report or in an explicit
  rejection — anything the lead silently skipped is carried forward.
* Findings code grouped as one issue (``guardrails/correlate.py``) that the lead
  left undecided join the lead's decision for the rest of their group, or are
  merged together — never listed once per agent.
* Decisions that cite unknown IDs are dropped (or trimmed).
* Overall risk can't be rated below what the confirmed findings imply.
"""

from __future__ import annotations

from .evidence import fallback_title
from ..schemas import (
    SEVERITY_ORDER,
    ArchitectureModel,
    DesignReview,
    DiscardedFinding,
    FinalFinding,
    FinalReport,
    LeadReview,
    Provenance,
    ReviewFinding,
    RoadmapItem,
)

_RISK_ORDER = {"low": 0, "moderate": 1, "high": 2, "critical": 3}
_PRIORITY_BY_SEV = {"critical": "P0", "high": "P1", "medium": "P2", "low": "P3", "info": "P3"}


def finalize_report(
    *,
    lead: LeadReview | None,
    findings: list[ReviewFinding],
    design: DesignReview | None,
    architecture: ArchitectureModel | None,
    discarded: list[DiscardedFinding],
    false_positive_hits: list[dict],
    validation_notes: list[str],
    limitations: list[str],
    open_questions: list[str],
    provenance: Provenance,
    asvs=None,
    extra_coverage: list | None = None,
    hypotheses=None,
    groups: list[list[str]] | None = None,
) -> FinalReport:
    by_id = {f.id: f for f in findings}
    notes = list(validation_notes)
    final: list[FinalFinding] = []
    accounted: set[str] = set()
    planned: list[tuple[list[str], dict]] = []  # (finding IDs, _merge kwargs) — built at the end

    if lead is not None:
        rejected_ids = set()
        for r in lead.rejected:
            if r.finding_id in by_id and r.finding_id not in accounted:
                rejected_ids.add(r.finding_id)
                f = by_id[r.finding_id]
                discarded.append(DiscardedFinding(agent="lead_review", title=f"{f.id}: {f.title}", reason=r.reason))
        accounted |= rejected_ids
        for decision in lead.decisions:
            ids = [i for i in dict.fromkeys(decision.finding_ids) if i in by_id and i not in accounted]
            dropped = [i for i in decision.finding_ids if i not in by_id]
            if dropped:
                notes.append(f"Lead decision '{decision.title}' referenced unknown IDs {dropped}; ignored them.")
            if not ids:
                notes.append(f"Lead decision '{decision.title}' had no valid finding IDs and was dropped.")
                continue
            accounted |= set(ids)
            planned.append((ids, dict(title=decision.title, severity=decision.severity,
                                      priority=decision.priority, rationale=decision.rationale,
                                      recommendation=decision.recommendation, root_cause=decision.root_cause)))

    for group in groups or []:
        members = [i for i in group if i in by_id]
        left = [i for i in members if i not in accounted]
        if not left:
            continue
        home = next((entry for entry in planned if set(entry[0]) & set(members)), None)
        if home is not None:
            home[0].extend(left)
            notes.append(f"Added {left} to the lead's decision on {[i for i in home[0] if i not in left]}: code matched them as the same issue.")
        else:
            lead_f = max((by_id[i] for i in left), key=lambda f: SEVERITY_ORDER.get(f.severity, 0))
            planned.append((left, dict(
                title=lead_f.title, severity=lead_f.severity, priority=_PRIORITY_BY_SEV[lead_f.severity],
                rationale="Merged by code (same code location or scanner hit); not triaged by the lead reviewer — "
                          "severity is the most severe originating agent's assessment.",
                recommendation=lead_f.recommendation, root_cause="untriaged")))
            if lead is not None:
                notes.append(f"Lead reviewer did not address {left}; merged by code as one issue.")
        accounted |= set(left)
    for ids, kw in planned:
        final.append(_merge(ids, by_id, **kw))

    leftovers = [f for f in findings if f.id not in accounted]
    if leftovers and lead is not None:
        notes.append(f"Lead reviewer did not address {len(leftovers)} validated finding(s); included unmerged: {[f.id for f in leftovers]}.")
    for f in leftovers:
        final.append(_merge(
            [f.id], by_id, title=f.title, severity=f.severity, priority=_PRIORITY_BY_SEV[f.severity],
            rationale="Not triaged by the lead reviewer; severity is the originating agent's assessment.",
            recommendation=f.recommendation, root_cause="untriaged",
        ))

    final.sort(key=lambda f: (f.priority, -SEVERITY_ORDER.get(f.severity, 0), -len(f.evidence)))
    for n, f in enumerate(final, start=1):
        f.id = f"F{n}"

    counts = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    for f in final:
        counts[f.severity] += 1

    floor = _risk_floor(final)
    if lead is not None:
        overall, rationale, summary = lead.overall_risk, lead.risk_rationale, lead.executive_summary
        if _RISK_ORDER[overall] < _RISK_ORDER[floor]:
            notes.append(f"Overall risk raised from '{overall}' to '{floor}' to match confirmed high-confidence findings.")
            overall = floor
        root_causes, roadmap = lead.root_causes, _clean_roadmap(lead.roadmap, by_id)
        positives, lead_limits = lead.positive_observations, lead.limitations
    else:
        overall = floor
        rationale = "Lead reviewer unavailable; overall risk derived from validated finding severities."
        summary = _fallback_summary(final, counts)
        root_causes, roadmap, positives, lead_limits = [], [], [], []
        notes.append("Lead reviewer did not complete; findings are shown as validated but not correlated.")

    return FinalReport(
        executive_summary=summary,
        overall_risk=overall,
        risk_rationale=rationale,
        severity_counts=counts,
        findings=final,
        root_causes=root_causes,
        roadmap=roadmap,
        threats=design.threats if design else [],
        requirement_coverage=(design.requirement_coverage if design else []) + list(extra_coverage or []),
        asvs=asvs,
        hypotheses=hypotheses,
        positive_observations=positives,
        limitations=list(dict.fromkeys([*limitations, *lead_limits])),
        open_questions=open_questions,
        discarded_findings=discarded,
        false_positive_scanner_hits=false_positive_hits,
        guardrail_notes=notes,
        architecture=architecture,
        provenance=provenance,
    )


def _merge(ids, by_id, *, title, severity, priority, rationale, recommendation, root_cause) -> FinalFinding:
    members = [by_id[i] for i in ids]
    # A small model may leave judgment text empty; never show a blank title or fix
    # when the merged findings already carry one.
    title = (title or "").strip() or next((m.title for m in members if m.title.strip()), "") \
        or fallback_title("", members[0].category, members[0].description)
    recommendation = (recommendation or "").strip() or members[0].recommendation
    rationale = (rationale or "").strip() or "The lead reviewer gave no rationale; severity reflects its decision."
    root_cause = (root_cause or "").strip() or "unspecified"
    evidence, seen = [], set()
    for m in members:
        for ref in m.evidence:
            key = (ref.file, ref.start_line, ref.end_line)
            if key not in seen:
                seen.add(key)
                evidence.append(ref)
    confidences = [m.confidence for m in members]
    confidence = "high" if "high" in confidences else ("medium" if "medium" in confidences else "low")
    return FinalFinding(
        id=",".join(ids),
        title=title,
        severity=severity,
        priority=priority,
        confidence=confidence,
        category=members[0].category,
        cwes=sorted({m.cwe for m in members if m.cwe}),
        root_cause=root_cause,
        rationale=rationale,
        description="\n\n".join(dict.fromkeys(m.description for m in members)),
        recommendation=recommendation,
        evidence=evidence,
        doc_refs=sorted({d for m in members for d in m.doc_refs}),
        scanner_hits=sorted({h for m in members for h in m.scanner_hits}, key=lambda h: int(h[1:]) if h[1:].isdigit() else 0),
        merged_from=list(ids),
        sources=sorted({m.source for m in members}),
        notes=[n for m in members for n in m.notes],
    )


def _risk_floor(findings: list[FinalFinding]) -> str:
    floor = "low"
    for f in findings:
        if f.confidence == "low":
            continue
        level = {"critical": "critical", "high": "high", "medium": "moderate"}.get(f.severity, "low")
        if _RISK_ORDER[level] > _RISK_ORDER[floor]:
            floor = level
    return floor


def _clean_roadmap(items: list[RoadmapItem], by_id: dict) -> list[RoadmapItem]:
    return [RoadmapItem(horizon=i.horizon, action=i.action, addresses=[a for a in i.addresses if a in by_id]) for i in items]


def _fallback_summary(final: list[FinalFinding], counts: dict[str, int]) -> str:
    if not final:
        return "No validated findings were produced. See limitations for coverage gaps."
    top = "; ".join(f.title for f in final[:3])
    return f"{len(final)} validated findings ({counts['critical']} critical, {counts['high']} high). Top issues: {top}."

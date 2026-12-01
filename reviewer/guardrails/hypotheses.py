"""Adjudicate the hypothesis ↔ skeptic debate with evidence rules (code, not model).

* ``confirmed`` needs at least one validated code location (from the hypothesis,
  the skeptic's supporting evidence, or a rebuttal); otherwise → ``uncertain``.
* ``refuted`` needs validated *counter-evidence* — the cited mitigation must be
  real code. "Probably handled elsewhere" is not accepted; it becomes
  ``uncertain``. This stops a lazy skeptic from dismissing real bugs.
* A hypothesis with no valid code evidence at any point is discarded.
* Confirmed → finding (high confidence: it survived an adversarial check).
  Uncertain high/critical → low-confidence finding flagged for human review.
  Refuted → kept in the report with the mitigation that refuted it.
"""

from __future__ import annotations

from pathlib import Path

from ..agents.hypotheses import DebateItem, EngineOutput
from ..schemas import SEVERITY_ORDER, DiscardedFinding, HypothesisRecord, HypothesisSummary, ReviewFinding
from .evidence import _validate_refs


def adjudicate(root: Path, out: EngineOutput) -> tuple[list[ReviewFinding], list[DiscardedFinding], HypothesisSummary, list[str]]:
    findings: list[ReviewFinding] = []
    discarded: list[DiscardedFinding] = []
    records: list[HypothesisRecord] = []
    limitations: list[str] = []
    kb_ids = out.knowledge.ids() | out.docs.ids()  # OWASP guidance + this run's ERD/PRD sections

    def record(it: DebateItem, final: str, reason: str, evidence, counter, notes=()) -> HypothesisRecord:
        h = it.hypothesis
        rec = HypothesisRecord(
            id=it.id, unit=it.unit.label, claim=h.claim, attack_scenario=h.attack_scenario, category=h.category, cwe=h.cwe,
            severity=(it.verdicts[-1].adjusted_severity if final == "confirmed" and it.verdicts and it.verdicts[-1].adjusted_severity else h.severity),
            final=final, reason=reason, rounds=len(it.rebuttals), evidence=evidence, counter_evidence=counter,
            guidance_refs=[g for g in h.guidance_refs if g in kb_ids], notes=list(notes),
        )
        records.append(rec)
        return rec

    for it in out.items:
        h = it.hypothesis
        h_refs, h_err = _validate_refs(root, h.evidence)
        bad_guidance = [g for g in h.guidance_refs if g not in kb_ids]
        notes = [f"dropped unknown guidance IDs {bad_guidance}"] if bad_guidance else []
        verdict = it.verdicts[-1] if it.verdicts else None
        extra = []
        if verdict is not None:
            extra += verdict.supporting_evidence
        for rb in it.rebuttals:
            extra += rb.new_evidence
        x_refs, _ = _validate_refs(root, extra)
        evidence = _merge(h_refs, x_refs)

        if not evidence and not (verdict and verdict.verdict == "refuted"):
            discarded.append(DiscardedFinding(agent="hypothesis", title=f"{it.id}: {h.claim[:120]}",
                                              reason="no valid code evidence: " + "; ".join(h_err[:2])))
            continue

        if verdict is None:
            final, reason = "uncertain", f"vetting failed: {it.error or 'no verdict'}"
        elif verdict.verdict == "confirmed":
            final, reason = ("confirmed", verdict.reasoning) if evidence else ("uncertain", "confirmed without valid evidence: " + verdict.reasoning)
        elif verdict.verdict == "refuted":
            counter, _ = _validate_refs(root, verdict.counter_evidence)
            if counter:
                conceded = bool(it.rebuttals and it.rebuttals[-1].stance == "concede")
                record(it, "refuted", verdict.reasoning, evidence, counter, notes + (["hypothesis agent conceded"] if conceded else []))
                continue
            final, reason = "uncertain", "skeptic refuted without citing a real mitigation: " + verdict.reasoning
        else:
            final, reason = "uncertain", verdict.reasoning

        rec = record(it, final, reason, evidence, [], notes)
        severe = SEVERITY_ORDER.get(rec.severity, 0) >= SEVERITY_ORDER["high"]
        if final == "confirmed" or severe:
            findings.append(ReviewFinding(
                id=it.id, source="hypothesis", title=h.claim[:160], category=h.category, cwe=h.cwe, severity=rec.severity,
                confidence="high" if final == "confirmed" else "low",
                description=f"{h.claim}\n\nAttack scenario: {h.attack_scenario}\n\nSkeptic ({final}): {reason}",
                impact=h.attack_scenario,
                recommendation=f"Fix or verify: {h.would_disprove}",
                evidence=evidence, doc_refs=rec.guidance_refs,
                notes=([f"survived {len(it.rebuttals)} rebuttal round(s)"] if it.rebuttals else [])
                + ([] if final == "confirmed" else ["skeptic could not settle this — needs human review"]),
            ))

    for it in out.not_vetted:
        refs, _ = _validate_refs(root, it.hypothesis.evidence)
        if refs:
            record(it, "not_vetted", "over the vetting cap (REVIEW_HYPOTHESIS_MAX_VETTED)", refs, [])
    if out.not_vetted:
        limitations.append(f"{len(out.not_vetted)} lower-severity hypothesis(es) were not vetted (cap REVIEW_HYPOTHESIS_MAX_VETTED); listed for human review.")
    if out.knowledge.empty:
        limitations.append("No OWASP guidance installed for hypothesis generation (run `uv run python scripts/fetch_cheatsheets.py`); hypotheses relied on model knowledge only.")

    counts: dict[str, int] = {}
    for r in records:
        counts[r.final] = counts.get(r.final, 0) + 1
    summary = HypothesisSummary(
        units_examined=len(out.units), units=[f"{u.id} {u.label} [{', '.join(u.topics)}]" for u in out.units],
        generated=len(out.items) + len(out.not_vetted), vetted=len(out.items), counts=counts,
        knowledge={"cheatsheets": out.knowledge.cheatsheet_count, "asvs": out.knowledge.asvs_version, "chunks": len(out.knowledge.chunks),
                   "design_doc_sections": len(out.docs.chunks)},
        records=records,
    )
    return findings, discarded, summary, limitations


def _merge(*lists):
    seen, out = set(), []
    for refs in lists:
        for r in refs:
            k = (r.file, r.start_line, r.end_line)
            if k not in seen:
                seen.add(k)
                out.append(r)
    return out

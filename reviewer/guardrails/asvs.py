"""ASVS guardrail: turn the ASVS agent's batch results into coverage + findings.

Code-enforced rules:
* Every selected requirement gets exactly one status — missing results become
  ``unverifiable`` ("not assessed"), so nothing silently drops off the checklist.
* ``pass`` needs at least one validated code location; otherwise it is
  downgraded to ``unverifiable`` (a false "pass" is worse than an honest unknown).
* ``fail``/``partial`` become findings (``A#``) only with validated code
  evidence; unevidenced failures stay visible in the coverage table, marked.
* Result IDs that aren't in the batch are ignored.
* A requirement *about documentation* (e.g. "authorization documentation
  defines rules…") may pass on a real ERD/PRD section ID instead of code.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from ..asvs import AsvsCatalog, AsvsRequirement, AsvsSelection, chapter_hints
from ..schemas import (
    SEVERITY_ORDER,
    AsvsBatchResult,
    AsvsChapterSummary,
    AsvsResult,
    AsvsSummary,
    RequirementCoverage,
    ReviewFinding,
)
from .evidence import _validate_refs

_STATUS_MAP = {"pass": "implemented", "partial": "partial", "fail": "missing", "not_applicable": "not_applicable", "unverifiable": "unverifiable"}
_DEFAULT_SEVERITY = {1: "medium", 2: "medium", 3: "low"}


def _norm_id(raw: str) -> str:
    rid = (raw or "").strip().upper().removeprefix("ASVS-").removeprefix("ASVS ")
    return rid if rid.startswith("V") else f"V{rid}"


def apply_asvs(
    root: Path,
    catalog: AsvsCatalog,
    selection: AsvsSelection,
    outputs: list[tuple[list[AsvsRequirement], AsvsBatchResult | str]] | None,
    doc_section_ids: set[str] | frozenset[str] = frozenset(),
) -> tuple[list[ReviewFinding], list[RequirementCoverage], AsvsSummary]:
    findings: list[ReviewFinding] = []
    coverage: list[RequirementCoverage] = []
    notes: list[str] = []
    by_chapter: dict[str, Counter] = {}
    unevidenced_fail = downgraded_pass = 0

    results: dict[str, AsvsResult] = {}
    batch_errors: dict[str, str] = {}
    for batch, out in outputs or []:
        ids = {r.id for r in batch}
        if isinstance(out, str):
            for r in batch:
                batch_errors[r.id] = out
            continue
        for res in out.results:
            rid = _norm_id(res.requirement_id)
            if rid in ids and rid not in results:
                results[rid] = res

    for req in selection.selected:
        res = results.get(req.id)
        chapter_key = f"{req.chapter_id} {req.chapter}".strip()
        if res is None:
            why = f"not assessed (batch failed: {batch_errors[req.id][:120]})" if req.id in batch_errors else "not assessed by the ASVS agent"
            status, cov_notes, refs = "unverifiable", why, []
        else:
            refs, _errors = _validate_refs(root, res.evidence)
            status, cov_notes = _STATUS_MAP[res.status], res.rationale
            docs = [d for d in res.doc_refs if d in doc_section_ids] if "documentation" in req.text.lower() else []
            if docs:
                cov_notes = f"[documented in {', '.join(docs)}] {cov_notes}"
            if res.status == "pass" and not refs and docs:
                pass  # documentation requirement met by a real ERD/PRD section
            elif res.status == "pass" and not refs:
                status, cov_notes = "unverifiable", f"[pass claimed without verifiable code evidence] {res.rationale}"
                downgraded_pass += 1
            elif res.status in {"fail", "partial"}:
                if refs:
                    _labels, category = chapter_hints(req.chapter)
                    severity = res.severity_if_failed or _DEFAULT_SEVERITY.get(req.level, "medium")
                    if res.status == "partial" and SEVERITY_ORDER.get(severity, 0) > SEVERITY_ORDER["high"]:
                        severity = "high"
                    findings.append(ReviewFinding(
                        id=f"A{len(findings) + 1}", source="asvs",
                        title=f"ASVS {req.id} {'not met' if res.status == 'fail' else 'partially met'}: {_short(req.text)}",
                        category=category, cwe=req.cwe[0] if req.cwe else None, severity=severity, confidence="medium",
                        description=f"Requirement (L{req.level}): {req.text}\n\nAssessment: {res.rationale}",
                        recommendation=res.recommendation or "Implement the control described by this ASVS requirement.",
                        evidence=refs, doc_refs=[req.ref], kind="requirement_not_implemented",
                    ))
                else:
                    cov_notes = f"[unverified — no valid code evidence] {res.rationale}"
                    unevidenced_fail += 1
        coverage.append(RequirementCoverage(
            requirement_id=req.ref, status=status,
            evidence=[{"file": r.file, "start_line": r.start_line, "end_line": r.end_line, "snippet": r.snippet.splitlines()[0][:200] if r.snippet else None} for r in refs][:3],
            notes=cov_notes,
        ))
        by_chapter.setdefault(chapter_key, Counter())[status] += 1

    if downgraded_pass:
        notes.append(f"{downgraded_pass} 'pass' result(s) had no verifiable code evidence and were recorded as unverifiable.")
    if unevidenced_fail:
        notes.append(f"{unevidenced_fail} failure(s) had no valid code evidence; shown in coverage but not raised as findings.")
    if batch_errors:
        notes.append(f"{len(batch_errors)} requirement(s) were not assessed because their batch failed.")

    total = Counter()
    for c in by_chapter.values():
        total.update(c)
    summary = AsvsSummary(
        version=catalog.version, level=selection.level, source_file=catalog.source_file, sha256=catalog.sha256,
        requirements_selected=len(selection.selected), counts=dict(total),
        chapters=[AsvsChapterSummary(chapter=k, counts=dict(v)) for k, v in by_chapter.items()],
        skipped_chapters=selection.skipped_chapters, notes=notes,
    )
    return findings, coverage, summary


def _short(text: str, n: int = 90) -> str:
    text = text.removeprefix("Verify that ").removeprefix("Verify ")
    return text if len(text) <= n else text[: n - 1].rstrip() + "…"

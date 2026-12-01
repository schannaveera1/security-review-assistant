"""Evidence validation — the hallucination firewall between agents.

Runs on code-scan and design-review output BEFORE the lead reviewer sees it:

* Every CodeRef must point to a real text file inside the snapshot with a
  valid line range. If the model supplied a snippet, it must actually appear
  at (or near) the cited lines; we relocate the line numbers when the snippet
  is found nearby and reject the ref otherwise.
* The stored snippet is always re-read from disk (code-owned), never the
  model's copy.
* Document refs must be real section IDs.
* A finding with no surviving evidence is discarded, with the reason recorded
  in the report so nothing disappears silently.
* High/critical scanner hits that no agent dispositioned are injected as
  ``U#`` findings so a model skipping them cannot hide them.
* Dependency advisories are triaged by code instead: one ``P#`` finding per
  vulnerable package (``guardrails/dependencies.py``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from ..ingest.files import PathError, normalize_rel, read_lines
from ..ingest.scanners import ScannerHit, redact_line
from ..schemas import (
    CodeRef,
    CodeScanResult,
    DesignReview,
    DiscardedFinding,
    ReviewFinding,
    SEVERITY_ORDER,
    ValidatedRef,
)

MAX_REF_LINES = 40
RELOCATE_WINDOW = 30
_WS = re.compile(r"\s+")

# Design findings that are about something *absent* may be evidenced by
# documents alone (the requirement that is violated).
_DOC_ONLY_KINDS = {"missing_control", "ambiguous_requirement", "design_weakness", "requirement_not_implemented"}


@dataclass
class ValidationOutcome:
    findings: list[ReviewFinding] = field(default_factory=list)
    discarded: list[DiscardedFinding] = field(default_factory=list)
    false_positive_hits: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _norm(text: str) -> str:
    return _WS.sub(" ", text or "").strip()


_SENTENCE = re.compile(r"(?<=[.!?])\s")


def fallback_title(title: str | None, category: str | None, description: str | None, limit: int = 100) -> str:
    """The model's title, or — small models often leave it blank — one built from the description."""
    title = _norm(title or "")
    if title:
        return title
    first = _SENTENCE.split(_norm(description or ""), maxsplit=1)[0].rstrip(".")
    if len(first) > limit:
        first = first[:limit].rsplit(" ", 1)[0] + "…"
    label = (category or "finding").replace("_", " ").capitalize()
    return f"{label}: {first}" if first else label


def validate_code_ref(root: Path, ref: CodeRef) -> tuple[ValidatedRef | None, str | None]:
    path = normalize_rel(ref.file)
    try:
        lines = read_lines(root, path)
    except PathError as exc:
        return None, str(exc)
    n = len(lines)
    if n == 0:
        return None, f"{path} is empty"
    start = max(1, int(ref.start_line))
    end = max(start, int(ref.end_line or start))

    snippet_lines = [_norm(l) for l in (ref.snippet or "").splitlines() if _norm(l)]
    # Strip a leading "  12| " if the model copied the tool's line-number prefix.
    snippet_lines = [re.sub(r"^\d+\|\s?", "", l) for l in snippet_lines]
    if snippet_lines:
        anchor = snippet_lines[0]
        located = _locate(lines, anchor, start, end)
        if located is None:
            return None, f"snippet not found near {path}:{start}"
        if located != start:
            span = end - start
            start, end = located, located + span
    if start > n:
        return None, f"{path} has {n} lines; cited line {start}"
    end = min(end, n, start + MAX_REF_LINES - 1)
    text = "\n".join(redact_line(lines[i - 1]) for i in range(start, end + 1))
    return ValidatedRef(file=path, start_line=start, end_line=end, snippet=text[:4000]), None


def _locate(lines: list[str], anchor: str, start: int, end: int) -> int | None:
    def matches(i: int) -> bool:
        if not 1 <= i <= len(lines):
            return False
        line = lines[i - 1]
        # Agents only ever see redacted text, so compare against both forms.
        return anchor in _norm(line) or anchor in _norm(redact_line(line))

    for i in range(start, min(end, len(lines)) + 1):
        if matches(i):
            return i
    for offset in range(1, RELOCATE_WINDOW + 1):
        for i in (start - offset, end + offset):
            if matches(i):
                return i
    return None


def _validate_refs(root: Path, refs: list[CodeRef]) -> tuple[list[ValidatedRef], list[str]]:
    good, errors, seen = [], [], set()
    for ref in refs:
        v, err = validate_code_ref(root, ref)
        if v is None:
            errors.append(err or "invalid reference")
            continue
        key = (v.file, v.start_line, v.end_line)
        if key not in seen:
            seen.add(key)
            good.append(v)
    return good, errors


def _hit_ref(hit: ScannerHit, root: Path) -> ValidatedRef | None:
    v, _ = validate_code_ref(root, CodeRef(file=hit.file, start_line=hit.start_line, end_line=hit.end_line))
    return v


def validate_findings(
    root: Path,
    code_scan: CodeScanResult | None,
    design: DesignReview | None,
    scanner_hits: list[ScannerHit],
    doc_section_ids: set[str],
) -> ValidationOutcome:
    out = ValidationOutcome()
    hits_by_id = {h.id: h for h in scanner_hits}

    # ── code-scan findings ──
    if code_scan is not None:
        for i, f in enumerate(code_scan.findings, start=1):
            refs, errors = _validate_refs(root, f.evidence)
            linked = [h for h in f.related_scanner_hits if h in hits_by_id]
            if not refs:
                # Fall back to the location of a confirmed scanner hit.
                for hid in linked:
                    r = _hit_ref(hits_by_id[hid], root)
                    if r:
                        refs.append(r)
            if not refs:
                out.discarded.append(DiscardedFinding(agent="code_scan", title=fallback_title(f.title, f.category, f.description), reason="no valid code evidence: " + "; ".join(errors[:3])))
                continue
            notes = [f"{len(errors)} cited location(s) failed validation and were dropped"] if errors else []
            unknown_hits = sorted(set(f.related_scanner_hits) - set(linked))
            if unknown_hits:
                notes.append(f"ignored unknown scanner hit IDs {unknown_hits}")
            out.findings.append(ReviewFinding(
                id=f"C{i}", source="code_scan", title=fallback_title(f.title, f.category, f.description), category=f.category, cwe=f.cwe,
                severity=f.severity, confidence=f.confidence, description=f.description, impact=f.impact,
                recommendation=f.recommendation, evidence=refs, scanner_hits=linked, notes=notes,
            ))

    # ── design findings ──
    if design is not None:
        for i, f in enumerate(design.findings, start=1):
            refs, errors = _validate_refs(root, f.code_refs)
            docs = [d for d in f.doc_refs if d in doc_section_ids]
            bad_docs = [d for d in f.doc_refs if d not in doc_section_ids]
            if not refs and not (docs and f.kind in _DOC_ONLY_KINDS):
                reason = "no valid evidence"
                if errors:
                    reason += ": " + "; ".join(errors[:3])
                if bad_docs:
                    reason += f"; unknown section IDs {bad_docs}"
                out.discarded.append(DiscardedFinding(agent="design_review", title=fallback_title(f.title, f.category, f.description), reason=reason))
                continue
            notes = []
            if errors:
                notes.append(f"{len(errors)} cited code location(s) failed validation and were dropped")
            if bad_docs:
                notes.append(f"dropped unknown section IDs {bad_docs}")
            out.findings.append(ReviewFinding(
                id=f"D{i}", source="design_review", title=fallback_title(f.title, f.category, f.description), category=f.category, kind=f.kind,
                severity=f.severity, confidence=f.confidence, description=f.description,
                recommendation=f.recommendation, evidence=refs, doc_refs=docs, notes=notes,
            ))

    # ── scanner hits: dispositions + coverage enforcement ──
    dispositions = {d.hit_id: d for d in (code_scan.scanner_dispositions if code_scan else [])}
    confirmed = {h for f in out.findings for h in f.scanner_hits}
    unknown_dispositions = sorted(set(dispositions) - set(hits_by_id))
    if unknown_dispositions:
        out.notes.append(f"Ignored dispositions for unknown scanner hit IDs: {unknown_dispositions[:10]}")
    dep_hits = [h for h in scanner_hits if h.category == "dependency" and h.package]
    dep_ids = {h.id for h in dep_hits}
    ignored = sorted(set(dispositions) & dep_ids, key=lambda i: int(i[1:]) if i[1:].isdigit() else 0)
    if ignored:
        out.notes.append(f"Ignored model dispositions for dependency advisories {ignored[:10]}; they are triaged by code per package.")
    u = 0
    for hit in scanner_hits:
        if hit.id in dep_ids:
            continue
        d = dispositions.get(hit.id)
        if d and d.disposition == "false_positive" and hit.id not in confirmed:
            out.false_positive_hits.append({**_hit_summary(hit), "rationale": d.rationale})
            continue
        if hit.id in confirmed or SEVERITY_ORDER.get(hit.severity, 0) < SEVERITY_ORDER["high"]:
            continue
        # High/critical hit that is unconfirmed: either untriaged or needs_review.
        ref = _hit_ref(hit, root)
        if ref is None:
            out.notes.append(f"Scanner hit {hit.id} points to an unreadable location ({hit.file}:{hit.start_line}); skipped.")
            continue
        u += 1
        status = "marked needs_review by the code reviewer" if d else "not triaged by the code reviewer"
        out.findings.append(ReviewFinding(
            id=f"U{u}", source="scanner", title=f"{hit.scanner}: {hit.rule_id}",
            category=hit.category, cwe=hit.cwe[0] if hit.cwe else None, severity=hit.severity,
            confidence="low" if not d else "medium", description=hit.message,
            recommendation="Verify this scanner result and remediate if exploitable.",
            evidence=[ref], scanner_hits=[hit.id], notes=[f"Scanner hit {status}." + (f" Reviewer note: {d.rationale}" if d else "")],
        ))
    if u:
        out.notes.append(f"{u} high/critical scanner hit(s) were not confirmed by the code reviewer and were carried forward as U-findings.")
    if dep_hits:
        from .dependencies import dependency_findings  # imports this module

        packages = dependency_findings(root, dep_hits)
        out.findings.extend(packages)
        out.notes.append(f"{len(dep_hits)} dependency advisory hit(s) grouped by code into {len(packages)} package finding(s).")
    return out


def _hit_summary(hit: ScannerHit) -> dict:
    return {"id": hit.id, "scanner": hit.scanner, "rule_id": hit.rule_id, "severity": hit.severity,
            "file": hit.file, "line": hit.start_line, "message": hit.message[:300]}

"""⑧ Hypothesis agent + ⑨ skeptic agent: propose likely vulnerabilities, then try to refute them.

Flow (all sizes bounded by config; code decides what is examined):

1. ``build_units``: code turns entry points into *attack-surface units* — the
   handler plus same-file functions it calls — tags each with topics (SQL,
   object IDs, admin, auth, file I/O, …) and ranks them by risk.
2. For each unit, retrieve expert guidance for its topics (OWASP Cheat
   Sheets + ASVS) and the ERD/PRD passages about that code (what it is
   *supposed* to do), and ask the hypothesis agent what could be wrong. Every
   hypothesis must say what would *disprove* it.
3. The skeptic agent tries to refute each hypothesis, with repo tools to look
   for mitigations elsewhere (middleware, decorators, framework defaults).
4. Bounded debate: high/critical hypotheses the skeptic refuted or couldn't
   settle get a defence from the hypothesis agent, then a new verdict — up to
   two rounds, the second only if the first surfaced new verified code evidence.

Adjudication (evidence rules) lives in ``guardrails/hypotheses.py``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..config import (
    HYPOTHESIS_MAX_VETTED, HYPOTHESIS_PER_UNIT, HYPOTHESIS_ROUNDS, HYPOTHESIS_UNITS, agent_settings, load_prompt,
)
from ..ingest.files import PathError, read_lines
from ..ingest.inventory import _HOTSPOT_PATTERNS
from ..ingest.scanners import redact_line
from ..knowledge import Chunk, KnowledgeBase, docs_for, guidance_for, load_doc_index, stack_labels
from ..llm import AgentResult, AgentUsage, Emit, budget_for, run_structured_agent
from ..schemas import SEVERITY_ORDER, ArchitectureModel, Hypothesis, HypothesisBatch, Rebuttal, SkepticVerdict
from ..guardrails.evidence import _validate_refs
from ..tools.repo_tools import RepoToolBox
from ._base import ReviewContext, as_json, block

NAME = "hypothesis"
_PATH_PARAM = re.compile(r"<[^>]+>|\{[^}]+\}|/:[A-Za-z_]+")
_XSS = re.compile(r"render_template_string|innerHTML|dangerouslySetInnerHTML|Markup\(|\|\s*safe\b|mark_safe|v-html", re.I)
_FUNC_DEF = re.compile(r"^\s*(?:async\s+)?(?:def|function)\s+([A-Za-z_]\w*)\s*\(|^\s*(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?\(")


@dataclass
class Unit:
    id: str
    label: str
    file: str
    start: int
    end: int
    topics: list[str]
    risk: int
    code: str                      # line-numbered, redacted
    extra_ranges: list[tuple[int, int]] = field(default_factory=list)
    doc_refs: list[str] = field(default_factory=list)  # ERD/PRD sections retrieved for this unit


@dataclass
class DebateItem:
    id: str
    unit: Unit
    hypothesis: Hypothesis
    verdicts: list[SkepticVerdict] = field(default_factory=list)
    rebuttals: list[Rebuttal] = field(default_factory=list)
    error: str | None = None


@dataclass
class EngineOutput:
    units: list[Unit]
    items: list[DebateItem]
    not_vetted: list[DebateItem]
    knowledge: KnowledgeBase
    docs: KnowledgeBase = field(default_factory=KnowledgeBase)  # this run's ERD/PRD index


# ── units ────────────────────────────────────────────────────────────────────


def _handler_end(lines: list[str], start: int, limit: int = 60) -> int:
    """End of the handler: next top-level def/decorator/route after start, capped."""
    for n in range(start + 1, min(len(lines), start + limit) + 1):
        line = lines[n - 1]
        if line and not line[0].isspace() and re.match(r"(?:@|def |async def |class |function |export |app\.|router\.)", line):
            if n > start + 1:
                return n - 1
    return min(len(lines), start + limit)


def _called_functions(lines: list[str], start: int, end: int) -> list[tuple[int, int]]:
    defs: dict[str, int] = {}
    for n, line in enumerate(lines, start=1):
        m = _FUNC_DEF.match(line)
        if m:
            defs[m.group(1) or m.group(2)] = n
    body = "\n".join(lines[start - 1:end])
    ranges = []
    for name, line_no in defs.items():
        if not (start <= line_no <= end) and re.search(rf"\b{re.escape(name)}\s*\(", body):
            ranges.append((line_no, min(_handler_end(lines, line_no, 25), line_no + 24)))
    return sorted(ranges)[:3]


def _numbered(lines: list[str], ranges: list[tuple[int, int]]) -> str:
    out = []
    for a, b in ranges:
        out.append("\n".join(f"{n:>5}| {redact_line(lines[n - 1])[:400]}" for n in range(a, b + 1)))
    return "\n   …\n".join(out)


def build_units(ctx: ReviewContext, architecture: ArchitectureModel | None, limit: int) -> list[Unit]:
    candidates: list[tuple[str, int, str, str]] = []  # file, line, label, auth
    if architecture is not None and architecture.entry_points:
        for ep in architecture.entry_points:
            candidates.append((ep.handler.file, ep.handler.start_line, ep.route or ep.kind, ep.authentication))
    else:
        for r in ctx.inventory.candidate_routes:
            candidates.append((r["file"], r["line"], r["route"], "unknown"))
    units: list[Unit] = []
    seen: set[tuple[str, int]] = set()
    for file, line, label, auth in candidates:
        try:
            lines = read_lines(ctx.repo_root, file)
        except PathError:
            continue
        start = max(1, line - 2)
        end = _handler_end(lines, max(line, 1))
        if (file, start) in seen or start > len(lines):
            continue
        seen.add((file, start))
        extra = _called_functions(lines, start, end)
        text = "\n".join("\n".join(lines[a - 1:b]) for a, b in [(start, end), *extra])
        topics = [label_ for label_, pat in _HOTSPOT_PATTERNS.items() if label_ != "file_io" and pat.search(text)]
        if re.search(r"\bopen\(|send_file|sendFile|readFile|writeFile|upload", text):
            topics.append("file_io")
        if _PATH_PARAM.search(label or ""):
            topics.append("object_access")
        if "admin" in (label or "").lower():
            topics.append("admin_function")
        if re.search(r"\b(?:POST|PUT|PATCH|DELETE)\b|methods\s*=\s*\[[^\]]*(?:POST|PUT|PATCH|DELETE)", label + text):
            topics.append("state_change")
        if auth in {"none", "unknown"}:
            topics.append("unauthenticated")
        if _XSS.search(text):
            topics.append("xss")
        hits = [h for h in ctx.scanner_hits if h.file == file and start <= h.start_line <= end]
        risk = (3 if auth == "none" else 1 if auth == "unknown" else 0) + 2 * ("object_access" in topics) \
            + 2 * ("admin_function" in topics) + ("state_change" in topics) + len(set(topics)) + 3 * bool(hits)
        units.append(Unit(id="", label=f"{label} ({file}:{line})", file=file, start=start, end=end,
                          topics=list(dict.fromkeys(topics)), risk=risk, code=_numbered(lines, [(start, end), *extra]),
                          extra_ranges=extra))
    units.sort(key=lambda u: -u.risk)
    units = units[:limit]
    for i, u in enumerate(units, start=1):
        u.id = f"U{i}"
    return units


# ── engine ───────────────────────────────────────────────────────────────────


def _guidance_block(chunks: list[Chunk], max_chars: int,
                    empty: str = "(no guidance documents installed — rely on your security knowledge)") -> str:
    parts, used = [], 0
    for c in chunks:
        text = f"[{c.id}] {c.title}\n{c.text}"
        if used + len(text) > max_chars:
            text = text[: max(0, max_chars - used)]
            if len(text) < 200:
                break
        parts.append(text)
        used += len(text)
    return "\n\n".join(parts) or empty


def _arch_summary(architecture: ArchitectureModel | None, max_chars: int) -> str:
    if architecture is None:
        return "not available"
    return as_json({
        "summary": architecture.summary,
        "authentication": architecture.authentication_mechanism,
        "authorization": architecture.authorization_mechanism,
        "frameworks": architecture.frameworks,
    }, max_chars)


def run(ctx: ReviewContext, client, emit: Emit, architecture: ArchitectureModel | None, kb: KnowledgeBase,
        overrides: dict[str, dict] | None = None) -> AgentResult:
    overrides = overrides or {}
    h_settings = agent_settings("hypothesis", overrides.get("hypothesis"))
    s_settings = agent_settings("skeptic", overrides.get("skeptic"))
    budget = budget_for(client, h_settings.model)
    usage = AgentUsage()

    def add(u: AgentUsage) -> None:
        for f in ("turns", "tool_calls", "input_tokens", "output_tokens", "cache_read_tokens"):
            setattr(usage, f, getattr(usage, f) + getattr(u, f))

    units = build_units(ctx, architecture, HYPOTHESIS_UNITS)
    emit({"type": "progress", "agent": NAME, "message": f"{len(units)} attack-surface unit(s): " + "; ".join(f"{u.id} {u.label} [{', '.join(u.topics)}]" for u in units)})
    arch = _arch_summary(architecture, budget.upstream_json_chars // 2)
    guide_chars = budget.evidence_pack_chars // 2 or 12_000
    doc_index = load_doc_index(ctx.erd, ctx.prd)
    # Design-doc passages share the guidance budget, so prompts don't grow when docs are provided.
    doc_chars = 0 if doc_index.empty else guide_chars // 3
    guide_chars -= doc_chars

    # ── 1. hypothesize ──
    items: list[DebateItem] = []
    guidance_by_unit: dict[str, str] = {}
    docs_by_unit: dict[str, str] = {}
    inv = ctx.inventory
    stack = stack_labels(inv.frameworks + (architecture.frameworks if architecture else []), inv.languages, inv.iac_files)
    for u in units:
        guidance = guidance_for(kb, u.topics, stack=stack)
        guidance_by_unit[u.id] = _guidance_block(guidance, guide_chars)
        docs = docs_for(doc_index, u.label, u.code, u.topics)
        u.doc_refs = [c.id for c in docs]
        if docs:
            docs_by_unit[u.id] = _guidance_block(docs, doc_chars, empty="")
        emit({"type": "progress", "agent": NAME, "message": f"{u.id}: generating hypotheses ({len(guidance)} guidance passages"
              + (f", design docs {', '.join(u.doc_refs)})" if docs else ")")})
        content = "\n\n".join(filter(None, [
            f"Attack-surface unit {u.id}: {u.label}. Topics detected by code: {', '.join(u.topics) or 'none'}.",
            block("code", u.code),
            block("architecture", arch),
            block("design_docs", docs_by_unit[u.id]) if u.id in docs_by_unit else "",
            block("expert_guidance", guidance_by_unit[u.id]),
            f"Propose at most {HYPOTHESIS_PER_UNIT} hypotheses, most severe first.",
        ]))
        try:
            r = run_structured_agent(agent="hypothesis", client=client, settings=h_settings, system=load_prompt("hypothesis"),
                                     user_content=content, output_model=HypothesisBatch, emit=emit)
            add(r.usage)
            for h in r.output.hypotheses[:HYPOTHESIS_PER_UNIT]:
                items.append(DebateItem(id=f"H{len(items) + 1}", unit=u, hypothesis=h))
        except Exception as exc:
            emit({"type": "warning", "agent": NAME, "message": f"{u.id}: hypothesis generation failed: {exc}"})

    # Dedupe (same category + file + overlapping lines), then cap by severity.
    kept: list[DebateItem] = []
    for it in sorted(items, key=lambda i: -SEVERITY_ORDER.get(i.hypothesis.severity, 0)):
        ev = it.hypothesis.evidence[0] if it.hypothesis.evidence else None
        dup = next((k for k in kept if ev and k.hypothesis.category == it.hypothesis.category and k.hypothesis.evidence
                    and k.hypothesis.evidence[0].file == ev.file
                    and abs(k.hypothesis.evidence[0].start_line - ev.start_line) <= 3), None)
        if dup is None:
            kept.append(it)
    to_vet, not_vetted = kept[:HYPOTHESIS_MAX_VETTED], kept[HYPOTHESIS_MAX_VETTED:]
    emit({"type": "progress", "agent": NAME, "message": f"{len(items)} hypotheses → {len(kept)} after dedupe → vetting {len(to_vet)}"})

    tools = RepoToolBox(ctx.repo_root, budget=budget)

    def skeptic(it: DebateItem) -> SkepticVerdict:
        h = it.hypothesis
        history = ""
        if it.rebuttals:
            history = block("previous_round", as_json({"your_verdict": it.verdicts[-1].model_dump(), "rebuttal": it.rebuttals[-1].model_dump()}, 6000))
        content = "\n\n".join(filter(None, [
            f"Try to refute hypothesis {it.id} about unit {it.unit.label}.",
            block("hypothesis", as_json(h, 6000)),
            block("code", it.unit.code),
            block("design_docs", docs_by_unit[it.unit.id][: doc_chars // 2 or None]) if it.unit.id in docs_by_unit else "",
            block("expert_guidance", guidance_by_unit.get(it.unit.id, "")[: guide_chars // 2]),
            history,
        ]))
        r = run_structured_agent(agent="skeptic", client=client, settings=s_settings, system=load_prompt("skeptic"),
                                 user_content=content, output_model=SkepticVerdict, emit=emit, tools=tools)
        add(r.usage)
        return r.output

    # ── 2. vet ──
    for it in to_vet:
        emit({"type": "progress", "agent": "skeptic", "message": f"{it.id} [{it.hypothesis.severity}]: {it.hypothesis.claim[:120]}"})
        try:
            it.verdicts.append(skeptic(it))
        except Exception as exc:
            it.error = f"{type(exc).__name__}: {exc}"
            emit({"type": "warning", "agent": "skeptic", "message": f"{it.id}: vetting failed: {exc}"})

    # ── 3. bounded rebuttal rounds ──
    # Round 1 is open to every contested high/critical claim. A further round
    # only happens for claims whose previous round surfaced *new* verified code
    # evidence — otherwise another exchange would just repeat arguments.
    def evidence_keys(refs) -> set[tuple[str, int]]:
        valid, _ = _validate_refs(ctx.repo_root, refs)
        return {(r.file, r.start_line) for r in valid}

    seen: dict[str, set[tuple[str, int]]] = {}
    for it in to_vet:
        seen[it.id] = evidence_keys(it.hypothesis.evidence)
        if it.verdicts:
            seen[it.id] |= evidence_keys(it.verdicts[-1].counter_evidence + it.verdicts[-1].supporting_evidence)
    fresh: set[str] = set()
    for round_index in range(max(0, HYPOTHESIS_ROUNDS)):
        contested = [it for it in to_vet if it.verdicts and it.verdicts[-1].verdict in {"refuted", "uncertain"}
                     and SEVERITY_ORDER.get(it.hypothesis.severity, 0) >= SEVERITY_ORDER["high"] and not it.error]
        if round_index > 0:
            skipped = [it.id for it in contested if it.id not in fresh]
            if skipped:
                emit({"type": "progress", "agent": NAME, "message": f"no new evidence for {', '.join(skipped)}; debate ends"})
            contested = [it for it in contested if it.id in fresh]
        fresh = set()
        for it in contested:
            emit({"type": "progress", "agent": NAME, "message": f"{it.id}: rebuttal to '{it.verdicts[-1].verdict}'"})
            content = "\n\n".join(filter(None, [
                f"The skeptic answered '{it.verdicts[-1].verdict}' to your hypothesis {it.id}. Defend it with evidence, or concede.",
                block("your_hypothesis", as_json(it.hypothesis, 6000)),
                block("skeptic_verdict", as_json(it.verdicts[-1], 6000)),
                block("code", it.unit.code),
                block("design_docs", docs_by_unit[it.unit.id][: doc_chars // 2 or None]) if it.unit.id in docs_by_unit else "",
            ]))
            try:
                r = run_structured_agent(agent="hypothesis", client=client, settings=h_settings, system=load_prompt("hypothesis"),
                                         user_content=content, output_model=Rebuttal, emit=emit)
                add(r.usage)
                it.rebuttals.append(r.output)
                new = evidence_keys(r.output.new_evidence) - seen[it.id]
                if r.output.stance == "defend":
                    v = skeptic(it)
                    it.verdicts.append(v)
                    new |= evidence_keys(v.counter_evidence + v.supporting_evidence) - seen[it.id]
                seen[it.id] |= new
                if new:
                    fresh.add(it.id)
            except Exception as exc:
                emit({"type": "warning", "agent": NAME, "message": f"{it.id}: rebuttal round failed: {exc}"})

    return AgentResult(output=EngineOutput(units=units, items=to_vet, not_vetted=not_vetted, knowledge=kb, docs=doc_index),
                       usage=usage)

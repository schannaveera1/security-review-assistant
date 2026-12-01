"""Review pipeline: deterministic ingest → 6 agents (parallel where possible) → finalize.

    ingest (code)      docs → sections │ clone @ pinned SHA │ inventory
        │
    phase 1 (parallel) ① ERD   ② PRD   ③ architecture   scanners (code)
        │
    phase 2 (parallel) ④ code scan (arch + scanners)   ⑤ design review (ERD + PRD + arch)   ⑦ ASVS checklist
        │
    phase 2b           ⑧ hypotheses from OWASP guidance per attack-surface unit ⇄ ⑨ skeptic (bounded debate)
        │
    validate (code)    evidence firewall: drop unverifiable findings, carry untriaged hits
        │
    phase 3            ⑥ lead review (validated findings only)
        │
    finalize (code)    merge decisions, enforce invariants, provenance → FinalReport

Events go through ``emit`` (thread-safe callback); shapes are documented in
api/runs.py. Any single agent failure degrades the report instead of
aborting it; the failure is visible in provenance and limitations.
"""

from __future__ import annotations

import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import agents
from .agents import ReviewContext
from .config import AGENTS, agent_settings
from .asvs import AsvsError, load_catalog, repo_signals, select_requirements
from .config import ASVS_ENABLED, ASVS_LEVEL, HYPOTHESIS_ENABLED
from .guardrails.hypotheses import adjudicate
from .knowledge import load_knowledge
from .guardrails.asvs import apply_asvs
from .guardrails.policy import LIVE_VERIFICATION_NOTE, enforce_passive_only
from .guardrails.evidence import validate_findings
from .guardrails.correlate import correlate, describe
from .guardrails.finalize import finalize_report
from .ingest.documents import Document
from .ingest.inventory import build_inventory
from .ingest.repo import RepoSnapshot, clone_repo, open_local_repo
from .ingest.scanners import run_all_scanners
from .llm import AgentRefused, AgentResult, LLMClient, budget_for
from .schemas import AgentRun, DocumentInfo, FinalReport, Provenance

Emit = Callable[[dict[str, Any]], None]


@dataclass
class ReviewInputs:
    repo_url: str | None = None
    repo_ref: str | None = None
    repo_path: str | None = None  # local directory (dev/CLI; gated by REVIEW_ALLOW_LOCAL_REPOS)
    erd: Document | None = None
    prd: Document | None = None
    model_overrides: dict[str, dict[str, str]] = field(default_factory=dict)  # agent -> {"model":..,"effort":..}
    asvs_level: int | None = None  # None = REVIEW_ASVS_LEVEL; 0 = skip ASVS
    hypotheses: bool | None = None  # None = REVIEW_HYPOTHESES; False = skip the hypothesis engine


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class _Stage:
    """Context manager that emits stage start/done/error events with timing."""

    def __init__(self, emit: Emit, stage: str, **extra: Any):
        self.emit, self.stage, self.extra = emit, stage, extra
        self.summary: str | None = None

    def __enter__(self):
        self.started = time.monotonic()
        self.emit({"type": "stage", "stage": self.stage, "status": "started", **self.extra})
        return self

    def __exit__(self, exc_type, exc, tb):
        took = int((time.monotonic() - self.started) * 1000)
        if exc is None:
            self.emit({"type": "stage", "stage": self.stage, "status": "done", "took_ms": took, "summary": self.summary})
        else:
            self.emit({"type": "stage", "stage": self.stage, "status": "error", "took_ms": took, "error": str(exc)})
        return False


def _run_agent(
    client_provider: Any,
    name: str,
    fn: Callable[[], AgentResult],
    emit: Emit,
    runs: dict[str, AgentRun],
    overrides: dict[str, dict[str, str]],
    summarize: Callable[[Any], str],
) -> Any:
    settings = agent_settings(name, overrides.get(name))
    emit({"type": "stage", "stage": name, "status": "started", "model": settings.model, "effort": settings.effort,
          "provider": getattr(client_provider, "provider", None)})
    started = time.monotonic()
    run = AgentRun(agent=name, status="done", provider=getattr(client_provider, "provider", None),
                   model=settings.model, effort=settings.effort)
    output = None
    try:
        result = fn()
        output = result.output
        u = result.usage
        run.turns, run.tool_calls = u.turns, u.tool_calls
        run.input_tokens, run.output_tokens, run.cache_read_tokens = u.input_tokens, u.output_tokens, u.cache_read_tokens
        emit({"type": "agent_output", "agent": name, "data": _serialize(output)})
    except AgentRefused as exc:
        run.status, run.error = "refused", str(exc)
    except Exception as exc:
        run.status, run.error = "error", f"{type(exc).__name__}: {exc}"
        emit({"type": "warning", "agent": name, "message": traceback.format_exc(limit=3)})
    run.took_ms = int((time.monotonic() - started) * 1000)
    runs[name] = run
    emit({
        "type": "stage", "stage": name,
        "status": "done" if run.status == "done" else "error",
        "took_ms": run.took_ms,
        "summary": summarize(output) if output is not None else run.error,
        "usage": {"turns": run.turns, "tool_calls": run.tool_calls, "input_tokens": run.input_tokens, "output_tokens": run.output_tokens},
    })
    return output


def _serialize(output: Any) -> Any:
    """JSON-friendly view of any agent output for the trace (never raises)."""
    from pydantic import BaseModel

    try:
        if isinstance(output, BaseModel):
            return output.model_dump()
        if isinstance(output, list):  # ASVS: [(requirements, AsvsBatchResult | error)]
            return [{"requirements": [r.id for r in reqs], "result": res.model_dump() if isinstance(res, BaseModel) else {"error": res}}
                    for reqs, res in output]
        if hasattr(output, "units") and hasattr(output, "items"):  # hypothesis engine
            return {
                "units": [{"id": u.id, "label": u.label, "topics": u.topics, "risk": u.risk, "docs": u.doc_refs} for u in output.units],
                "debates": [{"id": it.id, "unit": it.unit.id, "hypothesis": it.hypothesis.model_dump(),
                             "verdicts": [v.model_dump() for v in it.verdicts], "rebuttals": [r.model_dump() for r in it.rebuttals],
                             "error": it.error} for it in output.items],
                "not_vetted": [it.hypothesis.claim for it in output.not_vetted],
            }
        return str(output)[:2000]
    except Exception as exc:  # trace output must never fail the agent
        return {"unserializable": str(exc)}


def _skip(name: str, reason: str, emit: Emit, runs: dict[str, AgentRun]) -> None:
    runs[name] = AgentRun(agent=name, status="skipped", error=reason)
    emit({"type": "stage", "stage": name, "status": "skipped", "summary": reason})


def run_review(
    inputs: ReviewInputs,
    *,
    client: LLMClient,
    workspace: Path,
    emit: Emit,
    keep_workspace: bool = False,
) -> FinalReport:
    # Passive-only policy: refuse to start if any agent could reach a running system.
    enforce_passive_only(emit)
    started_at = _now()
    agent_runs: dict[str, AgentRun] = {}
    limitations: list[str] = [LIVE_VERIFICATION_NOTE]
    overrides = inputs.model_overrides

    # ── ingest (deterministic) ────────────────────────────────────────────
    with _Stage(emit, "ingest") as st:
        _startup_checks(client, overrides, emit, limitations, inputs)
        snapshot: RepoSnapshot
        if inputs.repo_path:
            snapshot = open_local_repo(inputs.repo_path)
        else:
            if not inputs.repo_url:
                raise ValueError("repo_url is required")
            snapshot = clone_repo(inputs.repo_url, inputs.repo_ref, workspace)
        inventory = build_inventory(snapshot.root)
        st.summary = (
            f"{inventory.file_count} files, {inventory.total_lines} lines; "
            f"languages: {', '.join(list(inventory.languages)[:4]) or 'none'}; commit {(snapshot.commit_sha or 'n/a')[:12]}"
        )
        emit({"type": "inventory", "data": {k: v for k, v in inventory.to_dict().items() if k != "tree"}})

    ctx = ReviewContext(
        repo_root=snapshot.root, repo_url=snapshot.url or inputs.repo_path, commit_sha=snapshot.commit_sha,
        inventory=inventory, erd=inputs.erd, prd=inputs.prd,
    )
    if not inputs.erd:
        limitations.append("No ERD was provided; intended technical design could not be compared with the code.")
    if not inputs.prd:
        limitations.append("No PRD was provided; data sensitivity and abuse cases are inferred from code only.")

    try:
        # ── phase 1: ERD ∥ PRD ∥ architecture ∥ scanners ─────────────────
        with ThreadPoolExecutor(max_workers=4, thread_name_prefix="phase1") as pool:
            f_erd = pool.submit(_run_agent, client, "erd", lambda: agents.erd.run(ctx, client, emit, overrides.get("erd")), emit, agent_runs, overrides,
                                lambda o: f"{len(o.components)} components, {len(o.security_requirements)} requirements") if ctx.erd else None
            f_prd = pool.submit(_run_agent, client, "prd", lambda: agents.prd.run(ctx, client, emit, overrides.get("prd")), emit, agent_runs, overrides,
                                lambda o: f"{len(o.features)} features, {len(o.abuse_cases)} abuse cases") if ctx.prd else None
            f_arch = pool.submit(_run_agent, client, "architecture", lambda: agents.architecture.run(ctx, client, emit, overrides.get("architecture")), emit, agent_runs, overrides,
                                 lambda o: f"{len(o.components)} components, {len(o.entry_points)} entry points, {len(o.hotspots)} hotspots")
            f_scan = pool.submit(_scanners_stage, ctx, emit, snapshot.owned)
            if not ctx.erd:
                _skip("erd", "No ERD provided", emit, agent_runs)
            if not ctx.prd:
                _skip("prd", "No PRD provided", emit, agent_runs)
            erd = f_erd.result() if f_erd else None
            prd = f_prd.result() if f_prd else None
            architecture = f_arch.result()
            limitations.extend(f_scan.result())

        # ── ASVS selection (deterministic) ───────────────────────────────
        asvs_catalog, asvs_selection = _asvs_plan(ctx, inputs, emit, limitations, agent_runs)

        # ── phase 2: code scan ∥ design review ∥ ASVS ────────────────────
        with ThreadPoolExecutor(max_workers=3, thread_name_prefix="phase2") as pool:
            f_code = pool.submit(_run_agent, client, "code_scan", lambda: agents.code_scan.run(ctx, client, emit, architecture, overrides.get("code_scan")), emit, agent_runs, overrides,
                                 lambda o: f"{len(o.findings)} findings, {len(o.scanner_dispositions)} scanner dispositions")
            f_design = pool.submit(_run_agent, client, "design_review", lambda: agents.design_review.run(ctx, client, emit, erd, prd, architecture, overrides.get("design_review")), emit, agent_runs, overrides,
                                   lambda o: f"{len(o.threats)} threats, {len(o.findings)} findings, {len(o.requirement_coverage)} requirements checked")
            f_asvs = pool.submit(_run_agent, client, "asvs", lambda: agents.asvs.run(ctx, client, emit, architecture, asvs_selection, overrides.get("asvs")), emit, agent_runs, overrides,
                                 lambda o: f"{len(o)} batch(es), {sum(1 for _, r in o if isinstance(r, str))} failed") if asvs_selection else None
            code_scan = f_code.result()
            design = f_design.result()
            asvs_outputs = f_asvs.result() if f_asvs else None

        # ── phase 2b: hypothesis ⇄ skeptic ───────────────────────────────
        hypo_out = None
        if HYPOTHESIS_ENABLED and inputs.hypotheses is not False:
            kb = _knowledge(asvs_catalog)
            hypo_out = _run_agent(client, "hypothesis", lambda: agents.hypotheses.run(ctx, client, emit, architecture, kb, overrides), emit, agent_runs, overrides,
                                  lambda o: f"{len(o.units)} units, {len(o.items)} hypotheses vetted, {len(o.not_vetted)} over cap")
        else:
            _skip("hypothesis", "Hypothesis engine disabled for this run", emit, agent_runs)

        # ── validate evidence (deterministic) ────────────────────────────
        with _Stage(emit, "validate") as st:
            outcome = validate_findings(ctx.repo_root, code_scan, design, ctx.scanner_hits, ctx.doc_section_ids())
            asvs_summary, asvs_coverage = None, []
            if asvs_selection:
                asvs_findings, asvs_coverage, asvs_summary = apply_asvs(ctx.repo_root, asvs_catalog, asvs_selection, asvs_outputs, ctx.doc_section_ids())
                outcome.findings.extend(asvs_findings)
                outcome.notes.extend(asvs_summary.notes)
            hypo_summary = None
            if hypo_out is not None:
                h_findings, h_discarded, hypo_summary, h_limits = adjudicate(ctx.repo_root, hypo_out)
                outcome.findings.extend(h_findings)
                outcome.discarded.extend(h_discarded)
                limitations.extend(h_limits)
            st.summary = f"{len(outcome.findings)} findings kept, {len(outcome.discarded)} discarded, {len(outcome.false_positive_hits)} scanner false positives"
            for d in outcome.discarded:
                emit({"type": "discarded", "agent": d.agent, "title": d.title, "reason": d.reason})

        for name, run in agent_runs.items():
            if run.status in {"error", "refused"}:
                limitations.append(f"The {name} agent did not complete ({run.status}): {run.error}")
        for r in ctx.scanner_runs:
            if r.status != "ok":
                limitations.append(f"Scanner {r.name} {r.status}: {r.error or ''}".strip())

        # ── correlate by evidence (deterministic) ───────────────────────
        correlation = correlate(outcome.findings)
        if correlation.groups or correlation.related:
            emit({"type": "progress", "agent": "validate", "message": f"{len(correlation.groups)} same-issue group(s), "
                  f"{len(correlation.related)} possibly-related group(s): " + "; ".join("+".join(g) for g in correlation.groups + correlation.related)})
        related = describe(correlation, {f.id: f for f in outcome.findings})

        # ── phase 3: lead review ─────────────────────────────────────────
        lead = None
        if outcome.findings or design is not None:
            lead = _run_agent(client, "lead_review", lambda: agents.lead_review.run(ctx, client, emit, outcome.findings, design, architecture, limitations, overrides.get("lead_review"), related=related), emit, agent_runs, overrides,
                              lambda o: f"overall risk {o.overall_risk}; {len(o.decisions)} decisions, {len(o.rejected)} rejected")
        else:
            _skip("lead_review", "No validated findings or design review to assess", emit, agent_runs)

        # ── finalize (deterministic) ─────────────────────────────────────
        with _Stage(emit, "finalize") as st:
            open_questions = []
            for model in (erd, prd, design):
                if model is not None:
                    open_questions += list(getattr(model, "open_questions", []) or [])
            provenance = Provenance(
                repo_url=snapshot.url or inputs.repo_path,
                repo_ref=snapshot.ref,
                commit_sha=snapshot.commit_sha,
                documents=[
                    DocumentInfo(role=d.role, filename=d.filename, sha256=d.sha256, sections=len(d.sections), chars=d.chars)
                    for d in (inputs.erd, inputs.prd) if d
                ],
                scanners=ctx.scanner_runs,
                agents=[agent_runs[a] for a in AGENTS if a in agent_runs],
                started_at=started_at,
                finished_at=_now(),
            )
            report = finalize_report(
                lead=lead, findings=outcome.findings, design=design, architecture=architecture,
                discarded=list(outcome.discarded), false_positive_hits=outcome.false_positive_hits,
                validation_notes=outcome.notes, limitations=limitations,
                open_questions=list(dict.fromkeys(open_questions)), provenance=provenance,
                asvs=asvs_summary, extra_coverage=asvs_coverage, hypotheses=hypo_summary,
                groups=correlation.groups,
            )
            st.summary = f"overall risk {report.overall_risk}; {len(report.findings)} findings"
        return report
    finally:
        if not keep_workspace:
            snapshot.cleanup()


def _knowledge(asvs_catalog):
    """OWASP Cheat Sheets + ASVS for hypothesis retrieval (ASVS loaded even if the checklist was skipped)."""
    catalog = asvs_catalog
    if catalog is None:
        try:
            catalog = load_catalog()
        except AsvsError:
            catalog = None
    return load_knowledge(catalog)


def _asvs_plan(ctx, inputs: ReviewInputs, emit: Emit, limitations: list[str], agent_runs: dict):
    """Load the ASVS catalog and select applicable requirements; (None, None) when skipped."""
    level = ASVS_LEVEL if inputs.asvs_level is None else inputs.asvs_level
    if not ASVS_ENABLED or level <= 0:
        _skip("asvs", "ASVS checklist disabled for this run", emit, agent_runs)
        return None, None
    try:
        catalog = load_catalog()
    except AsvsError as exc:
        _skip("asvs", f"ASVS file unreadable: {exc}", emit, agent_runs)
        limitations.append(f"ASVS checklist not applied: {exc}")
        return None, None
    if catalog is None:
        _skip("asvs", "ASVS file not found — run `uv run python scripts/fetch_asvs.py`", emit, agent_runs)
        limitations.append("ASVS checklist not applied: catalog not downloaded (run `uv run python scripts/fetch_asvs.py`).")
        return None, None
    selection = select_requirements(catalog, min(level, 3), repo_signals(ctx.repo_root))
    emit({"type": "progress", "agent": "asvs",
          "message": f"ASVS {catalog.version} L{selection.level}: {len(selection.selected)} requirements selected; "
                     f"{len(selection.skipped_chapters)} chapter(s) not applicable"})
    if not selection.selected:
        _skip("asvs", "No applicable ASVS requirements at this level", emit, agent_runs)
        return None, None
    return catalog, selection


def _startup_checks(client: Any, overrides: dict, emit: Emit, limitations: list[str], inputs: ReviewInputs) -> None:
    """Fail fast if the model backend is unusable; record context-budget limits."""
    models = sorted({agent_settings(a, overrides.get(a)).model for a in AGENTS})
    if hasattr(client, "model_info"):  # Ollama: daemon reachable + model pulled, else raise now
        for model in models:
            client.model_info(model)
        if hasattr(client, "health"):
            emit({"type": "llm", "data": client.health(models[0])})
    for role, doc in (("erd", inputs.erd), ("prd", inputs.prd)):
        if doc is None:
            continue
        budget = budget_for(client, agent_settings(role, overrides.get(role)).model)
        if len(doc.render()) > budget.doc_chars:
            limitations.append(
                f"The {role.upper()} ({doc.chars:,} chars) exceeds the model's context budget ({budget.doc_chars:,} chars); "
                f"later sections were not analyzed. Raise REVIEW_OLLAMA_NUM_CTX or use a larger-context model."
            )
    budget = budget_for(client, agent_settings("code_scan", overrides.get("code_scan")).model)
    if budget.evidence_pack_chars:
        limitations.append(
            f"Local model with a {budget.context_tokens:,}-token window: repository agents worked from code-selected "
            "excerpts plus limited tool exploration, so coverage is narrower than a large-context review."
        )


def _scanners_stage(ctx: ReviewContext, emit: Emit, owned: bool) -> list[str]:
    with _Stage(emit, "scanners") as st:
        hits, runs, notes = run_all_scanners(ctx.repo_root, owned=owned)
        ctx.scanner_hits, ctx.scanner_runs = hits, runs
        for r in runs:
            emit({"type": "scanner", "data": r.model_dump()})
        for n in notes:
            emit({"type": "warning", "agent": "scanners", "message": n})
        st.summary = f"{len(hits)} hits from " + ", ".join(f"{r.name}({r.status})" for r in runs)
    return notes

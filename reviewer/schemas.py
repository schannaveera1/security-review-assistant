"""Typed contracts between the agents.

Every agent emits one of these models as structured output. Downstream agents
receive the upstream models (as JSON), never free prose, so each hand-off is
explicit and validated.

Ownership rule: the LLM owns *judgment* fields
(titles, severity, rationale, recommendations). Code owns *facts*: finding IDs,
validated evidence snippets, provenance, statistics. The finalize step
overwrites code-owned fields unconditionally.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

SCHEMA_VERSION = 1

Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["high", "medium", "low"]
SEVERITY_ORDER: dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

FindingCategory = Literal[
    "injection",
    "authentication",
    "authorization",
    "secrets",
    "cryptography",
    "input_validation",
    "xss",
    "ssrf",
    "deserialization",
    "path_traversal",
    "dependency",
    "configuration",
    "data_exposure",
    "logging_monitoring",
    "business_logic",
    "prompt_injection",
    "other",
]


# ── shared evidence types ────────────────────────────────────────────────────


class CodeRef(BaseModel):
    """A location in the repository snapshot."""

    file: str = Field(description="Repository-relative path, e.g. 'app/routes/users.py'.")
    start_line: int = Field(description="1-based first line of the evidence.")
    end_line: int = Field(description="1-based last line (inclusive). Keep ranges tight (<= 40 lines).")
    snippet: str | None = Field(
        default=None,
        description="Exact text of the key line(s), copied from read_file output without the line-number prefix.",
    )


class Requirement(BaseModel):
    id: str = Field(description="Stable ID you assign, e.g. 'ERD-R1' or 'PRD-R3'.")
    text: str
    category: str = Field(description="e.g. authentication, authorization, encryption, logging, privacy, availability.")
    sources: list[str] = Field(description="Document section IDs this came from, e.g. ['ERD-4'].")


# ── ① ERD agent ──────────────────────────────────────────────────────────────


class DesignComponent(BaseModel):
    name: str
    description: str
    technology: str | None = None
    responsibilities: list[str]
    sources: list[str]


class DataFlow(BaseModel):
    source: str
    destination: str
    data: str = Field(description="What data moves along this flow.")
    protocol: str | None = None
    crosses_trust_boundary: bool
    sources: list[str]


class DataStore(BaseModel):
    name: str
    technology: str | None = None
    data_stored: str
    classification: Literal["public", "internal", "confidential", "restricted", "unknown"]
    sources: list[str]


class SecurityControl(BaseModel):
    name: str
    description: str
    applies_to: list[str] = Field(description="Component or data-flow names.")
    sources: list[str]


class EngineeringRequirements(BaseModel):
    summary: str
    components: list[DesignComponent]
    data_stores: list[DataStore]
    data_flows: list[DataFlow]
    external_dependencies: list[str]
    trust_boundaries: list[str]
    authentication_design: str = Field(description="How the ERD says users/services authenticate; 'not specified' if absent.")
    authorization_design: str = Field(description="How the ERD says access is controlled; 'not specified' if absent.")
    stated_security_controls: list[SecurityControl]
    security_requirements: list[Requirement]
    assumptions: list[str]
    open_questions: list[str] = Field(description="Security-relevant gaps or ambiguities in the ERD.")


# ── ② PRD agent ──────────────────────────────────────────────────────────────


class UserRole(BaseModel):
    name: str
    description: str
    privileges: list[str]
    sources: list[str]


class ProductFeature(BaseModel):
    name: str
    description: str
    user_roles: list[str]
    data_handled: list[str]
    security_relevance: str = Field(description="Why this feature matters for security, or 'low'.")
    sources: list[str]


class DataAsset(BaseModel):
    name: str
    classification: Literal["pii", "phi", "pci", "credentials", "financial", "confidential", "internal", "public"]
    notes: str
    sources: list[str]


class AbuseCase(BaseModel):
    title: str
    actor: str
    description: str
    related_features: list[str]


class ProductRequirements(BaseModel):
    summary: str
    user_roles: list[UserRole]
    features: list[ProductFeature]
    sensitive_data: list[DataAsset]
    compliance_obligations: list[str] = Field(description="e.g. GDPR, HIPAA, PCI-DSS, SOC 2 — only if stated or clearly implied.")
    security_requirements: list[Requirement]
    abuse_cases: list[AbuseCase]
    open_questions: list[str]


# ── ③ Architecture agent ─────────────────────────────────────────────────────


class ArchComponent(BaseModel):
    name: str
    kind: Literal["web_frontend", "api_service", "worker", "cli", "library", "database", "queue", "cache", "external_service", "infrastructure", "other"]
    paths: list[str] = Field(description="Directories/files that implement this component.")
    technology: str
    description: str


class EntryPoint(BaseModel):
    kind: Literal["http_route", "graphql", "grpc", "websocket", "cli", "queue_consumer", "scheduled_job", "webhook", "other"]
    route: str | None = Field(default=None, description="e.g. 'POST /api/users/{id}'.")
    handler: CodeRef
    authentication: Literal["required", "optional", "none", "unknown"]
    notes: str


class ObservedDataStore(BaseModel):
    name: str
    technology: str
    evidence: list[CodeRef]


class Hotspot(BaseModel):
    file: str
    reason: str = Field(description="Why this file deserves close security reading.")
    priority: Literal["high", "medium", "low"]


class ArchitectureModel(BaseModel):
    summary: str
    languages: list[str]
    frameworks: list[str]
    components: list[ArchComponent]
    entry_points: list[EntryPoint]
    data_stores: list[ObservedDataStore]
    external_services: list[str]
    authentication_mechanism: str = Field(description="What the code actually does; cite files in notes.")
    authorization_mechanism: str
    secrets_management: str
    trust_boundaries: list[str]
    data_flows: list[str]
    hotspots: list[Hotspot]
    notes: list[str]


# ── ④ Code-scan agent ────────────────────────────────────────────────────────


class CodeFinding(BaseModel):
    title: str
    category: FindingCategory
    cwe: str | None = Field(default=None, description="e.g. 'CWE-89'.")
    severity: Severity
    confidence: Confidence
    description: str
    impact: str
    evidence: list[CodeRef] = Field(description="At least one location you actually read.")
    recommendation: str
    related_scanner_hits: list[str] = Field(description="Scanner hit IDs (e.g. 'S4') this finding confirms; empty if none.")


class ScannerDisposition(BaseModel):
    hit_id: str
    disposition: Literal["true_positive", "false_positive", "needs_review"]
    rationale: str


class CodeScanResult(BaseModel):
    summary: str
    findings: list[CodeFinding]
    scanner_dispositions: list[ScannerDisposition]
    coverage_notes: list[str] = Field(description="What you reviewed and what you could not cover.")


# ── ⑤ Security design review agent ───────────────────────────────────────────


class Threat(BaseModel):
    id: str = Field(description="e.g. 'T1'.")
    stride: Literal["spoofing", "tampering", "repudiation", "information_disclosure", "denial_of_service", "elevation_of_privilege"]
    title: str
    description: str
    affected_components: list[str]
    likelihood: Literal["high", "medium", "low"]
    impact: Literal["high", "medium", "low"]
    existing_mitigations: list[str]
    gaps: list[str]


class DesignFinding(BaseModel):
    title: str
    kind: Literal[
        "missing_control",
        "requirement_not_implemented",
        "implementation_deviates_from_design",
        "undocumented_component",
        "design_weakness",
        "ambiguous_requirement",
    ]
    category: FindingCategory
    severity: Severity
    confidence: Confidence
    description: str
    doc_refs: list[str] = Field(description="Document section IDs, e.g. ['ERD-4', 'PRD-2'].")
    code_refs: list[CodeRef]
    related_threats: list[str]
    recommendation: str


class RequirementCoverage(BaseModel):
    requirement_id: str
    status: Literal["implemented", "partial", "missing", "unverifiable", "not_applicable"]
    evidence: list[CodeRef]
    notes: str


class DesignReview(BaseModel):
    summary: str
    threats: list[Threat]
    findings: list[DesignFinding]
    requirement_coverage: list[RequirementCoverage]
    open_questions: list[str]


# ── ⑦ ASVS checklist agent ───────────────────────────────────────────────────


class AsvsResult(BaseModel):
    requirement_id: str = Field(description="The ASVS ID exactly as given, e.g. 'V6.2.1'.")
    status: Literal["pass", "fail", "partial", "not_applicable", "unverifiable"] = Field(
        description="pass = code demonstrably meets it; fail = code demonstrably violates it or the control is absent "
                    "where it is needed; partial = met in some places only; not_applicable = the feature does not exist "
                    "in this system; unverifiable = cannot tell from the code shown.")
    evidence: list[CodeRef] = Field(description="Code that shows the pass/fail. Required for pass, fail, and partial.")
    doc_refs: list[str] = Field(default=[], description="ERD-/PRD- section IDs from design_docs, only for requirements about "
                                                          "documentation (e.g. 'authorization documentation defines rules'); else empty.")
    rationale: str = Field(description="One or two sentences: what in the code supports the status.")
    severity_if_failed: Severity | None = Field(default=None, description="For fail/partial: realistic severity in this system.")
    recommendation: str | None = Field(default=None, description="For fail/partial: the specific fix.")


class AsvsBatchResult(BaseModel):
    results: list[AsvsResult]


class AsvsChapterSummary(BaseModel):
    chapter: str
    counts: dict[str, int]


class AsvsSummary(BaseModel):
    version: str
    level: int
    source_file: str
    sha256: str
    requirements_selected: int
    counts: dict[str, int]
    chapters: list[AsvsChapterSummary]
    skipped_chapters: dict[str, str]
    notes: list[str] = []


class ValidatedRef(BaseModel):
    file: str
    start_line: int
    end_line: int
    snippet: str



# ── ⑧ hypothesis agent / ⑨ skeptic agent ─────────────────────────────────────


class Hypothesis(BaseModel):
    claim: str = Field(description="One sentence: what is wrong, e.g. 'GET /api/invoices/<id> returns any customer's invoice'.")
    attack_scenario: str = Field(description="Who sends what input, and what they gain.")
    category: FindingCategory
    cwe: str | None = None
    severity: Severity = Field(description="Severity IF the claim is true.")
    evidence: list[CodeRef] = Field(description="The code that makes you suspect this.")
    guidance_refs: list[str] = Field(description="IDs of the provided guidance (CS:… or ASVS-…) and design-doc sections "
                                                  "(ERD-… or PRD-…) that support this; empty if none.")
    would_disprove: str = Field(description="What the skeptic should look for that would make this claim false "
                                            "(e.g. 'an ownership check in a decorator or before_request hook').")


class HypothesisBatch(BaseModel):
    hypotheses: list[Hypothesis]


class SkepticVerdict(BaseModel):
    verdict: Literal["refuted", "confirmed", "uncertain"] = Field(
        description="refuted = you found the mitigation (cite it); confirmed = you looked for mitigations and the flaw is "
                    "real and reachable; uncertain = cannot settle it from the code.")
    reasoning: str
    counter_evidence: list[CodeRef] = Field(description="For refuted: the code that mitigates the claim. Required.")
    supporting_evidence: list[CodeRef] = Field(description="For confirmed: code showing the flaw is reachable/unmitigated.")
    adjusted_severity: Severity | None = Field(default=None, description="For confirmed: severity in context, if different.")


class Rebuttal(BaseModel):
    stance: Literal["defend", "concede"]
    argument: str = Field(description="Why the skeptic's reasoning or counter-evidence does not hold (or why you concede).")
    new_evidence: list[CodeRef] = Field(description="Additional code supporting the defence; empty when conceding.")


class HypothesisRecord(BaseModel):
    """Code-owned trail of one hypothesis through the debate."""

    id: str
    unit: str
    claim: str
    attack_scenario: str
    category: str
    cwe: str | None
    severity: str
    final: Literal["confirmed", "refuted", "uncertain", "not_vetted"]
    reason: str
    rounds: int
    evidence: list[ValidatedRef]
    counter_evidence: list[ValidatedRef]
    guidance_refs: list[str]
    notes: list[str] = []


class HypothesisSummary(BaseModel):
    units_examined: int
    units: list[str]
    generated: int
    vetted: int
    counts: dict[str, int]
    knowledge: dict[str, str | int | None]
    records: list[HypothesisRecord]


# ── ⑥ Lead security reviewer ─────────────────────────────────────────────────


class FindingDecision(BaseModel):
    finding_ids: list[str] = Field(description="Input finding IDs merged into this item, e.g. ['C2', 'D1'].")
    title: str
    severity: Severity
    priority: Literal["P0", "P1", "P2", "P3"]
    rationale: str = Field(description="Why this severity/priority, including exploitability and context.")
    recommendation: str
    root_cause: str = Field(description="Name of the root-cause group this belongs to.")


class RejectedFinding(BaseModel):
    finding_id: str
    reason: str


class RootCause(BaseModel):
    name: str
    description: str


class RoadmapItem(BaseModel):
    horizon: Literal["immediate", "short_term", "long_term"]
    action: str
    addresses: list[str] = Field(description="Input finding IDs.")


class LeadReview(BaseModel):
    executive_summary: str
    overall_risk: Literal["critical", "high", "moderate", "low"]
    risk_rationale: str
    decisions: list[FindingDecision]
    rejected: list[RejectedFinding]
    root_causes: list[RootCause]
    roadmap: list[RoadmapItem]
    positive_observations: list[str]
    limitations: list[str]


# ── code-owned final report ──────────────────────────────────────────────────


class ReviewFinding(BaseModel):
    """A validated finding as passed to the lead reviewer (code-owned IDs/evidence)."""

    id: str
    source: Literal["code_scan", "design_review", "scanner", "asvs", "hypothesis"]
    title: str
    category: str
    cwe: str | None = None
    severity: Severity
    confidence: Confidence
    description: str
    impact: str = ""
    recommendation: str
    evidence: list[ValidatedRef] = []
    doc_refs: list[str] = []
    scanner_hits: list[str] = []
    kind: str | None = None
    notes: list[str] = []


class FinalFinding(BaseModel):
    id: str
    title: str
    severity: Severity
    priority: str
    confidence: Confidence
    category: str
    cwes: list[str]
    root_cause: str
    rationale: str
    description: str
    recommendation: str
    evidence: list[ValidatedRef]
    doc_refs: list[str]
    scanner_hits: list[str]
    merged_from: list[str]
    sources: list[str]
    notes: list[str] = []


class DiscardedFinding(BaseModel):
    agent: str
    title: str
    reason: str


class AgentRun(BaseModel):
    agent: str
    status: Literal["done", "error", "skipped", "refused"]
    provider: str | None = None
    model: str | None = None
    effort: str | None = None
    turns: int = 0
    tool_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    took_ms: int = 0
    error: str | None = None


class ScannerRunInfo(BaseModel):
    name: str
    status: Literal["ok", "unavailable", "error", "skipped"]
    version: str | None = None
    hit_count: int = 0
    took_ms: int = 0
    error: str | None = None


class DocumentInfo(BaseModel):
    role: Literal["erd", "prd"]
    filename: str
    sha256: str
    sections: int
    chars: int


class Provenance(BaseModel):
    repo_url: str | None
    repo_ref: str | None
    commit_sha: str | None
    documents: list[DocumentInfo]
    scanners: list[ScannerRunInfo]
    agents: list[AgentRun]
    started_at: str
    finished_at: str
    testing_mode: str = "passive"  # code-owned: this reviewer never performs active testing
    schema_version: int = SCHEMA_VERSION


class FinalReport(BaseModel):
    executive_summary: str
    overall_risk: Literal["critical", "high", "moderate", "low"]
    risk_rationale: str
    severity_counts: dict[str, int]
    findings: list[FinalFinding]
    root_causes: list[RootCause]
    roadmap: list[RoadmapItem]
    threats: list[Threat]
    requirement_coverage: list[RequirementCoverage]
    asvs: AsvsSummary | None = None
    hypotheses: HypothesisSummary | None = None
    positive_observations: list[str]
    limitations: list[str]
    open_questions: list[str]
    discarded_findings: list[DiscardedFinding]
    false_positive_scanner_hits: list[dict]
    guardrail_notes: list[str]
    architecture: ArchitectureModel | None
    provenance: Provenance
    schema_version: int = SCHEMA_VERSION

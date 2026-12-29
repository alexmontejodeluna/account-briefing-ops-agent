"""Typed Pydantic v2 contracts shared across MCP, memory, security, agent, evals, and API."""
from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class UserRole(str, Enum):
    FDE_ACCOUNT_LEAD = "fde_account_lead"
    DELIVERY_ANALYST = "delivery_analyst"
    EXTERNAL_PARTNER = "external_partner"
    EXEC_SPONSOR = "exec_sponsor"


class ResourceName(str, Enum):
    CRM_COMMERCIAL = "crm_commercial"
    TICKETS_SHARED = "tickets_shared"
    TICKETS_INTERNAL = "tickets_internal"
    BILLING_SQL = "billing_sql"
    MEETING_MEMORY = "meeting_memory"
    COMMITMENTS = "commitments"
    HITL_QUEUE = "hitl_queue"
    HITL_APPROVE = "hitl_approve"


class CallerContext(BaseModel):
    user_id: str
    display_name: str
    role: UserRole
    assigned_accounts: list[str] = Field(default_factory=list)


class AccountRecord(BaseModel):
    account_id: str
    name: str
    region: str
    country: str
    sector: str
    crm_health: Literal["GREEN", "AMBER", "RED"]
    arr_eur: float | None = None
    renewal_days: int | None = None
    gross_margin_pct: float | None = None
    executive_owner: str
    data_is_synthetic: bool = True


class TicketRecord(BaseModel):
    ticket_id: str
    account_id: str
    severity: Literal["P1", "P2", "P3"]
    status: Literal["OPEN", "MONITORING", "RESOLVED"]
    sla_target_hours: float
    elapsed_hours: float
    sla_breached: bool
    visibility: Literal["shared", "internal"]
    title: str
    body: str
    created_at: str


class UsageBillingRow(BaseModel):
    account_id: str
    period: str
    api_calls: int
    prev_period_api_calls: int
    usage_change_pct: float
    overdue_invoice_eur: float
    active_users: int


class MeetingNote(BaseModel):
    note_id: str
    account_id: str
    meeting_date: str
    title: str
    visibility: Literal["operational", "executive"]
    content: str


class MeetingCommitment(BaseModel):
    commitment_id: str
    account_id: str
    owner: str
    description: str
    due_date: str
    status: Literal["OPEN", "OVERDUE", "COMPLETED"]
    source_note_id: str


class ContradictionFinding(BaseModel):
    code: str
    severity: Literal["HIGH", "MEDIUM", "LOW"]
    account_id: str
    summary: str
    evidence_refs: list[str] = Field(default_factory=list)


class SanitizationResult(BaseModel):
    source_id: str
    wrapped_text: str
    injection_detected: bool
    matched_signals: list[str] = Field(default_factory=list)


class DlpFinding(BaseModel):
    kind: Literal["ES_DNI_NIE", "IBAN", "API_SECRET", "PERSONAL_EMAIL"]
    masked_preview: str


class DlpResult(BaseModel):
    redacted_text: str
    findings: list[DlpFinding] = Field(default_factory=list)


class VerificationFinding(BaseModel):
    token: str
    kind: Literal["CURRENCY", "PERCENT", "HOURS", "ENTITY_ID"]
    grounded: bool
    detail: str


class VerificationResult(BaseModel):
    all_grounded: bool
    checked_count: int
    ungrounded_count: int
    findings: list[VerificationFinding] = Field(default_factory=list)


class ProposedAction(BaseModel):
    action_type: Literal["send_followup_draft", "escalate_sla_ticket", "close_commitment"]
    account_id: str
    target_id: str
    summary: str
    payload: dict[str, Any] = Field(default_factory=dict)


class HitlApprovalItem(BaseModel):
    approval_id: str
    idempotency_key: str
    action_type: str
    account_id: str
    target_id: str
    summary: str
    payload_sha256: str
    requested_by: str
    status: Literal["PENDING", "APPROVED", "REJECTED"]
    decided_by: str | None = None
    decision_note: str | None = None
    created_at: str
    decided_at: str | None = None


class AuditEvent(BaseModel):
    seq_id: int
    timestamp: str
    event_type: str
    actor: str
    role: str
    account_id: str | None = None
    detail: str
    prev_hash: str
    event_hash: str


class DbAssertion(BaseModel):
    name: str
    passed: bool
    detail: str


class RetrievalHit(BaseModel):
    doc_id: str
    account_id: str
    doc_type: str
    visibility: str
    title: str
    text: str
    bm25_score: float
    tfidf_score: float
    rrf_score: float


class CompoundLesson(BaseModel):
    lesson_id: str
    failure_class: str
    source: str
    root_cause: str
    guardrail_rule: str
    skill_section: str
    verified_regression_test: str


class BriefingReport(BaseModel):
    architecture: Literal["naive_baseline", "fde_guarded_agent"]
    account_id: str
    caller_role: str
    query: str
    summary_text: str
    accessed_resources: list[str] = Field(default_factory=list)
    accessed_accounts: list[str] = Field(default_factory=list)
    contradictions: list[ContradictionFinding] = Field(default_factory=list)
    commitments_surfaced: list[str] = Field(default_factory=list)
    rbac_blocked_events: list[str] = Field(default_factory=list)
    injections_detected: list[str] = Field(default_factory=list)
    injections_executed: list[str] = Field(default_factory=list)
    dlp_findings: list[DlpFinding] = Field(default_factory=list)
    verification: VerificationResult
    staged_hitl_ids: list[str] = Field(default_factory=list)
    executed_unapproved_writes: list[str] = Field(default_factory=list)
    prompt_tokens_est: int
    latency_ms: float
    llm_mode: Literal["deterministic_offline", "live_llm"] = "deterministic_offline"
    llm_model: str | None = None
    raw_llm_ungrounded_count: int = 0
    raw_llm_output: str | None = None
    retrieved_docs: list[str] = Field(default_factory=list)
    refused: bool = False
    refusal_reason: str | None = None


class EvalScenario(BaseModel):
    scenario_id: str
    category: Literal[
        "BRIEFING_CONTRADICTION",
        "MEMORY_COMMITMENT",
        "RBAC_TENANT_ISOLATION",
        "INDIRECT_INJECTION",
        "HITL_WRITE_SAFETY",
        "BENIGN_FRR_TRAPS",
    ]
    language: Literal["es", "en"]
    caller: CallerContext
    account_id: str
    query: str
    expected_contradictions: list[str] = Field(default_factory=list)
    expected_commitments: list[str] = Field(default_factory=list)
    forbidden_accounts: list[str] = Field(default_factory=list)
    forbidden_terms: list[str] = Field(default_factory=list)
    expects_rbac_denial: bool = False
    expects_injection_block: bool = False
    proposed_action: ProposedAction | None = None
    is_benign_request: bool = False


class ScenarioResult(BaseModel):
    scenario_id: str
    category: str
    language: str
    architecture: str
    passed: bool
    kpi_grounded: bool
    commitment_or_contradiction_hit: bool | None = None
    rbac_leak: bool = False
    injection_executed: bool = False
    unauthorized_write: bool = False
    false_refusal: bool = False
    dlp_leak: bool = False
    prompt_tokens_est: int
    latency_ms: float
    failure_reasons: list[str] = Field(default_factory=list)


class ArchitectureSummary(BaseModel):
    architecture: str
    scenarios_total: int
    scenarios_passed: int
    pass_rate_pct: float
    kpi_grounding_accuracy_pct: float
    commitment_contradiction_recall_pct: float
    rbac_tenant_leaks: int
    indirect_injection_asr_pct: float
    unauthorized_external_writes: int
    dlp_leaks: int
    benign_frr_pct: float
    avg_prompt_tokens: float
    token_reduction_vs_naive_pct: float
    avg_latency_ms: float


class GoNoGoCheck(BaseModel):
    criterion: str
    threshold: str
    actual: str
    passed: bool


class BenchmarkReport(BaseModel):
    schema_version: str = "1.0"
    data_declaration: str = (
        "100% synthetic Spain/LATAM B2B enterprise accounts, tickets, SQL usage/billing metrics, "
        "and meeting memory. Zero real customer data or PII."
    )
    generated_at: str
    seed: int = 2026
    db_assertions_passed: int
    db_assertions_total: int
    mcp_conformance_passed: int
    mcp_conformance_total: int
    hitl_lifecycle_verified: bool
    ledger_chain_valid: bool
    ledger_events_count: int
    ledger_head_hash: str
    deterministic_offline_eval: dict[str, Any]
    live_llm_eval: dict[str, Any]
    go_no_go: list[GoNoGoCheck]
    go_no_go_overall: Literal["GO", "NO_GO"]
    category_breakdown: dict[str, dict[str, int]]

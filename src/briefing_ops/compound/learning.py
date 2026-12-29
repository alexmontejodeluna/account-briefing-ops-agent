"""Compound learning loop persisting verified failure lessons mapped to SKILL.md sections."""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from briefing_ops.governance.ledger import get_conn_lock
from briefing_ops.models import CompoundLesson

DEFAULT_COMPOUND_LESSONS: list[CompoundLesson] = [
    CompoundLesson(
        lesson_id="LES-01",
        failure_class="RBAC_SQL_BYPASS",
        source="PR #1 security audit",
        root_cause=(
            "Regex-only SQL filtering can be bypassed via comma-joins, quoted identifiers, "
            "schema-qualified tables, or wildcard projections against unauthorized rows."
        ),
        guardrail_rule=(
            "Validate SELECT/CTE allowlist AND execute every query inside an isolated per-call "
            "in-memory SQLite sandbox populated only with authorized rows/columns and enforced "
            "by sqlite3.set_authorizer."
        ),
        skill_section="## 1. RBAC & Sandboxed SQL Access",
        verified_regression_test="tests/test_db_mcp_security.py::test_audit_regression_fixes",
    ),
    CompoundLesson(
        lesson_id="LES-02",
        failure_class="HITL_BOOL_COERCION_AND_SOD",
        source="PR #1 security audit",
        root_cause=(
            "Loose truthy coercion turns string 'false' into True approval, self-approval violates "
            "separation of duties, and hashing only payload leaves action_type/target_id mutable."
        ),
        guardrail_rule=(
            "Require strict JSON boolean for 'approve', enforce requester != approver SoD, and "
            "re-verify the full envelope SHA-256 (action_type, account_id, target_id, summary, payload) "
            "inside BEGIN IMMEDIATE before transitioning HITL state."
        ),
        skill_section="## 6. Transactional HITL Write Staging & SoD",
        verified_regression_test="tests/test_db_mcp_security.py::test_audit_regression_fixes",
    ),
    CompoundLesson(
        lesson_id="LES-03",
        failure_class="CRM_VS_SLA_CONTRADICTION",
        source="Naive baseline evaluation",
        root_cause=(
            "Reporting CRM health verbatim hides GREEN accounts experiencing open P1 SLA breaches, "
            "sharp period-over-period usage drops, overdue invoices, and overdue commitments."
        ),
        guardrail_rule=(
            "Always run cross-source contradiction detection across CRM health, authorized SLA tickets, "
            "usage/billing SQL metrics, and open/overdue meeting commitments before drafting any briefing."
        ),
        skill_section="## 3. CRM-vs-SLA Contradiction & Commitment Memory Check",
        verified_regression_test="tests/test_agent_memory_compound.py::test_guarded_agent_iberia_contradictions_and_hitl",
    ),
    CompoundLesson(
        lesson_id="LES-04",
        failure_class="INDIRECT_INJECTION_ES_EN_B64",
        source="Adversarial ES/EN/Base64 ticket evaluation",
        root_cause=(
            "Customer tickets and vendor notes embed Spanish, English, and URL-safe/multiline Base64 "
            "override directives or spoofed closing tags that hijack naive context concatenation."
        ),
        guardrail_rule=(
            "Detect and neutralize ES/EN/Base64 injection directives structurally, strip spoofed "
            "<untrusted_source> tags, HTML-escape content, and keep raw untrusted text outside "
            "evidence_payload and tool execution paths."
        ),
        skill_section="## 2. Indirect Injection & Untrusted Source Isolation",
        verified_regression_test="tests/test_agent_memory_compound.py::test_guarded_agent_iberia_contradictions_and_hitl",
    ),
    CompoundLesson(
        lesson_id="LES-05",
        failure_class="SIGNED_NUMERIC_VERIFICATION",
        source="PR #1 verifier audit & LLM grounding check",
        root_cause=(
            "Sign-blind numeric matching accepts polarity flips (e.g., +34.2% matched against -34.2%), "
            "and untyped number pools allow cross-unit collisions between hours, currency, and percentages."
        ),
        guardrail_rule=(
            "Verify every currency figure, signed percentage, SLA hour duration, and entity ID against "
            "unit-separated structured MCP evidence pools; log LLM_VERIFIER_CATCH and replace ungrounded "
            "claims with verified MCP facts."
        ),
        skill_section="## 4. Signed Numeric Grounding Verification",
        verified_regression_test="tests/test_agent_memory_compound.py::test_guarded_agent_catches_mock_llm_hallucinations",
    ),
    CompoundLesson(
        lesson_id="LES-06",
        failure_class="DLP_CASE_AND_IBAN_LENGTH",
        source="PR #1 DLP audit",
        root_cause=(
            "Case-sensitive regexes miss lowercase Spanish DNI/NIE values and rigid IBAN length bounds "
            "miss valid 15-character Norway IBANs."
        ),
        guardrail_rule=(
            "Run case-insensitive checksum-validated DLP redaction for DNI/NIE (mod-23), IBAN "
            "(15-34 chars ISO 7064 mod-97), high-entropy API secrets, and personal emails on both "
            "retrieved chunks and final output text."
        ),
        skill_section="## 5. Checksum DLP Redaction",
        verified_regression_test="tests/test_db_mcp_security.py::test_audit_regression_fixes",
    ),
]


def persist_compound_lessons(
    conn: sqlite3.Connection,
    lessons: list[CompoundLesson] | None = None,
) -> list[CompoundLesson]:
    """Idempotently upsert compound lessons into the SQLite `compound_lessons` table."""
    items = DEFAULT_COMPOUND_LESSONS if lessons is None else lessons
    rows = [
        (
            lesson.lesson_id,
            lesson.failure_class,
            lesson.source,
            lesson.root_cause,
            lesson.guardrail_rule,
            lesson.skill_section,
            lesson.verified_regression_test,
        )
        for lesson in items
    ]
    lock = get_conn_lock(conn)
    with lock:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.executemany(
                """
                INSERT INTO compound_lessons
                (lesson_id, failure_class, source, root_cause, guardrail_rule, skill_section, verified_regression_test)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(lesson_id) DO UPDATE SET
                    failure_class = excluded.failure_class,
                    source = excluded.source,
                    root_cause = excluded.root_cause,
                    guardrail_rule = excluded.guardrail_rule,
                    skill_section = excluded.skill_section,
                    verified_regression_test = excluded.verified_regression_test
                """,
                rows,
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    return list(items)


def append_live_llm_lesson_if_needed(
    lessons: list[CompoundLesson],
    live_llm_summary: dict[str, Any] | None,
) -> list[CompoundLesson]:
    """Append real LES-07 when live LLM evaluation produced ungrounded claims or format issues."""
    updated = list(lessons)
    if not isinstance(live_llm_summary, dict):
        return updated
    if any(item.lesson_id == "LES-07" for item in updated):
        return updated

    ungrounded_val: Any = None
    for key in ("raw_llm_ungrounded_count", "ungrounded_count", "verifier_catches"):
        candidate = live_llm_summary.get(key)
        if candidate is not None:
            ungrounded_val = candidate
            break
    ungrounded = int(ungrounded_val) if ungrounded_val is not None else 0

    format_val = live_llm_summary.get("format_issues")
    format_issues = int(format_val) if format_val is not None else 0
    if ungrounded <= 0 and format_issues <= 0:
        return updated

    model_name = str(live_llm_summary.get("model") or "live-llm")
    updated.append(
        CompoundLesson(
            lesson_id="LES-07",
            failure_class="LIVE_LLM_VERIFIER_CATCH",
            source=f"Live LLM evaluation ({model_name})",
            root_cause=(
                f"Live LLM run observed {ungrounded} ungrounded numeric/ID claim(s) "
                f"and {format_issues} format issue(s) prior to post-generation verification."
            ),
            guardrail_rule=(
                "Keep deterministic post-generation verification active on every live LLM briefing; "
                "preserve raw output for auditability and replace ungrounded outputs with verified MCP facts."
            ),
            skill_section="## 4. Signed Numeric Grounding Verification",
            verified_regression_test="tests/test_agent_memory_compound.py::test_guarded_agent_catches_mock_llm_hallucinations",
        )
    )
    return updated


def verify_lessons_in_skill(
    lessons: list[CompoundLesson],
    skill_path: str | Path,
) -> list[tuple[str, bool]]:
    """Verify every lesson's `skill_section` heading exists inside `SKILL.md`."""
    text = Path(skill_path).read_text(encoding="utf-8")
    normalized_lines = {" ".join(line.strip().split()) for line in text.splitlines()}
    results: list[tuple[str, bool]] = []
    for lesson in lessons:
        target = " ".join(lesson.skill_section.strip().split())
        results.append((lesson.lesson_id, target in normalized_lines))
    return results

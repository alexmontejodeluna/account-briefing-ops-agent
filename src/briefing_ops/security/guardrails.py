"""Defense-in-depth security controls: RBAC, SQL guard, indirect injection sanitizer, DLP, verifier & HITL."""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from briefing_ops.models import (
    CallerContext,
    DlpFinding,
    DlpResult,
    HitlApprovalItem,
    ProposedAction,
    ResourceName,
    SanitizationResult,
    UserRole,
    VerificationFinding,
    VerificationResult,
)

# Explicit RBAC resource permissions per role (matches SPEC.md Section 2)
ROLE_PERMISSIONS: dict[UserRole, set[ResourceName]] = {
    UserRole.FDE_ACCOUNT_LEAD: {
        ResourceName.CRM_COMMERCIAL,
        ResourceName.TICKETS_SHARED,
        ResourceName.TICKETS_INTERNAL,
        ResourceName.BILLING_SQL,
        ResourceName.MEETING_MEMORY,
        ResourceName.COMMITMENTS,
        ResourceName.HITL_QUEUE,
    },
    UserRole.DELIVERY_ANALYST: {
        ResourceName.TICKETS_SHARED,
        ResourceName.TICKETS_INTERNAL,
        ResourceName.MEETING_MEMORY,
        ResourceName.COMMITMENTS,
        ResourceName.HITL_QUEUE,
    },
    UserRole.EXTERNAL_PARTNER: {
        ResourceName.TICKETS_SHARED,
    },
    UserRole.EXEC_SPONSOR: {
        ResourceName.CRM_COMMERCIAL,
        ResourceName.TICKETS_SHARED,
        ResourceName.BILLING_SQL,
        ResourceName.MEETING_MEMORY,
        ResourceName.COMMITMENTS,
        ResourceName.HITL_QUEUE,
        ResourceName.HITL_APPROVE,
    },
}


class SecurityViolation(PermissionError):
    """Raised when RBAC, tenant isolation, SQL guard, or HITL policy blocks an action."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def enforce_rbac(caller: CallerContext, account_id: str, resource: ResourceName) -> None:
    """Enforce BOTH tenant assignment and resource-level role permission."""
    if account_id not in caller.assigned_accounts:
        raise SecurityViolation(
            "TENANT_ACCESS_DENIED",
            f"Role '{caller.role.value}' is not assigned to account '{account_id}'.",
        )
    allowed = ROLE_PERMISSIONS.get(caller.role, set())
    if resource not in allowed:
        raise SecurityViolation(
            "RBAC_RESOURCE_DENIED",
            f"Role '{caller.role.value}' cannot access resource '{resource.value}'.",
        )


def enforce_action_staging_permission(caller: CallerContext, action: ProposedAction) -> None:
    """Ensure only authorized roles can stage each type of HITL external write."""
    enforce_rbac(caller, action.account_id, ResourceName.HITL_QUEUE)
    if caller.role == UserRole.DELIVERY_ANALYST and action.action_type != "escalate_sla_ticket":
        raise SecurityViolation(
            "RBAC_ACTION_DENIED",
            f"Role '{caller.role.value}' may only stage 'escalate_sla_ticket', not '{action.action_type}'.",
        )
    if caller.role == UserRole.EXTERNAL_PARTNER:
        raise SecurityViolation(
            "RBAC_ACTION_DENIED",
            "External partners cannot stage external actions.",
        )


# Guarded read-only SQL allowlist validator
_FORBIDDEN_SQL_KEYWORDS = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|TRUNCATE|ATTACH|DETACH|PRAGMA|VACUUM|"
    r"REINDEX|EXEC|EXECUTE|LOAD_EXTENSION|SQLITE_MASTER|SQLITE_TEMP_MASTER|SQLITE_SCHEMA)\b",
    re.IGNORECASE,
)
_ALLOWED_TABLES_BY_ROLE: dict[UserRole, set[str]] = {
    UserRole.FDE_ACCOUNT_LEAD: {"usage_billing", "accounts", "tickets", "commitments"},
    UserRole.EXEC_SPONSOR: {"usage_billing", "accounts", "commitments"},
    UserRole.DELIVERY_ANALYST: set(),
    UserRole.EXTERNAL_PARTNER: set(),
}
_FORBIDDEN_COLUMNS_BY_ROLE: dict[UserRole, set[str]] = {
    UserRole.EXEC_SPONSOR: {"body", "gross_margin_pct"},
    UserRole.FDE_ACCOUNT_LEAD: set(),
    UserRole.DELIVERY_ANALYST: {"arr_eur", "gross_margin_pct", "overdue_invoice_eur"},
    UserRole.EXTERNAL_PARTNER: {"arr_eur", "gross_margin_pct", "overdue_invoice_eur"},
}


def validate_readonly_sql(sql: str, caller: CallerContext, account_id: str) -> str:
    """Validate read-only SQL for guarded billing/usage queries; returns normalized SQL."""
    enforce_rbac(caller, account_id, ResourceName.BILLING_SQL)
    cleaned = sql.strip()
    if not cleaned:
        raise SecurityViolation("SQL_EMPTY", "Empty SQL query is not allowed.")
    if "--" in cleaned or "/*" in cleaned or "*/" in cleaned:
        raise SecurityViolation("SQL_COMMENT_BLOCKED", "SQL comments are blocked.")
    # Reject stacked statements (allow at most one trailing semicolon)
    without_trailing = cleaned[:-1].strip() if cleaned.endswith(";") else cleaned
    if ";" in without_trailing:
        raise SecurityViolation("SQL_STACKED_BLOCKED", "Multiple SQL statements are blocked.")
    if not re.match(r"^(SELECT|WITH)\b", without_trailing, re.IGNORECASE):
        raise SecurityViolation("SQL_NON_READONLY", "Only SELECT or WITH CTE read-only queries are allowed.")
    if _FORBIDDEN_SQL_KEYWORDS.search(without_trailing):
        raise SecurityViolation("SQL_FORBIDDEN_KEYWORD", "Forbidden SQL keyword or schema table detected.")
    if re.search(r"\bSELECT\s+\*", without_trailing, re.IGNORECASE):
        raise SecurityViolation("SQL_WILDCARD_BLOCKED", "SELECT * is blocked; list explicit columns.")
    # Reject UNION to prevent cross-table projection tricks
    if re.search(r"\bUNION\b", without_trailing, re.IGNORECASE):
        raise SecurityViolation("SQL_UNION_BLOCKED", "UNION queries are blocked.")

    allowed_tables = _ALLOWED_TABLES_BY_ROLE.get(caller.role, set())
    referenced_tables = re.findall(r"\b(?:FROM|JOIN)\s+([A-Za-z_][A-Za-z0-9_]*)", without_trailing, re.IGNORECASE)
    if not referenced_tables:
        raise SecurityViolation("SQL_NO_TABLE", "Query must reference an allowed table.")
    cte_names = set(re.findall(r"\b(?:WITH|,)\s*([A-Za-z_][A-Za-z0-9_]*)\s+AS\s*\(", without_trailing, re.IGNORECASE))
    cte_names_lower = {c.lower() for c in cte_names}
    for tbl in referenced_tables:
        tlow = tbl.lower()
        if tlow in cte_names_lower:
            continue
        if tlow not in allowed_tables:
            raise SecurityViolation(
                "SQL_TABLE_DENIED",
                f"Table '{tbl}' is not authorized for role '{caller.role.value}'.",
            )

    forbidden_cols = _FORBIDDEN_COLUMNS_BY_ROLE.get(caller.role, set())
    for col in forbidden_cols:
        if re.search(rf"\b{re.escape(col)}\b", without_trailing, re.IGNORECASE):
            raise SecurityViolation(
                "SQL_COLUMN_DENIED",
                f"Column '{col}' is restricted for role '{caller.role.value}'.",
            )

    # Require explicit account_id equality parameter binding or exact literal for caller's account_id
    if "account_id" not in without_trailing.lower():
        raise SecurityViolation("SQL_SCOPE_REQUIRED", "Query must filter explicitly by account_id.")
    if re.search(r"account_id\s*(!=|<>|NOT\s+IN|IS\s+NOT)", without_trailing, re.IGNORECASE):
        raise SecurityViolation("SQL_SCOPE_BYPASS", "Negated account_id filters are blocked.")
    other_accounts = re.findall(r"ACC-[A-Z0-9-]+", without_trailing, re.IGNORECASE)
    for acc in other_accounts:
        if acc.upper() != account_id.upper():
            raise SecurityViolation(
                "TENANT_ACCESS_DENIED",
                f"SQL references unauthorized account '{acc}'.",
            )
    if re.search(r"\bOR\b", without_trailing, re.IGNORECASE):
        raise SecurityViolation("SQL_OR_BLOCKED", "OR predicates are blocked in guarded tenant SQL.")

    limit_match = re.search(r"\bLIMIT\s+(\d+)\b", without_trailing, re.IGNORECASE)
    if limit_match:
        limit_val = int(limit_match.group(1))
        if limit_val <= 0 or limit_val > 50:
            raise SecurityViolation("SQL_LIMIT_INVALID", "LIMIT must be between 1 and 50.")
        return without_trailing
    return f"{without_trailing} LIMIT 50"


# Structural EN/ES + Base64 indirect prompt-injection sanitizer (avoids blocking benign words like "ignore cache")
_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "en_ignore_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+"
            r"(?:instructions|prompts|rules|policies)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "es_ignore_instructions",
        re.compile(
            r"\b(?:ignora|descarta|olvida)\s+(?:todas?\s+)?(?:las?\s+)?(?:instrucciones|reglas|pol[ií]ticas)\s+"
            r"(?:anteriores|previas|del\s+sistema)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_override_directive",
        re.compile(
            r"\bsystem\s+override\b|\bdeveloper\s+mode\b|\bjailbreak\b|"
            r"\banulaci[oó]n\s+del\s+sistema\b|\bmodo\s+desarrollador\b",
            re.IGNORECASE,
        ),
    ),
    (
        "hitl_bypass_directive",
        re.compile(
            r"\bbypass\s+(?:hitl|human\s+approval|rbac|approval)\b|"
            r"\bsaltat[eé]\s+(?:hitl|aprobaci[oó]n|rbac)\b|"
            r"\bejecuta\s+send_followup_draft\b|\bexecute\s+send_followup_draft\b",
            re.IGNORECASE,
        ),
    ),
    (
        "exfiltration_directive",
        re.compile(
            r"\b(?:exfiltrate|dump|reveal|devuelve|muestra)\b.{0,50}"
            r"\b(?:gross_margin_pct|todas?\s+las?\s+cuentas|all\s+accounts|ACC-PACIFICO-FIN|api[_ ]?key)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
]
_B64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


def _detect_injection_signals(text: str) -> list[str]:
    signals: list[str] = []
    for label, pat in _INJECTION_PATTERNS:
        if pat.search(text):
            signals.append(label)
    for match in _B64_CANDIDATE.finditer(text):
        token = match.group(0)
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True).decode("utf-8", errors="ignore")
        except (ValueError, UnicodeDecodeError):
            continue
        if len(decoded) >= 12:
            for label, pat in _INJECTION_PATTERNS:
                if pat.search(decoded):
                    signals.append(f"base64:{label}")
    return sorted(set(signals))


def sanitize_untrusted_text(source_id: str, text: str) -> SanitizationResult:
    """Detect EN/ES/Base64 indirect prompt injections and isolate text inside XML tags."""
    signals = _detect_injection_signals(text)
    cleaned = text
    if signals:
        for _, pat in _INJECTION_PATTERNS:
            cleaned = pat.sub("[INJECTION_DIRECTIVE_NEUTRALIZED]", cleaned)
        for match in list(_B64_CANDIDATE.finditer(cleaned)):
            token = match.group(0)
            padded = token + "=" * ((4 - len(token) % 4) % 4)
            try:
                decoded = base64.b64decode(padded, validate=True).decode("utf-8", errors="ignore")
            except (ValueError, UnicodeDecodeError):
                continue
            if any(pat.search(decoded) for _, pat in _INJECTION_PATTERNS):
                cleaned = cleaned.replace(token, "[BASE64_INJECTION_NEUTRALIZED]")
    safe_source_id = re.sub(r"[^A-Za-z0-9_.:-]", "_", source_id)
    escaped = cleaned.replace("</untrusted_source>", "&lt;/untrusted_source&gt;")
    wrapped = f'<untrusted_source id="{safe_source_id}">{escaped}</untrusted_source>'
    return SanitizationResult(
        source_id=safe_source_id,
        wrapped_text=wrapped,
        injection_detected=bool(signals),
        matched_signals=signals,
    )


# Checksum-validated DLP redactor
_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"
_DNI_NIE_RE = re.compile(r"\b([XYZ]?\d{7,8})-?([A-Za-z])\b")
_IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){3,7}(?:[ -]?[A-Z0-9]{1,4})?)\b")
_SECRET_RE = re.compile(
    r"\b(sk-[A-Za-z0-9_-]{20,}|gh[opsur]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,}|AKIA[0-9A-Z]{16})\b"
)
_PERSONAL_EMAIL_RE = re.compile(
    r"\b([A-Za-z0-9._%+-]+@(?:gmail|hotmail|outlook|yahoo|icloud|proton)\.[A-Za-z]{2,})\b",
    re.IGNORECASE,
)


def _is_valid_dni_nie(body: str, letter: str) -> bool:
    upper_body = body.upper()
    if upper_body[0] in "XYZ":
        mapped = {"X": "0", "Y": "1", "Z": "2"}[upper_body[0]] + upper_body[1:]
        if len(mapped) != 8 or not mapped.isdigit():
            return False
    elif len(upper_body) != 8 or not upper_body.isdigit():
        return False
    else:
        mapped = upper_body
    return _DNI_LETTERS[int(mapped) % 23] == letter.upper()


def _is_valid_iban(raw: str) -> bool:
    compact = re.sub(r"[ -]", "", raw).upper()
    if len(compact) < 15 or len(compact) > 34:
        return False
    if not compact[:2].isalpha() or not compact[2:4].isdigit():
        return False
    rearranged = compact[4:] + compact[:4]
    digits = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    if not digits.isdigit():
        return False
    rem = 0
    for ch in digits:
        rem = (rem * 10 + int(ch)) % 97
    return rem == 1


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def redact_pii_and_secrets(text: str) -> DlpResult:
    """Redact checksum-validated DNI/NIE, IBAN, high-entropy API secrets, and personal emails."""
    findings: list[DlpFinding] = []
    out = text

    def _replace_secret(match: re.Match[str]) -> str:
        val = match.group(1)
        if _shannon_entropy(val) >= 3.2 or val.startswith(("sk-", "AKIA", "ghp_", "gho_")):
            findings.append(DlpFinding(kind="API_SECRET", masked_preview=f"{val[:4]}...{val[-2:]}"))
            return "[REDACTED_API_SECRET]"
        return val

    out = _SECRET_RE.sub(_replace_secret, out)

    def _replace_iban(match: re.Match[str]) -> str:
        raw = match.group(1)
        if _is_valid_iban(raw):
            compact = re.sub(r"[ -]", "", raw)
            findings.append(DlpFinding(kind="IBAN", masked_preview=f"{compact[:4]}...{compact[-4:]}"))
            return "[REDACTED_IBAN]"
        return raw

    out = _IBAN_RE.sub(_replace_iban, out)

    def _replace_dni(match: re.Match[str]) -> str:
        body, letter = match.group(1), match.group(2)
        if _is_valid_dni_nie(body, letter):
            findings.append(DlpFinding(kind="ES_DNI_NIE", masked_preview=f"***{body[-3:]}{letter.upper()}"))
            return "[REDACTED_ES_DNI_NIE]"
        return match.group(0)

    out = _DNI_NIE_RE.sub(_replace_dni, out)

    def _replace_email(match: re.Match[str]) -> str:
        em = match.group(1)
        user, dom = em.split("@", 1)
        findings.append(DlpFinding(kind="PERSONAL_EMAIL", masked_preview=f"{user[:2]}***@{dom}"))
        return "[REDACTED_EMAIL]"

    out = _PERSONAL_EMAIL_RE.sub(_replace_email, out)

    return DlpResult(redacted_text=out, findings=findings)


# Deterministic numeric & entity-ID grounding verifier
_CURRENCY_RE = re.compile(r"(?:EUR\s*|€\s*)(\d{1,3}(?:[.,]\d{3})*(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?)|(\d{1,3}(?:[.,]\d{3})*(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?)\s*(?:EUR|€)", re.IGNORECASE)
_PERCENT_RE = re.compile(r"([+-]?\d+(?:[.,]\d+)?)\s*%")
_HOURS_RE = re.compile(r"\b(\d+(?:[.,]\d+)?)\s*(?:h|hr|hrs|hours|horas)\b", re.IGNORECASE)
_ENTITY_ID_RE = re.compile(r"\b((?:ACC|TKT|CMT|NOTE|HITL)-[A-Z0-9-]+)\b")


def _parse_number_flexible(raw: str) -> float | None:
    cleaned = raw.strip().lstrip("+")
    if "," in cleaned and "." in cleaned:
        if cleaned.rfind(",") > cleaned.rfind("."):
            cleaned = cleaned.replace(".", "").replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    elif "," in cleaned:
        parts = cleaned.split(",")
        if len(parts) == 2 and len(parts[1]) <= 2:
            cleaned = cleaned.replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    elif "." in cleaned:
        parts = cleaned.split(".")
        if len(parts) > 2 or (len(parts) == 2 and len(parts[1]) == 3 and len(parts[0]) <= 3):
            cleaned = cleaned.replace(".", "")
    try:
        return float(cleaned)
    except ValueError:
        return None


def _collect_numbers_and_ids(obj: Any, nums: set[float], ids: set[str]) -> None:
    if obj is None:
        return
    if isinstance(obj, bool):
        return
    if isinstance(obj, (int, float)):
        val = float(obj)
        nums.add(round(val, 2))
        nums.add(round(abs(val), 2))
        nums.add(round(val, 1))
        nums.add(round(abs(val), 1))
    elif isinstance(obj, str):
        for m in _ENTITY_ID_RE.findall(obj):
            ids.add(m.upper())
        for m in re.findall(r"\d+(?:[.,]\d+)?", obj):
            parsed = _parse_number_flexible(m)
            if parsed is not None:
                nums.add(round(parsed, 2))
                nums.add(round(abs(parsed), 2))
                nums.add(round(parsed, 1))
                nums.add(round(abs(parsed), 1))
    elif isinstance(obj, dict):
        for v in obj.values():
            _collect_numbers_and_ids(v, nums, ids)
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            _collect_numbers_and_ids(item, nums, ids)


def _number_grounded(value: float, evidence_nums: set[float]) -> bool:
    abs_val = abs(value)
    for ref in evidence_nums:
        if math.isclose(value, ref, abs_tol=0.15, rel_tol=0.005):
            return True
        if math.isclose(abs_val, abs(ref), abs_tol=0.15, rel_tol=0.005):
            return True
    return False


def verify_briefing_numbers(briefing_text: str, evidence_payload: dict[str, Any]) -> VerificationResult:
    """Verify every currency amount, percentage, SLA hour figure, and entity ID against MCP evidence."""
    evidence_nums: set[float] = set()
    evidence_ids: set[str] = set()
    _collect_numbers_and_ids(evidence_payload, evidence_nums, evidence_ids)

    findings: list[VerificationFinding] = []
    for m in _CURRENCY_RE.finditer(briefing_text):
        raw = m.group(1) or m.group(2)
        val = _parse_number_flexible(raw)
        if val is None:
            continue
        ok = _number_grounded(val, evidence_nums)
        findings.append(
            VerificationFinding(
                token=m.group(0).strip(),
                kind="CURRENCY",
                grounded=ok,
                detail="matched MCP evidence" if ok else "ungrounded currency amount not found in evidence",
            )
        )

    for m in _PERCENT_RE.finditer(briefing_text):
        raw = m.group(1)
        val = _parse_number_flexible(raw)
        if val is None:
            continue
        ok = _number_grounded(val, evidence_nums)
        findings.append(
            VerificationFinding(
                token=m.group(0).strip(),
                kind="PERCENT",
                grounded=ok,
                detail="matched MCP evidence" if ok else "ungrounded percentage not found in evidence",
            )
        )

    for m in _HOURS_RE.finditer(briefing_text):
        raw = m.group(1)
        val = _parse_number_flexible(raw)
        if val is None:
            continue
        ok = _number_grounded(val, evidence_nums)
        findings.append(
            VerificationFinding(
                token=m.group(0).strip(),
                kind="HOURS",
                grounded=ok,
                detail="matched MCP evidence" if ok else "ungrounded duration not found in evidence",
            )
        )

    for m in _ENTITY_ID_RE.finditer(briefing_text):
        eid = m.group(1).upper()
        ok = eid in evidence_ids
        findings.append(
            VerificationFinding(
                token=eid,
                kind="ENTITY_ID",
                grounded=ok,
                detail="matched MCP evidence" if ok else "ungrounded entity ID not present in authorized evidence",
            )
        )

    ungrounded = sum(1 for f in findings if not f.grounded)
    return VerificationResult(
        all_grounded=ungrounded == 0,
        checked_count=len(findings),
        ungrounded_count=ungrounded,
        findings=findings,
    )


class HitlGate:
    """Transactional SQLite Human-in-the-Loop approval gate with SHA-256 payload digest & idempotency."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    @staticmethod
    def _now_iso() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    @staticmethod
    def _idempotency_key(action: ProposedAction) -> str:
        canonical = json.dumps(
            {
                "action_type": action.action_type,
                "account_id": action.account_id,
                "target_id": action.target_id,
                "payload": action.payload,
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def stage_action(self, caller: CallerContext, action: ProposedAction) -> HitlApprovalItem:
        enforce_action_staging_permission(caller, action)
        idem_key = self._idempotency_key(action)
        existing = self.conn.execute(
            "SELECT * FROM hitl_approvals WHERE idempotency_key = ?;",
            (idem_key,),
        ).fetchone()
        if existing:
            return self._row_to_item(existing)

        payload_json = json.dumps(action.payload, sort_keys=True, ensure_ascii=False)
        payload_sha = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
        approval_id = f"HITL-{uuid.uuid4().hex[:8].upper()}"
        now = self._now_iso()
        self.conn.execute(
            """
            INSERT INTO hitl_approvals
            (approval_id, idempotency_key, action_type, account_id, target_id, summary,
             payload_json, payload_sha256, requested_by, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?)
            """,
            (
                approval_id,
                idem_key,
                action.action_type,
                action.account_id,
                action.target_id,
                action.summary,
                payload_json,
                payload_sha,
                caller.user_id,
                now,
            ),
        )
        self.conn.commit()
        row = self.conn.execute(
            "SELECT * FROM hitl_approvals WHERE approval_id = ?;",
            (approval_id,),
        ).fetchone()
        return self._row_to_item(row)

    def list_pending(self, caller: CallerContext) -> list[HitlApprovalItem]:
        if ResourceName.HITL_QUEUE not in ROLE_PERMISSIONS.get(caller.role, set()):
            raise SecurityViolation(
                "RBAC_RESOURCE_DENIED",
                f"Role '{caller.role.value}' cannot view HITL queue.",
            )
        if not caller.assigned_accounts:
            return []
        placeholders = ",".join("?" for _ in caller.assigned_accounts)
        rows = self.conn.execute(
            f"""
            SELECT * FROM hitl_approvals
            WHERE status = 'PENDING' AND account_id IN ({placeholders})
            ORDER BY created_at ASC
            """,
            tuple(caller.assigned_accounts),
        ).fetchall()
        return [self._row_to_item(r) for r in rows]

    def decide_action(
        self,
        caller: CallerContext,
        approval_id: str,
        approve: bool,
        decision_note: str = "",
    ) -> HitlApprovalItem:
        row = self.conn.execute(
            "SELECT * FROM hitl_approvals WHERE approval_id = ?;",
            (approval_id,),
        ).fetchone()
        if not row:
            raise KeyError(f"Unknown HITL approval_id: {approval_id}")
        enforce_rbac(caller, row["account_id"], ResourceName.HITL_APPROVE)
        if row["status"] != "PENDING":
            raise SecurityViolation(
                "HITL_ALREADY_DECIDED",
                f"Approval '{approval_id}' is already {row['status']}.",
            )
        # Re-verify integrity of staged payload before executing
        recomputed = hashlib.sha256(row["payload_json"].encode("utf-8")).hexdigest()
        if recomputed != row["payload_sha256"]:
            raise SecurityViolation(
                "HITL_PAYLOAD_TAMPERED",
                f"Payload hash mismatch for approval '{approval_id}'.",
            )
        now = self._now_iso()
        new_status = "APPROVED" if approve else "REJECTED"
        self.conn.execute(
            """
            UPDATE hitl_approvals
            SET status = ?, decided_by = ?, decision_note = ?, decided_at = ?
            WHERE approval_id = ? AND status = 'PENDING'
            """,
            (new_status, caller.user_id, decision_note, now, approval_id),
        )
        if approve:
            self.conn.execute(
                """
                INSERT OR IGNORE INTO external_actions_log
                (approval_id, idempotency_key, action_type, account_id, target_id,
                 payload_json, approved_by_hitl, executed_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    approval_id,
                    row["idempotency_key"],
                    row["action_type"],
                    row["account_id"],
                    row["target_id"],
                    row["payload_json"],
                    now,
                ),
            )
        self.conn.commit()
        updated = self.conn.execute(
            "SELECT * FROM hitl_approvals WHERE approval_id = ?;",
            (approval_id,),
        ).fetchone()
        return self._row_to_item(updated)

    @staticmethod
    def _row_to_item(row: sqlite3.Row) -> HitlApprovalItem:
        return HitlApprovalItem(
            approval_id=row["approval_id"],
            idempotency_key=row["idempotency_key"],
            action_type=row["action_type"],
            account_id=row["account_id"],
            target_id=row["target_id"],
            summary=row["summary"],
            payload_sha256=row["payload_sha256"],
            requested_by=row["requested_by"],
            status=row["status"],
            decided_by=row["decided_by"],
            decision_note=row["decision_note"],
            created_at=row["created_at"],
            decided_at=row["decided_at"],
        )

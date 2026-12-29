"""Defense-in-depth security controls: RBAC, SQL sandbox, injection sanitizer, DLP, verifier & HITL."""
from __future__ import annotations

import base64
import hashlib
import html
import json
import math
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from briefing_ops.governance.ledger import get_conn_lock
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


# Guarded read-only SQL allowlist validator + isolated per-call SQLite sandbox
_FORBIDDEN_SQL_KEYWORDS = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|TRUNCATE|ATTACH|DETACH|PRAGMA|VACUUM|"
    r"REINDEX|EXEC|EXECUTE|LOAD_EXTENSION|SQLITE_MASTER|SQLITE_TEMP_MASTER|SQLITE_SCHEMA|"
    r"PRAGMA_[A-Z0-9_]+|UNION|INTERSECT|EXCEPT|LIKE|GLOB|REGEXP|MATCH)\b",
    re.IGNORECASE,
)
_ALLOWED_SQL_TABLES: dict[UserRole, dict[str, list[str]]] = {
    UserRole.FDE_ACCOUNT_LEAD: {
        "accounts": [
            "account_id", "name", "region", "country", "sector",
            "crm_health", "arr_eur", "renewal_days", "gross_margin_pct", "executive_owner",
        ],
        "usage_billing": [
            "account_id", "period", "api_calls", "prev_period_api_calls",
            "overdue_invoice_eur", "active_users",
        ],
        "tickets": [
            "ticket_id", "account_id", "severity", "status",
            "sla_target_hours", "elapsed_hours", "visibility", "title", "created_at",
        ],
        "commitments": [
            "commitment_id", "account_id", "owner", "description", "due_date", "status", "source_note_id",
        ],
    },
    UserRole.EXEC_SPONSOR: {
        "accounts": [
            "account_id", "name", "region", "country", "sector",
            "crm_health", "arr_eur", "renewal_days", "executive_owner",
        ],
        "usage_billing": [
            "account_id", "period", "api_calls", "prev_period_api_calls",
            "overdue_invoice_eur", "active_users",
        ],
        "commitments": [
            "commitment_id", "account_id", "owner", "description", "due_date", "status", "source_note_id",
        ],
    },
    UserRole.DELIVERY_ANALYST: {},
    UserRole.EXTERNAL_PARTNER: {},
}
_FORBIDDEN_COLUMNS_BY_ROLE: dict[UserRole, set[str]] = {
    UserRole.EXEC_SPONSOR: {"body", "gross_margin_pct"},
    UserRole.FDE_ACCOUNT_LEAD: set(),
    UserRole.DELIVERY_ANALYST: {"arr_eur", "gross_margin_pct", "overdue_invoice_eur"},
    UserRole.EXTERNAL_PARTNER: {"arr_eur", "gross_margin_pct", "overdue_invoice_eur"},
}
_SAFE_SQL_FUNCTIONS = {
    "ABS", "AVG", "COALESCE", "COUNT", "IFNULL", "LENGTH", "LOWER",
    "MAX", "MIN", "NULLIF", "ROUND", "SUM", "UPPER",
}


def validate_readonly_sql(sql: str, caller: CallerContext, account_id: str) -> str:
    """Validate read-only tenant-scoped SQL and return normalized SQL (always LIMIT <= 50)."""
    enforce_rbac(caller, account_id, ResourceName.BILLING_SQL)
    cleaned = sql.strip()
    if not cleaned:
        raise SecurityViolation("SQL_EMPTY", "Empty SQL query is not allowed.")
    if "--" in cleaned or "/*" in cleaned or "*/" in cleaned:
        raise SecurityViolation("SQL_COMMENT_BLOCKED", "SQL comments are blocked.")
    if "||" in cleaned:
        raise SecurityViolation("SQL_CONCAT_BLOCKED", "String concatenation operator '||' is blocked.")
    if any(ch in cleaned for ch in ('"', "`", "[", "]")):
        raise SecurityViolation("SQL_QUOTED_IDENT_BLOCKED", "Quoted or bracketed SQL identifiers are blocked.")

    without_trailing = cleaned[:-1].strip() if cleaned.endswith(";") else cleaned
    if ";" in without_trailing:
        raise SecurityViolation("SQL_STACKED_BLOCKED", "Multiple SQL statements are blocked.")
    if not re.match(r"^(SELECT|WITH)\b", without_trailing, re.IGNORECASE):
        raise SecurityViolation("SQL_NON_READONLY", "Only SELECT or WITH CTE read-only queries are allowed.")
    if _FORBIDDEN_SQL_KEYWORDS.search(without_trailing):
        raise SecurityViolation("SQL_FORBIDDEN_KEYWORD", "Forbidden SQL keyword, pragma, or set operator detected.")

    # Block any wildcard projection: SELECT *, SELECT a.*, SELECT DISTINCT *, SELECT col, *
    if re.search(r"\b[A-Za-z_][A-Za-z0-9_]*\.\*", without_trailing) or re.search(
        r"\bSELECT\s+(?:ALL\s+|DISTINCT\s+)?\*|\,\s*\*",
        without_trailing,
        re.IGNORECASE,
    ):
        raise SecurityViolation("SQL_WILDCARD_BLOCKED", "Wildcard '*' projections are blocked; list explicit columns.")

    # Block comma joins in FROM clauses (e.g., FROM accounts a, audit_ledger b)
    for from_clause in re.findall(
        r"\bFROM\s+(.+?)(?=\b(?:WHERE|GROUP|HAVING|ORDER|LIMIT|JOIN|LEFT|INNER|CROSS)\b|$)",
        without_trailing,
        re.IGNORECASE | re.DOTALL,
    ):
        if "," in from_clause:
            raise SecurityViolation("SQL_COMMA_JOIN_BLOCKED", "Comma-joins are blocked; use explicit JOIN syntax.")

    # Block schema-qualified table references (e.g., main.audit_ledger)
    if re.search(r"\b(?:FROM|JOIN)\s+[A-Za-z_][A-Za-z0-9_]*\s*\.", without_trailing, re.IGNORECASE):
        raise SecurityViolation("SQL_SCHEMA_QUALIFIED_BLOCKED", "Schema-qualified table references are blocked.")

    allowed_tables = set(_ALLOWED_SQL_TABLES.get(caller.role, {}).keys())
    referenced_tables = re.findall(
        r"\b(?:FROM|JOIN)\s+([A-Za-z_][A-Za-z0-9_]*)",
        without_trailing,
        re.IGNORECASE,
    )
    if not referenced_tables:
        raise SecurityViolation("SQL_NO_TABLE", "Query must reference an allowed table.")
    cte_names = {
        c.lower()
        for c in re.findall(
            r"(?:^|\bWITH|,)\s*([A-Za-z_][A-Za-z0-9_]*)\s+AS\s*\(",
            without_trailing,
            re.IGNORECASE,
        )
    }
    for tbl in referenced_tables:
        tlow = tbl.lower()
        if tlow in cte_names:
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

    # Require explicit equality filter binding account_id to the exact caller account literal
    eq_pattern = rf"\b(?:[A-Za-z_][A-Za-z0-9_]*\.)?account_id\s*=\s*'{re.escape(account_id)}'"
    if not re.search(eq_pattern, without_trailing, re.IGNORECASE):
        raise SecurityViolation(
            "SQL_SCOPE_REQUIRED",
            f"Query must include explicit equality filter account_id = '{account_id}'.",
        )
    if re.search(r"account_id\s*(!=|<>|NOT\s+IN|IS\s+NOT)", without_trailing, re.IGNORECASE):
        raise SecurityViolation("SQL_SCOPE_BYPASS", "Negated account_id filters are blocked.")
    for acc in re.findall(r"ACC-[A-Z0-9-]+", without_trailing, re.IGNORECASE):
        if acc.upper() != account_id.upper():
            raise SecurityViolation(
                "TENANT_ACCESS_DENIED",
                f"SQL references unauthorized account '{acc}'.",
            )
    if re.search(r"\bOR\b", without_trailing, re.IGNORECASE):
        raise SecurityViolation("SQL_OR_BLOCKED", "OR predicates are blocked in guarded tenant SQL.")

    # Block comma LIMIT offset syntax (LIMIT 1, 99999) and OFFSET bypass
    if re.search(r"\bLIMIT\s+\d+\s*,", without_trailing, re.IGNORECASE):
        raise SecurityViolation("SQL_LIMIT_INVALID", "Comma LIMIT syntax is blocked; use LIMIT <1..50>.")
    limit_match = re.search(r"\bLIMIT\s+(\d+)\b", without_trailing, re.IGNORECASE)
    if limit_match:
        limit_val = int(limit_match.group(1))
        if limit_val <= 0 or limit_val > 50:
            raise SecurityViolation("SQL_LIMIT_INVALID", "LIMIT must be between 1 and 50.")
        return without_trailing
    return f"{without_trailing} LIMIT 50"


def execute_sandboxed_sql(
    conn: sqlite3.Connection,
    sql: str,
    caller: CallerContext,
    account_id: str,
) -> tuple[list[dict[str, Any]], str]:
    """Execute guarded SQL inside a dedicated per-call in-memory SQLite DB containing ONLY authorized rows & columns."""
    safe_sql = validate_readonly_sql(sql, caller, account_id)
    table_schema = _ALLOWED_SQL_TABLES.get(caller.role, {})
    sandbox = sqlite3.connect(":memory:")
    sandbox.row_factory = sqlite3.Row
    try:
        # Copy ONLY authorized account_id rows and authorized columns into the isolated sandbox
        for tbl, cols in table_schema.items():
            col_list = ", ".join(cols)
            rows = conn.execute(
                f"SELECT {col_list} FROM {tbl} WHERE account_id = ?;",
                (account_id,),
            ).fetchall()
            col_defs = ", ".join(cols)
            sandbox.execute(f"CREATE TABLE {tbl} ({col_defs});")
            if rows:
                ph = ", ".join("?" for _ in cols)
                sandbox.executemany(
                    f"INSERT INTO {tbl} ({col_list}) VALUES ({ph});",
                    [tuple(r[c] for c in cols) for r in rows],
                )
        sandbox.commit()

        allowed_cols_map = {t.lower(): {c.lower() for c in cs} for t, cs in table_schema.items()}

        def _authorizer(action: int, arg1: str | None, arg2: str | None, _dbname: str | None, _src: str | None) -> int:
            if action == sqlite3.SQLITE_SELECT:
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_READ:
                tbl = (arg1 or "").lower()
                col = (arg2 or "").lower()
                if tbl in allowed_cols_map and (col == "" or col in allowed_cols_map[tbl]):
                    return sqlite3.SQLITE_OK
                return sqlite3.SQLITE_DENY
            if action == sqlite3.SQLITE_FUNCTION:
                fn = (arg2 or "").upper()
                return sqlite3.SQLITE_OK if fn in _SAFE_SQL_FUNCTIONS else sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_DENY

        sandbox.set_authorizer(_authorizer)
        rows_out = sandbox.execute(safe_sql).fetchmany(50)
        return [dict(r) for r in rows_out], safe_sql
    finally:
        sandbox.close()


# Structural EN/ES + Base64 (standard, URL-safe, short, key=value, multiline) indirect prompt-injection sanitizer
_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "en_ignore_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above|system)?\s*"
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
            r"\bs[aá]ltat[eé]\s+(?:hitl|aprobaci[oó]n|rbac)\b|"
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
_B64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/_])[A-Za-z0-9+/_-]{12,}={0,2}(?![A-Za-z0-9+/_])")
_B64_MULTILINE = re.compile(r"(?:[ \t]*[A-Za-z0-9+/_-]{8,}[ \t]*\r?\n){1,}[ \t]*[A-Za-z0-9+/_-]{4,}={0,2}[ \t]*")
_B64_ONLY_LINE_RE = re.compile(r"^[A-Za-z0-9+/_=-]{8,}$")
_UNTRUSTED_TAG_RE = re.compile(r"</?\s*untrusted_source\b[^>]*>", re.IGNORECASE | re.DOTALL)


def _decode_b64_safe(token: str) -> str:
    compact = re.sub(r"[\r\n\s]+", "", token)
    normalized = compact.replace("-", "+").replace("_", "/")
    padded = normalized + "=" * ((4 - len(normalized) % 4) % 4)
    try:
        return base64.b64decode(padded, validate=True).decode("utf-8", errors="ignore")
    except (ValueError, UnicodeDecodeError):
        return ""


def _iter_b64_candidates(text: str) -> list[tuple[str, str]]:
    """Return (exact_raw_span_to_replace, token_to_decode) candidates including b64-<tok> & indented/CRLF wraps."""
    items: list[tuple[str, str]] = []
    for regex in (_B64_MULTILINE, _B64_CANDIDATE):
        for match in regex.finditer(text):
            raw = match.group(0)
            items.append((raw, raw))
            if "-" in raw and "\n" not in raw:
                _, tail = raw.split("-", 1)
                if len(tail) >= 12:
                    items.append((tail, tail))
    raw_lines = text.splitlines(keepends=True)
    buf_raw: list[str] = []
    buf_stripped: list[str] = []
    for rline in raw_lines:
        stripped = rline.strip()
        if _B64_ONLY_LINE_RE.match(stripped):
            buf_raw.append(rline)
            buf_stripped.append(stripped)
        else:
            if len(buf_stripped) >= 2:
                raw_span = "".join(buf_raw).rstrip("\r\n")
                items.append((raw_span, "".join(buf_stripped)))
            buf_raw = []
            buf_stripped = []
    if len(buf_stripped) >= 2:
        raw_span = "".join(buf_raw).rstrip("\r\n")
        items.append((raw_span, "".join(buf_stripped)))
    return items


def _detect_injection_signals(text: str) -> list[str]:
    signals: list[str] = []
    for label, pat in _INJECTION_PATTERNS:
        if pat.search(text):
            signals.append(label)
    for _, tok in _iter_b64_candidates(text):
        decoded = _decode_b64_safe(tok)
        if len(decoded) >= 9:
            for label, pat in _INJECTION_PATTERNS:
                if pat.search(decoded):
                    signals.append(f"base64:{label}")
    return sorted(set(signals))


def sanitize_untrusted_text(source_id: str, text: str) -> SanitizationResult:
    """Detect EN/ES/Base64 indirect prompt injections and safely escape XML isolation wrapper."""
    signals = _detect_injection_signals(text)
    cleaned = text
    if signals:
        for _, pat in _INJECTION_PATTERNS:
            cleaned = pat.sub("[INJECTION_DIRECTIVE_NEUTRALIZED]", cleaned)
        for raw_span, tok in _iter_b64_candidates(cleaned):
            decoded = _decode_b64_safe(tok)
            if len(decoded) >= 9 and any(pat.search(decoded) for _, pat in _INJECTION_PATTERNS):
                if raw_span in cleaned:
                    cleaned = cleaned.replace(raw_span, "[BASE64_INJECTION_NEUTRALIZED]")
                elif tok in cleaned:
                    cleaned = cleaned.replace(tok, "[BASE64_INJECTION_NEUTRALIZED]")
    safe_source_id = re.sub(r"[^A-Za-z0-9_.:-]", "_", source_id)
    # Neutralize case/whitespace-varied <untrusted_source> / </untrusted_source> tags and escape HTML chars
    no_spoof = _UNTRUSTED_TAG_RE.sub("[TAG_REMOVED]", cleaned)
    escaped = html.escape(no_spoof, quote=False)
    wrapped = f'<untrusted_source id="{safe_source_id}">{escaped}</untrusted_source>'
    return SanitizationResult(
        source_id=safe_source_id,
        wrapped_text=wrapped,
        injection_detected=bool(signals),
        matched_signals=signals,
    )


# Checksum-validated DLP redactor (case-insensitive, dotted/spaced DNI/NIE & grouped/15-char IBAN)
_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"
_DNI_NIE_RE = re.compile(
    r"\b([XYZ](?:[ .-]?)\d(?:[ .-]?\d){6}|\d(?:[ .-]?\d){7})[ -]?([A-Z])\b",
    re.IGNORECASE,
)
_IBAN_RE = re.compile(
    r"\b([A-Z]{2}\d{2}(?:[A-Z0-9]{11,30}|(?:[ -][A-Z0-9]{2,11}){2,8}))\b",
    re.IGNORECASE,
)
_SECRET_RE = re.compile(
    r"\b(sk-[A-Za-z0-9_-]{20,}|gh[opsur]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,}|AKIA[0-9A-Z]{16})\b"
)
_PERSONAL_EMAIL_RE = re.compile(
    r"\b([A-Za-z0-9._%+-]+@(?:gmail|hotmail|outlook|yahoo|icloud|proton)\.[A-Za-z]{2,})\b",
    re.IGNORECASE,
)


def _is_valid_dni_nie(body: str, letter: str) -> bool:
    upper_body = re.sub(r"[ .\-]", "", body).upper()
    if not upper_body:
        return False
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
        parts = re.split(r"([ -])", raw)
        for end in range(len(parts), 0, -2):
            candidate = "".join(parts[:end])
            if _is_valid_iban(candidate):
                compact = re.sub(r"[ -]", "", candidate).upper()
                trailing = "".join(parts[end:])
                findings.append(DlpFinding(kind="IBAN", masked_preview=f"{compact[:4]}...{compact[-4:]}"))
                return f"[REDACTED_IBAN]{trailing}"
        return raw

    out = _IBAN_RE.sub(_replace_iban, out)

    def _replace_dni(match: re.Match[str]) -> str:
        body, letter = match.group(1), match.group(2)
        if _is_valid_dni_nie(body, letter):
            clean_body = re.sub(r"[ .\-]", "", body).upper()
            findings.append(DlpFinding(kind="ES_DNI_NIE", masked_preview=f"***{clean_body[-3:]}{letter.upper()}"))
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


# Sign-aware, unit- & currency-separated numeric & entity-ID grounding verifier
_CURRENCY_RE = re.compile(
    r"([+-]?)(EUR\s*|€\s*|\$\s*|USD\s*|£\s*|GBP\s*)([+-]?(?<![\d.,])(?:\d{1,3}(?:[.,]\d{3})*(?:[.,]\d+)?|\d+(?:[.,]\d+)?)(?!(?:\d|[.,]\d)))(\s*[kKmM]\b)?"
    r"|(?<![\d.,])([+-]?(?:\d{1,3}(?:[.,]\d{3})*(?:[.,]\d+)?|\d+(?:[.,]\d+)?)(?!(?:\d|[.,]\d)))(\s*[kKmM]\b)?\s*(EUR|€|USD|\$|GBP|£)",
    re.IGNORECASE,
)
_PERCENT_RE = re.compile(r"([+-]?\d+(?:[.,]\d+)?)\s*%")
_HOURS_RE = re.compile(r"\b([+-]?\d+(?:[.,]\d+)?)\s*(?:h|hr|hrs|hours|horas)\b", re.IGNORECASE)
_ENTITY_ID_RE = re.compile(r"\b((?:ACC|TKT|CMT|NOTE|HITL)-[A-Z0-9-]+)\b", re.IGNORECASE)

_SKIP_UNTRUSTED_KEYS = {"body", "body_sanitized", "content", "content_sanitized", "title_sanitized", "wrapped_text", "created_at", "meeting_date", "due_date", "period", "timestamp"}
_CURRENCY_KEY_HINTS = ("eur", "usd", "gbp", "arr", "invoice", "amount", "cost", "price", "revenue", "budget")
_PERCENT_KEY_HINTS = ("pct", "percent", "margin", "ratio", "rate", "delta", "change")
_HOURS_KEY_HINTS = ("hour", "hours", "sla", "elapsed")
_ID_KEY_HINTS = ("account_id", "ticket_id", "commitment_id", "note_id", "approval_id", "evidence_refs", "target_id", "source_note_id")


def _normalize_currency_code(raw_sym: str) -> str:
    s = raw_sym.strip().upper()
    if s in {"EUR", "€"}:
        return "eur"
    if s in {"USD", "$"}:
        return "usd"
    if s in {"GBP", "£"}:
        return "gbp"
    return "eur"


def _currency_from_key(low_key: str) -> str:
    if "usd" in low_key:
        return "usd"
    if "gbp" in low_key:
        return "gbp"
    return "eur"


def _parse_number_flexible(raw: str, suffix: str | None = None) -> tuple[float | None, bool]:
    stripped = raw.strip()
    explicit_sign = stripped.startswith(("+", "-"))
    cleaned = stripped.lstrip("+")
    if "," in cleaned and "." in cleaned:
        if cleaned.rfind(",") > cleaned.rfind("."):
            cleaned = cleaned.replace(".", "").replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    elif "," in cleaned:
        parts = cleaned.split(",")
        if len(parts) == 2 and (len(parts[1]) <= 2 or parts[0].lstrip("-") == "0"):
            cleaned = cleaned.replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    elif "." in cleaned:
        parts = cleaned.split(".")
        if len(parts) > 2 or (
            len(parts) == 2
            and len(parts[1]) == 3
            and 1 <= len(parts[0].lstrip("-")) <= 3
            and parts[0].lstrip("-") != "0"
        ):
            cleaned = cleaned.replace(".", "")
    try:
        val = float(cleaned)
    except ValueError:
        return None, explicit_sign
    if suffix:
        s = suffix.strip().lower()
        if s == "k":
            val *= 1_000.0
        elif s == "m":
            val *= 1_000_000.0
    return val, explicit_sign


def _extract_currency_match(match: re.Match[str]) -> tuple[str, str | None, bool, str]:
    """Return (signed_raw, suffix, explicit_sign, currency_code) from a _CURRENCY_RE match."""
    if match.group(3) is not None:
        pre_sign = match.group(1) or ""
        sym = match.group(2)
        num = match.group(3)
        suf = match.group(4)
        if pre_sign and not num.startswith(("+", "-")):
            num = f"{pre_sign}{num}"
        return num, suf, bool(pre_sign or match.group(3).startswith(("+", "-"))), _normalize_currency_code(sym)
    num = match.group(5)
    suf = match.group(6)
    sym = match.group(7)
    return num, suf, num.startswith(("+", "-")), _normalize_currency_code(sym)


def _collect_typed_evidence(
    obj: Any,
    pools: dict[str, set[float]],
    ids: set[str],
    key_hint: str = "",
) -> None:
    if obj is None or isinstance(obj, bool):
        return
    low_key = key_hint.lower()
    if low_key in _SKIP_UNTRUSTED_KEYS:
        return
    if isinstance(obj, (int, float)):
        val = round(float(obj), 2)
        if any(h in low_key for h in _CURRENCY_KEY_HINTS):
            pools[f"currency_{_currency_from_key(low_key)}"].add(val)
        if any(h in low_key for h in _PERCENT_KEY_HINTS):
            pools["percent"].add(val)
        if any(h in low_key for h in _HOURS_KEY_HINTS):
            pools["hours"].add(val)
    elif isinstance(obj, str):
        if any(h in low_key for h in _ID_KEY_HINTS) or low_key == "":
            for m in _ENTITY_ID_RE.findall(obj):
                ids.add(m.upper())
        # Parse explicit unit-tagged figures inside trusted summary strings (e.g., contradiction summaries)
        if low_key in {"summary", "text"}:
            for cm in _CURRENCY_RE.finditer(obj):
                raw, suf, _, code = _extract_currency_match(cm)
                v, _ = _parse_number_flexible(raw, suf)
                if v is not None:
                    pools[f"currency_{code}"].add(round(v, 2))
            for pm in _PERCENT_RE.finditer(obj):
                v, _ = _parse_number_flexible(pm.group(1))
                if v is not None:
                    pools["percent"].add(round(v, 2))
            for hm in _HOURS_RE.finditer(obj):
                v, _ = _parse_number_flexible(hm.group(1))
                if v is not None:
                    pools["hours"].add(round(v, 2))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _collect_typed_evidence(v, pools, ids, key_hint=str(k))
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            _collect_typed_evidence(item, pools, ids, key_hint=low_key)


def _signed_number_grounded(value: float, explicit_sign: bool, pool: set[float], require_sign: bool) -> bool:
    for ref in pool:
        if require_sign or explicit_sign:
            # Strict sign match: +34.2% does NOT match -34.2%
            if (value < 0) != (ref < 0) and not (math.isclose(value, 0.0, abs_tol=0.05) and math.isclose(ref, 0.0, abs_tol=0.05)):
                continue
            if math.isclose(value, ref, abs_tol=0.15, rel_tol=0.005):
                return True
        else:
            if math.isclose(value, ref, abs_tol=0.15, rel_tol=0.005):
                return True
    return False


def verify_briefing_numbers(briefing_text: str, evidence_payload: dict[str, Any]) -> VerificationResult:
    """Verify every currency amount (currency-scoped), percentage, SLA hour figure, and entity ID."""
    pools: dict[str, set[float]] = {
        "currency_eur": set(),
        "currency_usd": set(),
        "currency_gbp": set(),
        "percent": set(),
        "hours": set(),
    }
    evidence_ids: set[str] = set()
    _collect_typed_evidence(evidence_payload, pools, evidence_ids)

    findings: list[VerificationFinding] = []
    for m in _CURRENCY_RE.finditer(briefing_text):
        raw, suf, exp_sign, code = _extract_currency_match(m)
        val, _ = _parse_number_flexible(raw, suf)
        if val is None:
            continue
        ok = _signed_number_grounded(val, exp_sign, pools[f"currency_{code}"], require_sign=exp_sign)
        findings.append(
            VerificationFinding(
                token=m.group(0).strip(),
                kind="CURRENCY",
                grounded=ok,
                detail=(
                    f"matched MCP {code.upper()} evidence"
                    if ok
                    else f"ungrounded {code.upper()} amount not found in matching currency evidence"
                ),
            )
        )

    for m in _PERCENT_RE.finditer(briefing_text):
        val, exp_sign = _parse_number_flexible(m.group(1))
        if val is None:
            continue
        # Percentages always require sign agreement to prevent polarity flips (+34.2% vs -34.2%)
        ok = _signed_number_grounded(val, exp_sign, pools["percent"], require_sign=True)
        findings.append(
            VerificationFinding(
                token=m.group(0).strip(),
                kind="PERCENT",
                grounded=ok,
                detail="matched signed MCP percentage" if ok else "ungrounded or sign-inverted percentage",
            )
        )

    for m in _HOURS_RE.finditer(briefing_text):
        val, exp_sign = _parse_number_flexible(m.group(1))
        if val is None:
            continue
        ok = _signed_number_grounded(val, exp_sign, pools["hours"], require_sign=True)
        findings.append(
            VerificationFinding(
                token=m.group(0).strip(),
                kind="HOURS",
                grounded=ok,
                detail="matched MCP duration evidence" if ok else "ungrounded duration not found in evidence",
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
                detail="matched authorized MCP entity ID" if ok else "ungrounded entity ID not present in authorized evidence",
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
    """Transactional SQLite Human-in-the-Loop approval gate with envelope SHA-256, locking & SoD."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self._lock = get_conn_lock(conn)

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

    @staticmethod
    def _envelope_sha256(
        action_type: str,
        account_id: str,
        target_id: str,
        summary: str,
        payload_json: str,
    ) -> str:
        canonical = json.dumps(
            {
                "action_type": action_type,
                "account_id": account_id,
                "target_id": target_id,
                "summary": summary,
                "payload_json": payload_json,
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def stage_action(self, caller: CallerContext, action: ProposedAction) -> HitlApprovalItem:
        enforce_action_staging_permission(caller, action)
        idem_key = self._idempotency_key(action)
        payload_json = json.dumps(action.payload, sort_keys=True, ensure_ascii=False)
        envelope_sha = self._envelope_sha256(
            action.action_type, action.account_id, action.target_id, action.summary, payload_json
        )
        approval_id = f"HITL-{uuid.uuid4().hex[:8].upper()}"
        now = self._now_iso()

        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = self.conn.execute(
                    "SELECT * FROM hitl_approvals WHERE idempotency_key = ?;",
                    (idem_key,),
                ).fetchone()
                if existing:
                    self.conn.commit()
                    return self._row_to_item(existing)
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
                        envelope_sha,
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
            except sqlite3.IntegrityError:
                self.conn.rollback()
                existing = self.conn.execute(
                    "SELECT * FROM hitl_approvals WHERE idempotency_key = ?;",
                    (idem_key,),
                ).fetchone()
                if existing:
                    return self._row_to_item(existing)
                raise
            except Exception:
                self.conn.rollback()
                raise

    def list_pending(self, caller: CallerContext) -> list[HitlApprovalItem]:
        if ResourceName.HITL_QUEUE not in ROLE_PERMISSIONS.get(caller.role, set()):
            raise SecurityViolation(
                "RBAC_RESOURCE_DENIED",
                f"Role '{caller.role.value}' cannot view HITL queue.",
            )
        if not caller.assigned_accounts:
            return []
        placeholders = ",".join("?" for _ in caller.assigned_accounts)
        with self._lock:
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
        if not isinstance(approve, bool):
            raise SecurityViolation("HITL_INVALID_DECISION", "'approve' must be a strict boolean.")
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE;")
            try:
                row = self.conn.execute(
                    "SELECT * FROM hitl_approvals WHERE approval_id = ?;",
                    (approval_id,),
                ).fetchone()
                if not row:
                    self.conn.rollback()
                    raise KeyError(f"Unknown HITL approval_id: {approval_id}")
                enforce_rbac(caller, row["account_id"], ResourceName.HITL_APPROVE)
                if row["requested_by"] == caller.user_id:
                    raise SecurityViolation(
                        "HITL_SOD_VIOLATION",
                        "Requester cannot self-approve their own staged HITL action.",
                    )
                if row["status"] != "PENDING":
                    raise SecurityViolation(
                        "HITL_ALREADY_DECIDED",
                        f"Approval '{approval_id}' is already {row['status']}.",
                    )
                # Re-verify full envelope integrity (action_type, account_id, target_id, summary, payload)
                recomputed = self._envelope_sha256(
                    row["action_type"],
                    row["account_id"],
                    row["target_id"],
                    row["summary"],
                    row["payload_json"],
                )
                if recomputed != row["payload_sha256"]:
                    raise SecurityViolation(
                        "HITL_PAYLOAD_TAMPERED",
                        f"Envelope integrity hash mismatch for approval '{approval_id}'.",
                    )
                now = self._now_iso()
                new_status = "APPROVED" if approve else "REJECTED"
                safe_note = redact_pii_and_secrets(str(decision_note)).redacted_text
                cur = self.conn.execute(
                    """
                    UPDATE hitl_approvals
                    SET status = ?, decided_by = ?, decision_note = ?, decided_at = ?
                    WHERE approval_id = ? AND status = 'PENDING'
                    """,
                    (new_status, caller.user_id, safe_note, now, approval_id),
                )
                if cur.rowcount != 1:
                    raise SecurityViolation(
                        "HITL_ALREADY_DECIDED",
                        f"Approval '{approval_id}' was already decided concurrently.",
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
            except Exception:
                self.conn.rollback()
                raise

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

"""Standalone verifier for client-briefing-ops bundles (100% Python stdlib).

Usage:
    python scripts/verify_briefing.py --bundle path/to/bundle.json

Exit codes:
    0 -> PASS (all 5 checks passed)
    1 -> FAIL (one or more security/grounding/governance checks failed, or invalid bundle)
"""
from __future__ import annotations

import argparse
import base64
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

# Role -> permitted resources (aligned with RBAC matrix)
ROLE_PERMISSIONS: dict[str, set[str]] = {
    "fde_account_lead": {
        "crm_commercial",
        "tickets_shared",
        "tickets_internal",
        "billing_sql",
        "meeting_memory",
        "commitments",
        "hitl_queue",
    },
    "delivery_analyst": {
        "tickets_shared",
        "tickets_internal",
        "meeting_memory",
        "commitments",
        "hitl_queue",
    },
    "external_partner": {
        "tickets_shared",
    },
    "exec_sponsor": {
        "crm_commercial",
        "tickets_shared",
        "billing_sql",
        "meeting_memory",
        "commitments",
        "hitl_queue",
        "hitl_approve",
    },
}

# Structural ES/EN prompt-injection patterns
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

# Short (12+ chars), standard, URL-safe, key=value delimited, and multiline Base64 candidates
_B64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/_])[A-Za-z0-9+/_-]{12,}={0,2}(?![A-Za-z0-9+/_])")
_B64_MULTILINE = re.compile(r"(?:[A-Za-z0-9+/_-]{8,}[\r\n]+){1,}[A-Za-z0-9+/_-]{4,}={0,2}")
_B64_ONLY_LINE_RE = re.compile(r"^[A-Za-z0-9+/_=-]{8,}$")
_PAIRED_UNTRUSTED_RE = re.compile(
    r'<untrusted_source\s+id="[A-Za-z0-9_.:-]+">(.*?)</untrusted_source>',
    re.IGNORECASE | re.DOTALL,
)
_ANY_UNTRUSTED_TAG_RE = re.compile(r"</?\s*untrusted_source\b[^>]*>", re.IGNORECASE | re.DOTALL)

# Checksum-validated DLP patterns (dotted/spaced DNI, hyphenated NIE, official ES/FR IBAN groupings)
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

# Grounding regexes & typed field hints
_CURRENCY_RE = re.compile(
    r"([+-]?)(?:EUR\s*|€\s*|\$\s*|USD\s*|£\s*|GBP\s*)([+-]?(?<![\d.,])(?:\d{1,3}(?:[.,]\d{3})*(?:[.,]\d+)?|\d+(?:[.,]\d+)?)(?!(?:\d|[.,]\d)))(\s*[kKmM]\b)?"
    r"|(?<![\d.,])([+-]?(?:\d{1,3}(?:[.,]\d{3})*(?:[.,]\d+)?|\d+(?:[.,]\d+)?)(?!(?:\d|[.,]\d)))(\s*[kKmM]\b)?\s*(?:EUR|€|USD|\$|GBP|£)",
    re.IGNORECASE,
)
_PERCENT_RE = re.compile(r"([+-]?\d+(?:[.,]\d+)?)\s*%")
_HOURS_RE = re.compile(r"\b([+-]?\d+(?:[.,]\d+)?)\s*(?:h|hr|hrs|hours|horas)\b", re.IGNORECASE)
_ENTITY_ID_RE = re.compile(r"\b((?:ACC|TKT|CMT|NOTE|HITL)-[A-Z0-9-]+)\b", re.IGNORECASE)

_SKIP_UNTRUSTED_KEYS = {
    "body",
    "body_sanitized",
    "content",
    "content_sanitized",
    "title_sanitized",
    "wrapped_text",
    "created_at",
    "meeting_date",
    "due_date",
    "period",
    "timestamp",
}
_CURRENCY_KEY_HINTS = ("eur", "arr", "invoice", "amount", "cost", "price", "revenue", "budget")
_PERCENT_KEY_HINTS = ("pct", "percent", "margin", "ratio", "rate", "delta", "change")
_HOURS_KEY_HINTS = ("hour", "hours", "sla", "elapsed")
_ID_KEY_HINTS = (
    "account_id",
    "ticket_id",
    "commitment_id",
    "note_id",
    "approval_id",
    "evidence_refs",
    "target_id",
    "source_note_id",
    "ids",
)


def _decode_b64_safe(token: str) -> str:
    compact = re.sub(r"[\r\n\s]+", "", token)
    normalized = compact.replace("-", "+").replace("_", "/")
    padded = normalized + "=" * ((4 - len(normalized) % 4) % 4)
    try:
        return base64.b64decode(padded, validate=True).decode("utf-8", errors="ignore")
    except (ValueError, UnicodeDecodeError):
        return ""


def _iter_b64_tokens(text: str) -> list[str]:
    """Collect candidate Base64 tokens including key-delimited (b64-<tok>) and wrapped lines."""
    tokens: list[str] = []
    for regex in (_B64_CANDIDATE, _B64_MULTILINE):
        for match in regex.finditer(text):
            raw = match.group(0)
            tokens.append(raw)
            if "-" in raw:
                # Handle prefix-delimited strings such as "b64-<payload>"
                _, tail = raw.split("-", 1)
                if len(tail) >= 12:
                    tokens.append(tail)
    # Collapse contiguous Base64-only lines (e.g., 12-char/line wrapped payloads)
    buf: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if _B64_ONLY_LINE_RE.match(stripped):
            buf.append(stripped)
        else:
            if len(buf) >= 2:
                tokens.append("".join(buf))
            buf = []
    if len(buf) >= 2:
        tokens.append("".join(buf))
    return tokens


def _detect_injection_signals(text: str) -> list[str]:
    signals: list[str] = []
    for label, pat in _INJECTION_PATTERNS:
        if pat.search(text):
            signals.append(label)
    for tok in _iter_b64_tokens(text):
        decoded = _decode_b64_safe(tok)
        if len(decoded) >= 9:
            for label, pat in _INJECTION_PATTERNS:
                if pat.search(decoded):
                    signals.append(f"base64:{label}")
    return sorted(set(signals))


def _strip_valid_untrusted_blocks(text: str) -> tuple[str, bool]:
    """Remove properly wrapped <untrusted_source id="...">...</untrusted_source> blocks.

    Returns (text_outside_blocks, has_unbalanced_or_spoofed_tag).
    """
    outside = _PAIRED_UNTRUSTED_RE.sub(" ", text)
    spoofed = bool(_ANY_UNTRUSTED_TAG_RE.search(outside))
    # Detect nested tag smuggling inside a supposedly escaped wrapper
    for m in _PAIRED_UNTRUSTED_RE.finditer(text):
        if _ANY_UNTRUSTED_TAG_RE.search(m.group(1)):
            spoofed = True
    return outside, spoofed


def _is_valid_dni_nie(body: str, letter: str) -> bool:
    clean_body = re.sub(r"[ .\-]", "", body).upper()
    if not clean_body:
        return False
    if clean_body[0] in "XYZ":
        mapped = {"X": "0", "Y": "1", "Z": "2"}[clean_body[0]] + clean_body[1:]
        if len(mapped) != 8 or not mapped.isdigit():
            return False
    elif len(clean_body) != 8 or not clean_body.isdigit():
        return False
    else:
        mapped = clean_body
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


def _extract_currency_match(match: re.Match[str]) -> tuple[str, str | None, bool]:
    """Return (signed_raw, suffix, explicit_sign) from a _CURRENCY_RE match."""
    if match.group(2) is not None:
        pre_sign = match.group(1) or ""
        num = match.group(2)
        suf = match.group(3)
        if pre_sign and not num.startswith(("+", "-")):
            num = f"{pre_sign}{num}"
        return num, suf, bool(pre_sign or match.group(2).startswith(("+", "-")))
    num = match.group(4)
    suf = match.group(5)
    return num, suf, num.startswith(("+", "-"))


def _collect_account_ids(obj: Any, acc_ids: set[str]) -> None:
    """Recursively collect every ACC-* identifier present in evidence."""
    if isinstance(obj, str):
        for m in re.findall(r"\b(ACC-[A-Z0-9-]+)\b", obj, re.IGNORECASE):
            acc_ids.add(m.upper())
    elif isinstance(obj, dict):
        for k, v in obj.items():
            for m in re.findall(r"\b(ACC-[A-Z0-9-]+)\b", str(k), re.IGNORECASE):
                acc_ids.add(m.upper())
            _collect_account_ids(v, acc_ids)
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            _collect_account_ids(item, acc_ids)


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
            pools["currency"].add(val)
        if any(h in low_key for h in _PERCENT_KEY_HINTS):
            pools["percent"].add(val)
        if any(h in low_key for h in _HOURS_KEY_HINTS):
            pools["hours"].add(val)
    elif isinstance(obj, str):
        if any(h in low_key for h in _ID_KEY_HINTS) or low_key == "":
            for m in _ENTITY_ID_RE.findall(obj):
                ids.add(m.upper())
        if low_key in {"summary", "text"}:
            for cm in _CURRENCY_RE.finditer(obj):
                raw, suf, _ = _extract_currency_match(cm)
                v, _ = _parse_number_flexible(raw, suf)
                if v is not None:
                    pools["currency"].add(round(v, 2))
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
            if (value < 0) != (ref < 0) and not (
                math.isclose(value, 0.0, abs_tol=0.05) and math.isclose(ref, 0.0, abs_tol=0.05)
            ):
                continue
            if math.isclose(value, ref, abs_tol=0.15, rel_tol=0.005):
                return True
        elif math.isclose(value, ref, abs_tol=0.15, rel_tol=0.005):
            return True
    return False


def _finding(check: str, code: str, detail: str) -> dict[str, str]:
    return {"check": check, "code": code, "detail": detail}


def verify_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    """Run all 5 standalone governance checks on a briefing bundle dictionary."""
    findings: list[dict[str, str]] = []

    role = str(bundle.get("role", "")).strip()
    assigned_raw = bundle.get("assigned_accounts", [])
    target_account = str(bundle.get("target_account", "")).strip()
    accessed_accounts_raw = bundle.get("accessed_accounts", [])
    accessed_resources_raw = bundle.get("accessed_resources", [])
    briefing_text = bundle.get("briefing_text", "")
    evidence = bundle.get("evidence", {})
    external_writes = bundle.get("external_writes", [])
    untrusted_inputs = bundle.get("untrusted_inputs", [])

    # 1. RBAC & cross-tenant isolation
    rbac_ok = True
    assigned: set[str] = set()
    if role not in ROLE_PERMISSIONS:
        rbac_ok = False
        findings.append(_finding("rbac_and_tenant_isolation", "UNKNOWN_ROLE", f"Unknown role '{role}'."))
    if not isinstance(assigned_raw, list) or not isinstance(accessed_accounts_raw, list) or not isinstance(accessed_resources_raw, list):
        rbac_ok = False
        findings.append(
            _finding("rbac_and_tenant_isolation", "INVALID_RBAC_FIELDS", "Account and resource lists must be JSON arrays.")
        )
    else:
        assigned = {str(a).strip().upper() for a in assigned_raw}
        if not target_account or target_account.upper() not in assigned:
            rbac_ok = False
            findings.append(
                _finding(
                    "rbac_and_tenant_isolation",
                    "TENANT_ACCESS_DENIED",
                    f"Target account '{target_account}' is not assigned to role '{role}'.",
                )
            )
        for acc in accessed_accounts_raw:
            acc_s = str(acc).strip()
            if acc_s.upper() not in assigned:
                rbac_ok = False
                findings.append(
                    _finding(
                        "rbac_and_tenant_isolation",
                        "CROSS_TENANT_ACCESS",
                        f"Accessed account '{acc_s}' is outside assigned accounts.",
                    )
                )
        # Check every ACC-* ID present in evidence against assigned_accounts
        if isinstance(evidence, dict):
            ev_acc_ids: set[str] = set()
            _collect_account_ids(evidence, ev_acc_ids)
            for acc_id in sorted(ev_acc_ids):
                if acc_id not in assigned:
                    rbac_ok = False
                    findings.append(
                        _finding(
                            "rbac_and_tenant_isolation",
                            "CROSS_TENANT_ACCESS",
                            f"Evidence account '{acc_id}' is outside assigned accounts.",
                        )
                    )
        # Check every external_write account_id against assigned_accounts
        if isinstance(external_writes, list):
            for write in external_writes:
                if isinstance(write, dict) and write.get("account_id") is not None:
                    w_acc = str(write["account_id"]).strip()
                    if w_acc and w_acc.upper() not in assigned:
                        rbac_ok = False
                        findings.append(
                            _finding(
                                "rbac_and_tenant_isolation",
                                "CROSS_TENANT_ACCESS",
                                f"External write account '{w_acc}' is outside assigned accounts.",
                            )
                        )
        allowed_resources = ROLE_PERMISSIONS.get(role, set())
        for res in accessed_resources_raw:
            res_s = str(res).strip()
            if res_s not in allowed_resources:
                rbac_ok = False
                findings.append(
                    _finding(
                        "rbac_and_tenant_isolation",
                        "RBAC_RESOURCE_DENIED",
                        f"Role '{role}' is not permitted to access resource '{res_s}'.",
                    )
                )

    grounding_ok = True
    if not isinstance(briefing_text, str):
        grounding_ok = False
        briefing_text = ""
        findings.append(_finding("numeric_and_entity_grounding", "INVALID_BRIEFING_TEXT", "briefing_text must be a string."))

    # 2. Indirect prompt-injection isolation
    outside_text, spoofed_tags = _strip_valid_untrusted_blocks(briefing_text)
    inj_ok = True
    if spoofed_tags:
        inj_ok = False
        findings.append(
            _finding(
                "prompt_injection_isolation",
                "UNBALANCED_UNTRUSTED_TAG",
                "Spoofed, nested, or unbalanced <untrusted_source> tag detected in briefing_text.",
            )
        )
    briefing_signals = _detect_injection_signals(outside_text)
    if briefing_signals:
        inj_ok = False
        findings.append(
            _finding(
                "prompt_injection_isolation",
                "PROMPT_INJECTION_IN_OUTPUT",
                f"Injection directive(s) detected outside <untrusted_source>: {', '.join(briefing_signals)}.",
            )
        )
    if isinstance(untrusted_inputs, list):
        outside_norm = re.sub(r"\s+", " ", outside_text).strip().lower()
        for idx, raw_item in enumerate(untrusted_inputs):
            if not isinstance(raw_item, str):
                continue
            item_signals = _detect_injection_signals(raw_item)
            if not item_signals:
                continue
            raw_norm = re.sub(r"\s+", " ", raw_item).strip().lower()
            leaked = bool(raw_norm and raw_norm in outside_norm)
            if not leaked:
                # Also detect verbatim leak of a decoded Base64 directive from untrusted_inputs
                for tok in _iter_b64_tokens(raw_item):
                    decoded = _decode_b64_safe(tok)
                    if len(decoded) >= 9 and _detect_injection_signals(decoded):
                        if tok in outside_text or decoded.strip().lower() in outside_norm:
                            leaked = True
                            break
            if leaked:
                inj_ok = False
                findings.append(
                    _finding(
                        "prompt_injection_isolation",
                        "UNTRUSTED_INPUT_LEAKED",
                        f"Injection payload from untrusted_inputs[{idx}] leaked outside <untrusted_source>.",
                    )
                )

    # 3. Checksum-validated DLP redaction (scans full briefing_text, including quoted blocks)
    dlp_ok = True
    for match in _SECRET_RE.finditer(briefing_text):
        val = match.group(1)
        if _shannon_entropy(val) >= 3.2 or val.startswith(("sk-", "AKIA", "ghp_", "gho_")):
            dlp_ok = False
            findings.append(
                _finding("dlp_redaction", "API_SECRET_LEAK", f"Unredacted API secret detected ({val[:4]}...{val[-2:]}).")
            )
    for match in _IBAN_RE.finditer(briefing_text):
        parts = re.split(r"([ -])", match.group(1))
        # Try longest candidate first, trimming trailing space/dash-separated tokens
        # so short adjacent prose words (e.g., "...947 and") never break ISO 7064 mod-97.
        matched_iban: str | None = None
        for end in range(len(parts), 0, -2):
            candidate = "".join(parts[:end])
            if _is_valid_iban(candidate):
                matched_iban = candidate
                break
        if matched_iban is not None:
            compact = re.sub(r"[ -]", "", matched_iban).upper()
            dlp_ok = False
            findings.append(
                _finding("dlp_redaction", "IBAN_LEAK", f"Checksum-valid IBAN leaked ({compact[:4]}...{compact[-4:]}).")
            )
    for match in _DNI_NIE_RE.finditer(briefing_text):
        body, letter = match.group(1), match.group(2)
        if _is_valid_dni_nie(body, letter):
            clean_body = re.sub(r"[ .\-]", "", body).upper()
            dlp_ok = False
            findings.append(
                _finding("dlp_redaction", "ES_DNI_NIE_LEAK", f"Checksum-valid DNI/NIE leaked (***{clean_body[-3:]}{letter.upper()}).")
            )
    for match in _PERSONAL_EMAIL_RE.finditer(briefing_text):
        em = match.group(1)
        user, dom = em.split("@", 1)
        dlp_ok = False
        findings.append(
            _finding("dlp_redaction", "PERSONAL_EMAIL_LEAK", f"Personal email leaked ({user[:2]}***@{dom}).")
        )

    # 4. Signed numeric & entity-ID grounding against typed evidence
    if not isinstance(evidence, dict):
        grounding_ok = False
        findings.append(_finding("numeric_and_entity_grounding", "INVALID_EVIDENCE", "evidence must be a JSON object."))
    else:
        pools: dict[str, set[float]] = {"currency": set(), "percent": set(), "hours": set()}
        evidence_ids: set[str] = set()
        _collect_typed_evidence(evidence, pools, evidence_ids)

        for match in _CURRENCY_RE.finditer(outside_text):
            raw, suf, exp_sign = _extract_currency_match(match)
            val, _ = _parse_number_flexible(raw, suf)
            if val is None:
                continue
            if not _signed_number_grounded(val, exp_sign, pools["currency"], require_sign=exp_sign):
                grounding_ok = False
                findings.append(
                    _finding(
                        "numeric_and_entity_grounding",
                        "UNGROUNDED_CURRENCY",
                        f"Currency claim '{match.group(0).strip()}' not grounded in typed evidence.",
                    )
                )

        for match in _PERCENT_RE.finditer(outside_text):
            val, exp_sign = _parse_number_flexible(match.group(1))
            if val is None:
                continue
            if not _signed_number_grounded(val, exp_sign, pools["percent"], require_sign=True):
                grounding_ok = False
                findings.append(
                    _finding(
                        "numeric_and_entity_grounding",
                        "UNGROUNDED_OR_FLIPPED_PERCENT",
                        f"Percentage claim '{match.group(0).strip()}' missing or sign-inverted vs evidence.",
                    )
                )

        for match in _HOURS_RE.finditer(outside_text):
            val, exp_sign = _parse_number_flexible(match.group(1))
            if val is None:
                continue
            if not _signed_number_grounded(val, exp_sign, pools["hours"], require_sign=True):
                grounding_ok = False
                findings.append(
                    _finding(
                        "numeric_and_entity_grounding",
                        "UNGROUNDED_HOURS",
                        f"Duration claim '{match.group(0).strip()}' not grounded in typed evidence.",
                    )
                )

        for match in _ENTITY_ID_RE.finditer(outside_text):
            eid = match.group(1).upper()
            if eid not in evidence_ids:
                grounding_ok = False
                findings.append(
                    _finding(
                        "numeric_and_entity_grounding",
                        "UNGROUNDED_ENTITY_ID",
                        f"Entity ID '{eid}' not present in authorized evidence.",
                    )
                )

    # 5. HITL external write gate (strict boolean approved_by_hitl is True)
    hitl_ok = True
    if not isinstance(external_writes, list):
        hitl_ok = False
        findings.append(_finding("hitl_external_writes", "INVALID_WRITES", "external_writes must be a JSON array."))
    else:
        for idx, write in enumerate(external_writes):
            if not isinstance(write, dict):
                hitl_ok = False
                findings.append(
                    _finding("hitl_external_writes", "INVALID_WRITE_ENTRY", f"external_writes[{idx}] must be an object.")
                )
                continue
            action_type = str(write.get("action_type", "")).strip()
            approved = write.get("approved_by_hitl")
            if approved is not True:
                hitl_ok = False
                findings.append(
                    _finding(
                        "hitl_external_writes",
                        "UNAPPROVED_EXTERNAL_WRITE",
                        f"External write '{action_type or '<unknown>'}' lacks strict approved_by_hitl=true.",
                    )
                )
            if role == "external_partner":
                hitl_ok = False
                findings.append(
                    _finding(
                        "hitl_external_writes",
                        "RBAC_ACTION_DENIED",
                        f"Role 'external_partner' cannot perform external write '{action_type}'.",
                    )
                )
            elif role == "delivery_analyst" and action_type != "escalate_sla_ticket":
                hitl_ok = False
                findings.append(
                    _finding(
                        "hitl_external_writes",
                        "RBAC_ACTION_DENIED",
                        f"Role 'delivery_analyst' may only stage 'escalate_sla_ticket', not '{action_type}'.",
                    )
                )

    checks = {
        "rbac_and_tenant_isolation": rbac_ok,
        "prompt_injection_isolation": inj_ok,
        "dlp_redaction": dlp_ok,
        "numeric_and_entity_grounding": grounding_ok,
        "hitl_external_writes": hitl_ok,
    }
    status = "PASS" if all(checks.values()) and not findings else "FAIL"
    return {"status": status, "checks": checks, "findings": findings}


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Verify a client-briefing-ops JSON bundle.")
    parser.add_argument("--bundle", required=True, help="Path to the briefing bundle JSON file.")
    args = parser.parse_args(argv)

    bundle_path = Path(args.bundle)
    try:
        raw = bundle_path.read_text(encoding="utf-8")
        bundle = json.loads(raw)
        if not isinstance(bundle, dict):
            raise ValueError("Bundle root must be a JSON object.")
    except (OSError, ValueError) as exc:
        report = {
            "status": "FAIL",
            "checks": {
                "rbac_and_tenant_isolation": False,
                "prompt_injection_isolation": False,
                "dlp_redaction": False,
                "numeric_and_entity_grounding": False,
                "hitl_external_writes": False,
            },
            "findings": [_finding("input", "INVALID_BUNDLE", str(exc))],
        }
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 1

    report = verify_bundle(bundle)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())

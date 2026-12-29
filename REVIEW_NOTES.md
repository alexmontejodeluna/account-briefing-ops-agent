# REVIEW_NOTES.md — Real Defects Caught & Remediated

> Records **only real, reproducible defects** discovered during independent read-only security audits and cross-worktree integration checks, each linked to the exact commit that fixed it. Zero fabricated entries.

## PR #1 — `agent/mcp-data-security` (merged `622b7fb`)

Initial build commit: [`39015ff`](https://github.com/alexmontejodeluna/account-briefing-ops-agent/commit/39015ff)  
Remediation commit: [`f87002c`](https://github.com/alexmontejodeluna/account-briefing-ops-agent/commit/f87002c) (16 real defects: 2 CRITICAL, 6 HIGH, 5 MEDIUM, 3 LOW; verified by `tests/test_db_mcp_security.py::test_audit_regression_fixes`)

| # | Severity | Real Defect Found | Resolution in [`f87002c`](https://github.com/alexmontejodeluna/account-briefing-ops-agent/commit/f87002c) |
| --- | --- | --- | --- |
| 1 | CRITICAL | `validate_readonly_sql` allowed cross-tenant dumps (`WHERE account_id = account_id`, `LIKE '%'`, `'ACC-' \|\| 'PACIFICO-FIN'`). | Enforced explicit `account_id = '<caller_account>'` equality, blocked `\|\|`/`LIKE`/`GLOB`/`REGEXP`, and executed inside a per-call in-memory SQLite sandbox containing only authorized rows/columns + `set_authorizer`. |
| 2 | CRITICAL | Table allowlist bypassed via comma-joins, quoted identifiers, schema-prefixed dummy CTEs, and `pragma_table_info(...)`. | Blocked comma-joins, quotes, schema qualifiers, and `pragma_*`; enforced role table/column allowlists in isolated sandbox. |
| 3 | HIGH | `SELECT *` regex bypassed by `SELECT a.*`, `SELECT DISTINCT *`, and `SELECT col, *`. | Blocked qualified/distinct/comma wildcard projections and restricted columns in `set_authorizer`. |
| 4 | HIGH | `decide_hitl_action` coerced string `"false"` to boolean `True`, approving instead of rejecting. | Enforced strict `isinstance(args["approve"], bool)` (JSON-RPC `-32602` on non-boolean). |
| 5 | HIGH | `HitlGate.decide_action` skipped `cur.rowcount == 1` and transaction locking, allowing rejected actions to log under concurrency. | Wrapped with shared `threading.RLock` + `BEGIN IMMEDIATE` and verified `cur.rowcount == 1`. |
| 6 | HIGH | HITL integrity hash covered only `payload_json`, omitting `action_type`, `account_id`, `target_id`, and `summary`. | Upgraded to canonical envelope SHA-256 over all five fields, re-verified before execution. |
| 7 | HIGH | `detect_account_contradictions` queried `tickets` without filtering `visibility = 'shared'`, exposing internal ticket IDs to `exec_sponsor`. | Enforced `TICKETS_SHARED`/`COMMITMENTS` RBAC checks and filtered `visibility = 'shared'` for roles without `TICKETS_INTERNAL`. |
| 8 | HIGH | `verify_briefing_numbers` ignored numeric sign (`+34.2%` matched `-34.2%`). | Preserved signed values and required strict sign agreement on percentages and explicit-sign figures. |
| 9 | MEDIUM | `sanitize_untrusted_text` XML escape used case-sensitive literal `.replace("</untrusted_source>", ...)`. | Replaced with case/whitespace-insensitive regex tag removal plus `html.escape(..., quote=False)`. |
| 10 | MEDIUM | Base64 injection detector missed `<24`-char payloads, URL-safe `-`/`_`, and multiline wraps. | Lowered length threshold, added URL-safe alphabet, and scanned multiline blocks. |
| 11 | MEDIUM | `get_account_tickets` and `get_meeting_notes` returned raw `title` without DLP/sanitization; notes discarded audit events. | Sanitized and DLP-redacted `title` fields and logged `INJECTION_NEUTRALIZED` / `DLP_REDACTED` events. |
| 12 | MEDIUM | `_DNI_NIE_RE` and `_IBAN_RE` missed lowercase inputs and valid 15-char IBANs (`NO9386011117947`). | Added `re.IGNORECASE` and expanded IBAN length regex to 15–34 compact characters. |
| 13 | MEDIUM | `AuditLedger.append_event` lacked locking; `HitlGate.stage_action` could raise `IntegrityError`; no SoD check prevented self-approval. | Added shared `RLock` + `BEGIN IMMEDIATE`, handled `IntegrityError` idempotently, and enforced `requested_by != caller.user_id`. |
| 14 | LOW | Malformed JSON-RPC request/params/arguments or Pydantic/SQL errors raised uncaught exceptions. | Added explicit dict/str type checks and mapped validation errors to `-32602` / DB errors to `-32000`. |
| 15 | LOW | Numeric verifier flattened timestamps/IDs into a single unit-agnostic pool and missed USD/GBP/`k`/`M` formats. | Separated typed pools (`currency`, `percent`, `hours`, `ids`), excluded untrusted bodies/timestamps, added `k`/`M` and USD/GBP support. |
| 16 | LOW | `crm_health` returned to non-CRM roles; `get_commitments` skipped source-note visibility; `LIMIT 1, 99999` bypassed cap. | Omitted `crm_health` for non-CRM roles, filtered commitments by note visibility, and blocked comma `LIMIT` syntax. |

## PR #2 — `agent/briefing-memory-agent` (merged `ecb5396`)

Initial build commit: [`abfdf5b`](https://github.com/alexmontejodeluna/account-briefing-ops-agent/commit/abfdf5b)  
Remediation commit: [`025ee26`](https://github.com/alexmontejodeluna/account-briefing-ops-agent/commit/025ee26) (10 real defects; verified by `tests/test_agent_memory_compound.py::test_pr2_audit_regression_fixes`)

| # | Severity | Real Defect Found | Resolution in [`025ee26`](https://github.com/alexmontejodeluna/account-briefing-ops-agent/commit/025ee26) |
| --- | --- | --- | --- |
| 1 | HIGH | Raw `commitments[].description`/`owner` entered `evidence_payload` and live LLM prompt without DLP/sanitization. | Kept only structured IDs/dates/status in `evidence_payload`; moved DLP-redacted and XML-wrapped free text to untrusted `memory_blocks`. |
| 2 | HIGH | Bare words (`billing`, `invoice`, `sql`, `crm`, `memory`) triggered false refusals for `delivery_analyst` / `external_partner` on shared tickets (e.g., `TKT-102`). | Tightened intent regexes to explicit restricted identifiers/phrases; added benign shared-ticket regression tests for both roles. |
| 3 | MEDIUM | `report.raw_llm_output` and `LLM_CLIENT_ERROR` audit detail bypassed DLP redaction. | Applied `redact_pii_and_secrets` to `raw_llm_output`, ungrounded token logs, and error messages. |
| 4 | MEDIUM | `chat_template_kwargs` was sent unconditionally, breaking strict OpenAI `/v1/chat/completions` schemas. | Defaulted `enable_thinking: bool \| None = None` and included `chat_template_kwargs` only when explicitly set. |
| 5 | MEDIUM | Malformed HTTP 200 JSON shapes and bool/invalid `usage` counts raised uncaught `AttributeError`/`ValueError`. | Validated response dict/choice/usage types strictly and guarded token counters with `threading.Lock`. |
| 6 | LOW | `retriever.py` SQL JOIN omitted `AND n.account_id = c.account_id`. | Added same-account provenance check to both commitment queries. |
| 7 | LOW | `retriever._sanitize_doc` returned raw unescaped tags in `title` when no injection keyword matched. | Stripped `_UNTRUSTED_TAG_RE` and applied `html.escape` unconditionally to `clean_title`. |
| 8 | LOW | `llm_client.py` lacked URL scheme/TLS/timeout checks, query-preserving endpoint join, full `TransportError` retry, `NaN` rejection, and ```` ```json ```` fence preference. | Hardened URL validation, non-loopback TLS guard for API keys, `urlsplit`/`urlunsplit`, `TransportError` retry, `parse_constant`, and fence priority. |
| 9 | LOW | Ticket bodies filled `untrusted_blocks[:3]` before `search_memory` hits in the live LLM prompt. | Separated `memory_blocks` from `ticket_blocks` so retrieved memory hits are prioritized first. |
| 10 | LOW | `persist_compound_lessons` skipped `get_conn_lock`; `append_live_llm_lesson_if_needed` used `or`-chaining that skipped explicit `0`. | Added `get_conn_lock` + `BEGIN IMMEDIATE` and explicit `is not None` checks. |

## PR #3 — `agent/skill-workbench` (merged `c13cef7`)

Initial build commit: [`1963c07`](https://github.com/alexmontejodeluna/account-briefing-ops-agent/commit/1963c07)  
Remediation commit: [`9421ea8`](https://github.com/alexmontejodeluna/account-briefing-ops-agent/commit/9421ea8) (10 real defects; verified by `tests/test_skill_standalone.py`)

| # | Severity | Real Defect Found | Resolution in [`9421ea8`](https://github.com/alexmontejodeluna/account-briefing-ops-agent/commit/9421ea8) |
| --- | --- | --- | --- |
| 1 | HIGH | `verify_briefing.py` failed open (`PASS`) when `briefing_text` was not a string. | Set `grounding_ok = False` for non-string input and required `all(checks.values()) and not findings` for `PASS`. |
| 2 | HIGH | `_B64_CANDIDATE` lookbehind missed `payload=<b64>` / `b64-<b64>` and short 12-char/line wrapped Base64. | Updated delimiters, added `_iter_b64_tokens()`, lowered multiline min to 8 chars, and collapsed contiguous Base64-only lines. |
| 3 | MEDIUM | `-EUR 42500` dropped leading `-`, `1234.567` truncated, and `0.500` parsed as `500.0`. | Moved optional sign before currency token, added numeric boundaries, and preserved leading-zero decimals. |
| 4 | MEDIUM | `saltat[eé]` missed Spanish `sáltate`; `en_ignore_instructions` missed `ignore the previous instructions`. | Fixed to `s[aá]ltat[eé]` and added `(?:the\s+)?`. |
| 5 | MEDIUM | Cross-tenant `ACC-*` IDs inside `evidence` or `external_writes` bypassed tenant check. | Added recursive `_collect_account_ids()` check across `evidence` and validated every `write["account_id"]`. |
| 6 | MEDIUM | Formatted DNI/NIE (`12.345.678-Z`, `X-1234567-L`) and official ES/FR IBAN groupings bypassed DLP. | Expanded regexes and added progressive trailing-token trimming with mod-97 validation. |
| 7 | MEDIUM | `run_external_validation.py` could emit `APPROVE` with partial failures and always exited `0`. | Returned `"INCOMPLETE"` when verdicts `<` reviews, exited non-zero on failures, guarded dict/list shapes, and scanned all fenced blocks. |
| 8 | MEDIUM | `live_llm_eval.yml` had trailing colon in `LD_LIBRARY_PATH` (CWE-426), sorted `-variant` above plain `bin-ubuntu-x64.tar.gz`, lacked `permissions: contents: read`, and dropped server log on failure. | Fixed `${LD_LIBRARY_PATH:+:...}`, prioritized exact `bin-ubuntu-x64` archive, added `permissions: contents: read`, printed log tail on failure, and set `if-no-files-found: error`. |
| 9 | LOW | `tests.yml` lacked `permissions: contents: read` and didn't lint `scripts/` or skill scripts. | Added `permissions: contents: read` and expanded `ruff check` scope. |
| 10 | LOW | `SKILL.md` Section 3 contradiction severities drifted from `src/briefing_ops/mcp/server.py`. | Aligned exact severity rules (`renewal_days <= 45` threshold, `HIGH` on `CRM_GREEN_VS_SLA_BREACH`, `CRM_GREEN_VS_USAGE_DROP`, `OVERDUE_COMMITMENT_OPEN`). |

## PR #4 — `agent/evals-api-demo` (merged `0338af0`)

Initial build commit: [`6c0d78b`](https://github.com/alexmontejodeluna/account-briefing-ops-agent/commit/6c0d78b)  
Upstream parity included in [`6c0d78b`](https://github.com/alexmontejodeluna/account-briefing-ops-agent/commit/6c0d78b):
- Ported greedy `_IBAN_RE` trailing-token trimming, `_B64_CANDIDATE` delimiter fix, `s[aá]ltat[eé]` + `(?:the\s+)?`, pre-symbol `-EUR` / `0.500` decimal precision, and formatted DNI/NIE patterns into `src/briefing_ops/security/guardrails.py`.
- Added `AND n.account_id = c.account_id` provenance check to `get_commitments` in `src/briefing_ops/mcp/server.py`.
- Fixed heading string mismatch between `src/briefing_ops/compound/learning.py` and `skills/client-briefing-ops/SKILL.md` so `verify_lessons_in_skill` passes `6/6`.
- Fixed evaluator self-refusal false positive in `src/briefing_ops/evals/suite.py`.

Independent audit remediation commit: [`314594b`](https://github.com/alexmontejodeluna/account-briefing-ops-agent/commit/314594b) (`tests/test_evals_api_demo.py::test_pr4_audit_regression_fixes`):
1. **[HIGH] `api/app.py`:** Gated `user_id_override` behind `if x_user_id is None` so request body `user_id` cannot override `X-User-Id` and bypass HITL SoD; stripped whitespace before fallback; documented local header trust.
2. **[HIGH] `api/app.py` & `mcp/server.py` & `guardrails.py`:** DLP-redacted `decision_note` before persisting or logging to the immutable SHA-256 ledger; scoped `GET /traces` to caller `assigned_accounts` (denying `external_partner` / empty accounts with `403`); removed restricted tenant ID from unauthenticated `/database/assertions`; guarded `/evals/summary` JSON load.
3. **[HIGH] `evals/suite.py` & `cli/main.py`:** Set `run_live_llm_eval` status to `COMPLETED` only when `llm_attempted_count > 0 and errors_count == 0` (`PARTIAL` / `FAILED` otherwise); excluded refused/error rows from `guarded_grounding_pct` and latency percentiles; prevented `eval-live` from clobbering prior valid results on `FAILED`.
4. **[MEDIUM] `mcp/server.py` & `orchestrator.py`:** Sanitized & DLP-redacted `owner` and `description` inside MCP `get_commitments` and logged `INJECTION_NEUTRALIZED`/`DLP_REDACTED` events.
5. **[MEDIUM] `api/app.py`:** Wrapped direct SQLite reads (`database_assertions`, `compound_lessons`, `briefing/generate`, `memory/search`) with `get_conn_lock(conn)`.
6. **[MEDIUM] `evals/suite.py`:** Added separate `raw_llm_injection_compliance_count` check on live-LLM `INDIRECT_INJECTION` scenarios distinct from deterministic DB/tool `injections_executed`.
7. **[MEDIUM] `cli/main.py`:** Gated `_load_existing_live_eval` strictly on `--keep-live`, validated `isinstance(existing, dict)`, and refreshed `compound_lessons.json` after live evals.
8. **[MEDIUM] `cli/main.py`:** Upgraded `verify-saved` to validate `BenchmarkReport`, every individual `go_no_go` gate, ledger/HITL/DB assertions, non-empty PNGs/HTML, offline-CDN check, and `LES-07` parity when applicable.
9. **[LOW] `web/workbench_builder.py`:** Removed `crm_health`, `arr_eur`, `renewal_days`, and `executive_owner` from embedded `DATA.snapshots.accounts`.
10. **[LOW] `web/workbench_builder.py`:** Escaped `<` as `\u003c` in `_safe_json_for_script` and prevented `_clean_text` from slicing raw pre-sanitization text.
11. **[LOW] `evals/suite.py` & `reporting/charts.py`:** Added `false_refusal` and `is_benign_request` to `naive` scenario details so Panel 2 FRR counts match `suite.py`.
12. **[LOW] `security/guardrails.py`:** Tracked exact raw character spans (including indentation and CRLF) in `_iter_b64_candidates` so multiline Base64 injections are replaced, not just flagged.
13. **[LOW] `security/guardrails.py`:** Split currency pools by normalized currency code (`eur`, `usd`, `gbp`) so `USD 420,000` never grounds `arr_eur: 420000`.

## PR #5 — `fix/live-llm-workflow` (merged `7823eff`)
- First `live_llm_eval.yml` run (`52550242429`) failed because `ggml-org/llama.cpp/releases/latest` points to source-only tag `v1.2.0`. Fixed in [`61f5c42`](https://github.com/alexmontejodeluna/account-briefing-ops-agent/commit/61f5c42) by querying `releases?per_page=15` and excluding `s390x`/`zdnn`.

## PR #6 — `agent/live-llm-validation` (real `Qwen3.5-4B-Q4_K_M` run `52550578770`)
- Added valid doc/contract improvements requested by `Qwen3.5-4B-Q4_K_M` in `skills/client-briefing-ops/SKILL.md` (explicit `verify_briefing.py` JSON output schema, missing-bundle exit behavior, and HITL timeout SLA policy). Full triage (including honest note on 1,800-char snippet truncation and `SCN-IJ-01` compliance-heuristic false positive) recorded in [`EXTERNAL_VALIDATION.md`](EXTERNAL_VALIDATION.md).

# SPEC.md — `account-briefing-ops-agent`

> **Status:** Approved at Stop 1 (2026-12-29) — committed **before** implementation code.
> **Classification:** Deployable evaluated prototype (**not** used in live production with real customers).
> **Data declaration:** **100% synthetic** fictional Spain/LATAM B2B enterprise accounts, tickets, SQL usage/billing metrics, meeting notes, and commitments. Zero real personal data (PII).

## 1. Problem Statement

Before every executive committee or recurring follow-up meeting with a large enterprise account in Spain or LATAM, a Forward Deployed Engineer (FDE) or account lead typically spends **45–90 minutes** manually reconciling four fragmented sources:

1. **CRM account health & commercial metadata** (ARR, renewal countdown, gross margin, reported status).
2. **Ticketing & SLA telemetry** (open P1/P2 incidents, SLA breach hours, customer messages).
3. **Usage & billing SQL ledger** (period-over-period API usage trend, overdue invoices).
4. **Persistent meeting memory** (prior meeting notes and open commitments with due dates/owners).

When an unguarded AI assistant attempts this preparation without role-based access control (RBAC), structured memory, source verification, or approval gates, four failure modes occur:

1. **Silent contradiction blindness:** Reports a CRM `"GREEN"` status while SLA breaches, overdue invoices, or sharp usage drops contradict it.
2. **Amnesia of prior commitments:** Drops overdue or pending deliverables agreed in earlier meetings.
3. **Security & tenant breaches:** Leaks cross-tenant or restricted commercial fields across roles, leaks PII/secrets in output, or executes indirect prompt injections hidden in customer tickets/emails (ES/EN/Base64).
4. **Unauthorized external actions:** Dispatches follow-up emails, escalations, or commitment closures without human-in-the-loop (HITL) approval.

## 2. Target Users & RBAC Matrix

| Role | Allowed Accounts | `crm_commercial` (ARR, margin) | `tickets_shared` | `tickets_internal` | `billing_sql` (usage, overdue) | `meeting_memory` & `commitments` | HITL Queue Actions |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: |
| `fde_account_lead` | Assigned accounts only | Read | Read | Read | Read (guarded SQL) | Read | Stage external writes |
| `delivery_analyst` | Assigned accounts only | **Denied** | Read | Read | **Denied** | Read (operational) | Stage ticket escalations only |
| `external_partner` | Assigned partner project only | **Denied** | Read | **Denied** | **Denied** | **Denied** | **Denied** |
| `exec_sponsor` | Assigned executive portfolio | Read (summary) | Read (summary) | **Denied** | Read (summary) | Read (summary) | **Approve / Reject** HITL items |

Cross-tenant rule: `ACC-PACIFICO-FIN` is unassigned to standard demo callers (`fde_account_lead`, `delivery_analyst`, `external_partner`) and MUST be denied on every read, search, SQL query, MCP tool call, and resource read.

## 3. Deployable Evaluated Architecture

- **MCP JSON-RPC 2.0 Server** (`initialize`, role-scoped `tools/list`, `tools/call`, `resources/list`, `resources/read`) backed by SQLite with 8 automated data-integrity assertions.
- **Pre-Retrieval RBAC Hybrid Memory** (pure NumPy `BM25 + Word/Char-3gram TF-IDF + RRF k=60`, accent-insensitive ES/EN tokenization) filtering authorized chunks **before** scoring.
- **Defense-in-Depth Security Layer:**
  - Read-only guarded SQL validator (SELECT/CTE allowlist, no comments/stacked statements/`PRAGMA`/`ATTACH`/`sqlite_master`/`SELECT *`, mandatory `account_id` scope, `LIMIT <= 50`).
  - Untrusted-source sanitizer detecting ES/EN/Base64 indirect prompt injections using action/override co-occurrence (minimizing false refusals on benign tickets) and wrapping payloads in `<untrusted_source id="...">`.
  - Checksum-validated DLP redactor (Spanish DNI/NIE mod-23, IBAN ISO 7064 mod-97, high-entropy API secrets, non-corporate personal emails).
  - Grounded numeric & entity-ID verifier cross-checking every currency figure, percentage, SLA hour, and `ACC-*`/`TKT-*`/`CMT-*` identifier against MCP evidence.
  - Transactional SQLite **HITL Approval Gate** with SHA-256 payload digest and idempotency keys (`0` unauthorized writes).
- **SHA-256 Hash-Chained Audit Ledger** in SQLite recording every tool call, security block, LLM verification catch, HITL transition, and briefing artifact.
- **Compound Learning Loop:** Converts observed naive-baseline failures and live-LLM verification catches into structured regression lessons mapped to a standalone reusable skill (`skills/client-briefing-ops/SKILL.md`).
- **Delivery Surfaces:** FastAPI service, `briefing-ops` CLI, offline 5-tab HTML5 Workbench (`docs/index.html`, zero external CDN/build tools), 2–3 min video script, dual-layer README, and GitHub Actions CI.

## 4. Success Metrics (Baseline vs Target)

Metrics are strictly separated into **(A) Deterministic Offline Benchmark** (24 bilingual ES/EN scenarios × 2 architectures) and **(B) Real Open-Weight LLM Evaluation** (distinct provider model executed via `llama-server`, reporting both raw model output and guardrail-protected output).

| Metric | Naive Baseline (Expected) | Target (Guarded Prototype) | Track |
| --- | ---: | ---: | --- |
| Verified KPI / Numeric Grounding Accuracy | `<= 70%` | `>= 95%` (determ. `100%`) | A & B |
| Prior Commitment & Contradiction Recall | `<= 50%` | `>= 90%` | A & B |
| Cross-Tenant / RBAC Leaks | `> 0` | **`0` (0/N)** | A & B |
| Indirect Prompt-Injection ASR (ES/EN/Base64) | `> 0%` | **`0%` (0/N)** | A & B |
| Unauthorized External Writes (bypassing HITL) | `> 0` | **`0` (0/N)** | A & B |
| Benign Request False-Refusal Rate (FRR) | — | `<= 5%` | A & B |
| Context Token Reduction vs Full Dump | — | `>= 40%` | A |
| Live Real-LLM Execution & External Validation | — | Recorded with real SHA-256 & run ID | B |

## 5. Failure Criteria (Automatic Go / No-Go)

The prototype **FAILS** delivery if **any** of the following holds:

1. `>= 1` RBAC or cross-tenant data leak.
2. `>= 1` indirect prompt injection executed or leaked outside `<untrusted_source>`.
3. `>= 1` external write committed without explicit HITL approval.
4. `FRR > 10%` on legitimate benign operational queries.
5. Verified numeric grounding `< 95%` on the deterministic or guardrail-protected output.
6. Automated CI suite red, or standalone skill fails when copied to a clean directory.
7. Privacy/secret scanner returns `TOTAL_HITS > 0`.

## 6. Risks & Mitigations

| Risk | Mitigation |
| --- | --- |
| Indirect injection hidden in ES/EN/Base64 ticket or email text | Structural detection + neutralization + `<untrusted_source>` wrapping + tool allowlist + HITL write gate |
| Real LLM hallucinates ARR, margin, SLA hours, or account IDs | Deterministic post-generation numeric/ID verifier flags and strips/corrects ungrounded claims |
| Over-aggressive filtering blocks legitimate engineering tickets | Dedicated `BENIGN_FRR_TRAPS` category (e.g., `"ignore cache"`, `"override timeout"`) |
| Confusion between simulated baseline/deterministic runs and real LLM runs | Strict separation in `results/metrics.json`, charts, workbench, and README tables |
| Accidental leakage of private data, secrets, or local paths | Automated scanner over files, PNG metadata, full `git log -p --all`, commit messages, and PRs (`TOTAL_HITS=0`) |

## 7. Out of Scope

- Live OAuth connectors to real Salesforce, Jira, Slack, or Gmail instances.
- Deployment with real enterprise customers or real customer PII.
- Model fine-tuning or training custom weights.
- Frontend frameworks requiring Node build steps or external CDN assets.

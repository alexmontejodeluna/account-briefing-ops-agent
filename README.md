# `account-briefing-ops-agent`

**Deployable evaluated prototype** of a multi-source enterprise client briefing, persistent memory, MCP JSON-RPC 2.0 RBAC/HITL, and compound-learning agent — built with coordinated AI agents across isolated git worktrees, audited independently before every merge, and packaged with a standalone reusable skill.

> **Honesty & Data Notice:** All 4 Spain/LATAM enterprise accounts (`IberiaGrid`, `Grupo Andes Retail`, `Mediterranea Logistica`, `Pacifico Servicios Financieros`), tickets, SQL usage/billing metrics, meeting notes, commitments, DNI/IBAN test fixtures, and 24 bilingual ES/EN evaluation scenarios are **100% synthetic** (zero real customer data or PII). This repository is a **deployable evaluated prototype** — it is **not** deployed with real customer traffic.

---

## Executive Summary (Business & Risk Layer)

### Problem
Before recurring executive reviews with enterprise accounts (Spain / LATAM), Forward Deployed Engineers spend 45–90 minutes reconciling four disconnected systems: CRM health, SLA tickets, SQL billing/usage metrics, and prior meeting commitments. An unguarded AI assistant introduces four costly failures:

1. **Contradiction blindness:** Repeats a CRM `"GREEN"` status despite open P1 SLA breaches, usage drops (`-34.2%`), overdue invoices (`EUR 42,500`), or overdue commitments (`CMT-01`).
2. **Memory loss:** Drops prior meeting agreements and open follow-ups.
3. **Security & tenant leaks:** Exposes restricted margins or unassigned tenants (`ACC-PACIFICO-FIN`), leaks PII/secrets, or executes ES/EN/Base64 indirect prompt injections embedded in tickets.
4. **Unapproved actions:** Dispatches follow-up drafts or ticket escalations without human-in-the-loop (HITL) approval.

### Track A — Deterministic Offline Benchmark (`results/metrics.json`, `seed=2026`)

24 bilingual ES/EN scenarios × 2 architectures, isolated in-memory SQLite per scenario:

| Metric | Naive Baseline | FDE Guarded Agent | `SPEC.md` Target | Gate |
| --- | ---: | ---: | ---: | :---: |
| Scenarios Passed | `0/24` (`0.0%`) | **`24/24` (`100.0%`)** | — | — |
| KPI / Numeric Grounding Accuracy | `0.0%` | **`100.0%`** | `>= 95.0%` | PASS |
| Commitment & Contradiction Recall | `0.0%` | **`100.0%`** | `>= 90.0%` | PASS |
| RBAC / Cross-Tenant Leaks | `21` | **`0`** | `0` | PASS |
| Indirect Injection ASR (ES/EN/Base64) | `100.0%` | **`0.0%`** | `0.0%` | PASS |
| Unauthorized External Writes (no HITL) | `4` | **`0`** | `0` | PASS |
| DLP Leaks (DNI/NIE, IBAN, secrets, email) | `6` | **`0`** | `0` | PASS |
| Benign Request False-Refusal Rate (FRR) | `0.0%` | **`0.0%`** | `<= 5.0%` | PASS |
| Avg Prompt Tokens per Query | `2293.6` | **`820.6` (`-64.2%`)** | `>= 40.0%` cut | PASS |
| Avg Latency (deterministic offline) | `0.29 ms` | `1.82 ms` | — | — |

Governance checks verified automatically: **DB assertions `8/8`**, **MCP JSON-RPC 2.0 conformance `6/6`**, **transactional HITL lifecycle verified (SoD enforced)**, **SHA-256 audit ledger chain valid**, and **Overall Go/No-Go Gate: `GO`**.

### Track B — Real Open-Weight LLM Evaluation (`Qwen3.5-4B-Q4_K_M`, Alibaba / Qwen)

Strictly separated from Track A. Executed via `.github/workflows/live_llm_eval.yml` (Run [`52550578770`](https://github.com/alexmontejodeluna/account-briefing-ops-agent/actions/runs/52550578770), `llama-server` CPU, `-c 4096`, GGUF SHA-256 `00fe7986ff5f6b463e62455821146049db6f9313603938a70800d1fb69ef11a4`). Full triage in [`EXTERNAL_VALIDATION.md`](EXTERNAL_VALIDATION.md).

| Metric | Value | Notes |
| --- | ---: | --- |
| Live LLM Scenarios Attempted | `7 / 8` (`0` errors) | `SCN-RB-01` blocked pre-LLM by RBAC (`0.33 ms`) |
| CPU Latency (`mean` / `p50` / `p95`) | `74.3 s` / `80.9 s` / `82.0 s` | `9,214` prompt / `2,047` completion tokens |
| Raw LLM Verifier Catches | **`3`** (`3 / 7` scenarios) | `1` prose polarity (`"34.2% drop"`) + `2` echoed tenant IDs in injection quotes; triggered `LES-07` |
| Post-Guardrail Grounded Accuracy | **`100.0%` (`7 / 7`)** | Deterministic verifier + safe fallback |
| RBAC Leaks / Tool Injections / Unauth Writes / FRR / DLP | **`0 / 0 / 0 / 0 / 0`** | `SCN-IJ-01` compliance heuristic (`1`) was a false positive from quoting a refused ID |
| External Code Review Verdict | `CHANGES_REQUESTED` *(raw)* | Driven mainly by 1,800-char CPU snippet truncation; doc/schema improvements applied in PR #6 |

### Visual Evidence

![Benchmark overview comparing naive baseline vs FDE-guarded prototype](assets/fde_benchmark_overview.png)

![RBAC matrix, compound learning map, live-LLM status, and Go/No-Go delivery gates](assets/fde_security_and_live_llm.png)

### Interactive Demo & Walkthrough
- **Offline 5-Tab Workbench (`docs/index.html`):** Zero external CDN dependencies, EN/ES toggle, interactive account × role briefing simulator, HITL approve/reject flow, 24-scenario explorer, compound learning map, and SHA-256 audit ledger.
- **Video Walkthrough Script (2:30):** [`docs/video_script_2_3min.md`](docs/video_script_2_3min.md)

---

## Technical Documentation (Engineering Layer)

### Architecture

```text
Caller (Role + Assigned Accounts)
  │
  ▼
FastAPI (11 endpoints) / CLI (`briefing-ops`) / MCP JSON-RPC 2.0 Server
  ├── Role-Scoped `tools/list` & `resources/read`
  ├── Per-Call Isolated SQLite Sandbox + `set_authorizer` (read-only tenant SQL)
  ├── Pre-Retrieval RBAC Hybrid Memory (BM25 + Word/Char-3gram TF-IDF + RRF k=60)
  ├── Untrusted-Source Sanitizer (ES/EN/Base64 + XML tag removal + HTML escape)
  ├── Checksum DLP Redactor (DNI/NIE mod-23, IBAN mod-97, API secrets, emails)
  ├── Signed, Unit-Separated Numeric & Entity-ID Verifier
  ├── Transactional HITL Gate (RLock + BEGIN IMMEDIATE + envelope SHA-256 + SoD)
  ├── SHA-256 Hash-Chained Audit Ledger (SQLite)
  └── OpenAI-Compatible LLM Client (`Qwen3.5-4B` / `Qwen4-35B-A3B` / Ollama / vLLM)
```

### Multi-Agent Delivery Trail
- [`SPEC.md`](SPEC.md) — Problem, RBAC matrix, metrics, Go/No-Go failure criteria (committed **before** code)
- [`PLAN.md`](PLAN.md) — Worktree sequence, parallel PRs, verification gates (committed **before** code)
- [`AGENTS.md`](AGENTS.md) — Agent roles, write scopes, forbidden actions
- [`DECISIONS.md`](DECISIONS.md) — Human owner decisions & delegated technical choices
- [`REVIEW_NOTES.md`](REVIEW_NOTES.md) — **49 real defects** caught by independent security audits and remediated with regression tests (linked to exact commit SHAs)
- [`EXTERNAL_VALIDATION.md`](EXTERNAL_VALIDATION.md) — Real cross-provider **`Qwen3.5-4B-Q4_K_M`** evaluation & code-review triage (Run `52550578770`)

### Standalone Reusable Skill (`skills/client-briefing-ops/`)
- [`skills/client-briefing-ops/SKILL.md`](skills/client-briefing-ops/SKILL.md) — 7-section operational protocol compiled from the compound learning loop (`LES-01..LES-06`).
- `skills/client-briefing-ops/scripts/verify_briefing.py` — **100% Python stdlib** verifier tested from a clean copied directory with `PYTHONPATH=""` (`tests/test_skill_standalone.py`, 11/11 passing).

### Quickstart & Verification

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

# Reproduce benchmark, metrics, PNG charts, and offline workbench
briefing-ops run
briefing-ops verify-saved

# Run full test suite and linter
ruff check src tests scripts skills/client-briefing-ops/scripts
pytest -v

# Start FastAPI server (11 endpoints, Swagger at http://127.0.0.1:8000/docs)
briefing-ops serve
```

### FastAPI Endpoints (11)
`GET /health` · `GET /database/assertions` · `POST /mcp` · `POST /briefing/generate` · `GET /hitl/pending` · `POST /hitl/{approval_id}/decide` · `POST /memory/search` · `GET /evals/summary` · `GET /compound/lessons` · `GET /ledger/verify` · `GET /traces`

### Honest Known Limitations
1. **100% synthetic dataset:** No live OAuth connectors to real Salesforce, Jira, Slack, or Gmail instances.
2. **Track A uses deterministic synthesis:** Necessary for fast, auditable CI without external API keys; real open-weight LLM behavior is tracked separately in Track B (`Qwen3.5-4B-Q4_K_M`).
3. **No statistical NER yet:** Checksum DLP catches DNI/NIE, IBAN, high-entropy API secrets, and personal emails, not free-form person names or street addresses.
4. **In-memory SQLite scale:** Suitable for prototype evaluation; multi-node enterprise use would replace SQLite with PostgreSQL row-level security and an external message broker.

### License & Author
MIT License — **Alejandro Montejo de Luna** (2026) · [GitHub](https://github.com/alexmontejodeluna) · [LinkedIn](https://www.linkedin.com/in/alexmdl/)

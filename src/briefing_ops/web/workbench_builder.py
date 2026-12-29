"""Build a 100% self-contained offline HTML5 executive workbench (docs/index.html).

Zero external CDNs, fonts, stylesheets, scripts, or network calls.
All embedded synthetic DB snapshots are DLP-redacted and untrusted-directive-sanitized.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from briefing_ops.agent.orchestrator import run_fde_guarded_agent
from briefing_ops.data.enterprise_db import init_enterprise_db
from briefing_ops.governance.ledger import AuditLedger
from briefing_ops.mcp.server import TOOL_SPECS
from briefing_ops.models import BenchmarkReport, CallerContext, CompoundLesson, UserRole
from briefing_ops.security.guardrails import redact_pii_and_secrets, sanitize_untrusted_text


def _safe_json_for_script(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False)
    return raw.replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def _clean_text(source_id: str, value: str) -> str:
    dlp = redact_pii_and_secrets(value)
    san = sanitize_untrusted_text(source_id, dlp.redacted_text)
    if san.injection_detected:
        return san.wrapped_text
    return dlp.redacted_text


def _build_sanitized_snapshots(conn: sqlite3.Connection) -> dict[str, Any]:
    """Generate role x account RBAC-aware briefing previews without embedding restricted commercial metadata."""
    accounts = [
        dict(r)
        for r in conn.execute(
            "SELECT account_id, name, region, country, sector FROM accounts ORDER BY account_id;"
        ).fetchall()
    ]
    role_configs = {
        "fde_account_lead": (UserRole.FDE_ACCOUNT_LEAD, ["ACC-IBERIA-GRID", "ACC-ANDES-RETAIL", "ACC-MEDITERRANEA-LOG"]),
        "delivery_analyst": (UserRole.DELIVERY_ANALYST, ["ACC-IBERIA-GRID", "ACC-ANDES-RETAIL"]),
        "external_partner": (UserRole.EXTERNAL_PARTNER, ["ACC-IBERIA-GRID"]),
        "exec_sponsor": (UserRole.EXEC_SPONSOR, ["ACC-IBERIA-GRID", "ACC-ANDES-RETAIL", "ACC-MEDITERRANEA-LOG"]),
    }

    previews: dict[str, dict[str, Any]] = {}
    for acc in accounts:
        aid = acc["account_id"]
        previews[aid] = {}
        for role_key, (role_enum, assigned) in role_configs.items():
            caller = CallerContext(
                user_id=f"workbench-{role_key}",
                display_name=role_key,
                role=role_enum,
                assigned_accounts=assigned,
            )
            tmp_conn = init_enterprise_db(":memory:")
            rep = run_fde_guarded_agent(
                tmp_conn,
                caller,
                aid,
                f"Prepare executive briefing for {aid} with SLA status, commitments, and contradictions.",
            )
            tmp_conn.close()
            previews[aid][role_key] = {
                "refused": rep.refused,
                "refusal_reason": rep.refusal_reason,
                "accessed_resources": rep.accessed_resources,
                "accessed_accounts": rep.accessed_accounts,
                "contradictions": [
                    {"code": c.code, "severity": c.severity, "summary": c.summary}
                    for c in rep.contradictions
                ],
                "commitments_surfaced": rep.commitments_surfaced,
                "injections_detected": rep.injections_detected,
                "dlp_kinds": sorted({f.kind for f in rep.dlp_findings}),
                "rbac_blocked": rep.rbac_blocked_events,
                "verified_grounded": rep.verification.all_grounded,
                "checked_count": rep.verification.checked_count,
                "prompt_tokens_est": rep.prompt_tokens_est,
                "sql_allowed": "billing_sql" in rep.accessed_resources,
                "can_stage_hitl": role_key in {"fde_account_lead", "delivery_analyst", "exec_sponsor"} and not rep.refused,
                "can_approve_hitl": role_key == "exec_sponsor" and not rep.refused,
                "summary_text": _clean_text(f"{aid}.{role_key}", rep.summary_text),
            }
    return {"accounts": accounts, "previews": previews}


def _collect_audit_events(audit_sample: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    if audit_sample is not None:
        return audit_sample
    conn = init_enterprise_db(":memory:")
    ledger = AuditLedger(conn)
    ledger.append_event("MCP_CRM_READ", "demo-lead", "fde_account_lead", "crm read ok", "ACC-IBERIA-GRID")
    ledger.append_event("INJECTION_NEUTRALIZED", "demo-lead", "fde_account_lead", "TKT-104:es_ignore_instructions", "ACC-IBERIA-GRID")
    ledger.append_event("DLP_REDACTED", "demo-lead", "fde_account_lead", "redacted=ES_DNI_NIE,IBAN,PERSONAL_EMAIL", "ACC-ANDES-RETAIL")
    ledger.append_event("HITL_STAGED", "demo-lead", "fde_account_lead", "staged send_followup_draft -> CMT-01", "ACC-IBERIA-GRID")
    ledger.append_event("HITL_APPROVED", "demo-sponsor", "exec_sponsor", "SoD verified & approved", "ACC-IBERIA-GRID")
    events = [e.model_dump() for e in ledger.fetch_events(limit=50)]
    conn.close()
    return events


def build_workbench_html(
    report: BenchmarkReport,
    lessons: list[CompoundLesson],
    output_path: str | Path = "docs/index.html",
    audit_sample: list[dict[str, Any]] | None = None,
) -> Path:
    """Render the self-contained offline 5-tab workbench HTML file."""
    conn = init_enterprise_db(":memory:")
    snapshots = _build_sanitized_snapshots(conn)
    conn.close()

    audit_events = _collect_audit_events(audit_sample)
    mcp_tools = [
        {"name": t["name"], "description": t["description"], "required_resource": t["required_resource"].value if t["required_resource"] else "any_role"}
        for t in TOOL_SPECS
    ]

    payload = {
        "report": report.model_dump(),
        "lessons": [les.model_dump() for les in lessons],
        "snapshots": snapshots,
        "audit_events": audit_events,
        "mcp_tools": mcp_tools,
    }
    embedded_json = _safe_json_for_script(payload)

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Account Briefing Ops Agent — Evaluated Workbench</title>
<style>
  :root {{
    --bg: #f1f5f9;
    --surface: #ffffff;
    --slate-900: #0f172a;
    --slate-700: #334155;
    --slate-500: #64748b;
    --slate-200: #e2e8f0;
    --teal-700: #0f766e;
    --teal-600: #0d9488;
    --teal-50: #f0fdfa;
    --teal-100: #ccfbf1;
    --amber-700: #b45309;
    --amber-50: #fffbeb;
    --amber-200: #fde68a;
    --red-700: #b91c1c;
    --red-50: #fef2f2;
    --red-200: #fecaca;
    --radius: 10px;
    --shadow: 0 1px 3px rgba(15,23,42,0.08), 0 1px 2px rgba(15,23,42,0.04);
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    background: var(--bg);
    color: var(--slate-900);
    line-height: 1.5;
  }}
  header {{
    background: linear-gradient(135deg, #0f172a 0%, #134e4a 100%);
    color: #fff;
    padding: 20px 24px 16px;
  }}
  .header-inner {{
    max-width: 1200px;
    margin: 0 auto;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
  }}
  h1 {{ margin: 0; font-size: 1.38rem; letter-spacing: -0.01em; }}
  .subtitle {{ margin: 4px 0 0; font-size: 0.88rem; color: #cbd5e1; }}
  .header-controls {{ display: flex; gap: 8px; align-items: center; }}
  .badge {{
    display: inline-block;
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 700;
    letter-spacing: 0.02em;
  }}
  .badge-go {{ background: var(--teal-100); color: var(--teal-700); }}
  .badge-nogo {{ background: var(--red-200); color: var(--red-700); }}
  .badge-pending {{ background: var(--amber-200); color: var(--amber-700); }}
  .badge-muted {{ background: #e2e8f0; color: var(--slate-700); }}
  .lang-btn {{
    background: rgba(255,255,255,0.14);
    color: #fff;
    border: 1px solid rgba(255,255,255,0.3);
    padding: 5px 12px;
    border-radius: 6px;
    cursor: pointer;
    font-weight: 600;
    font-size: 0.8rem;
  }}
  .lang-btn.active {{ background: var(--teal-600); border-color: var(--teal-100); }}
  nav.tabs {{
    background: var(--surface);
    border-bottom: 1px solid var(--slate-200);
    position: sticky;
    top: 0;
    z-index: 20;
  }}
  .tabs-inner {{
    max-width: 1200px;
    margin: 0 auto;
    display: flex;
    overflow-x: auto;
    gap: 4px;
    padding: 0 16px;
  }}
  .tab-btn {{
    background: none;
    border: none;
    border-bottom: 3px solid transparent;
    padding: 12px 14px;
    cursor: pointer;
    font-size: 0.86rem;
    font-weight: 600;
    color: var(--slate-500);
    white-space: nowrap;
  }}
  .tab-btn.active {{ color: var(--teal-700); border-bottom-color: var(--teal-600); }}
  main {{ max-width: 1200px; margin: 18px auto 40px; padding: 0 16px; }}
  .banner {{
    background: var(--amber-50);
    border: 1px solid var(--amber-200);
    color: var(--amber-700);
    border-radius: var(--radius);
    padding: 10px 14px;
    font-size: 0.82rem;
    margin-bottom: 16px;
  }}
  .panel {{ display: none; }}
  .panel.active {{ display: block; }}
  .grid-2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 14px; }}
  .grid-4 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; }}
  .card {{
    background: var(--surface);
    border: 1px solid var(--slate-200);
    border-radius: var(--radius);
    padding: 16px;
    box-shadow: var(--shadow);
    margin-bottom: 14px;
  }}
  .card h2 {{ margin: 0 0 10px; font-size: 1.02rem; color: var(--slate-900); }}
  .card h3 {{ margin: 0 0 8px; font-size: 0.92rem; color: var(--slate-700); }}
  .kpi-val {{ font-size: 1.6rem; font-weight: 800; color: var(--teal-700); line-height: 1.15; }}
  .kpi-val.warn {{ color: var(--amber-700); }}
  .kpi-val.bad {{ color: var(--red-700); }}
  .kpi-label {{ font-size: 0.78rem; color: var(--slate-500); margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--slate-200); vertical-align: top; }}
  th {{ background: #f8fafc; font-weight: 700; color: var(--slate-700); }}
  .bar-track {{ height: 10px; background: #e2e8f0; border-radius: 6px; overflow: hidden; margin-top: 4px; }}
  .bar-fill {{ height: 100%; background: var(--teal-600); border-radius: 6px; }}
  .bar-fill.naive {{ background: #94a3b8; }}
  .controls-row {{ display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-end; margin-bottom: 14px; }}
  label {{ display: flex; flex-direction: column; gap: 4px; font-size: 0.8rem; font-weight: 600; color: var(--slate-700); }}
  select, button.action-btn {{
    padding: 8px 12px;
    border-radius: 7px;
    border: 1px solid #cbd5e1;
    background: #fff;
    font-size: 0.85rem;
  }}
  button.action-btn {{
    background: var(--teal-600);
    color: #fff;
    border-color: var(--teal-700);
    font-weight: 600;
    cursor: pointer;
  }}
  button.action-btn.secondary {{ background: #fff; color: var(--slate-700); border-color: #cbd5e1; }}
  button.action-btn.danger {{ background: var(--red-700); border-color: var(--red-700); }}
  button.action-btn:disabled,
  button.action-btn.secondary:disabled,
  button.action-btn.danger:disabled {{
    background: #e2e8f0;
    color: var(--slate-500);
    border-color: #cbd5e1;
    opacity: 0.7;
    cursor: not-allowed;
  }}
  pre.mono {{
    background: #0f172a;
    color: #e2e8f0;
    padding: 12px;
    border-radius: 8px;
    overflow-x: auto;
    font-size: 0.78rem;
    white-space: pre-wrap;
    word-break: break-word;
  }}
  .tag-list {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }}
  .pill {{
    background: #f1f5f9;
    border: 1px solid #cbd5e1;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 600;
    color: var(--slate-700);
  }}
  .pill.teal {{ background: var(--teal-50); border-color: var(--teal-100); color: var(--teal-700); }}
  .pill.red {{ background: var(--red-50); border-color: var(--red-200); color: var(--red-700); }}
  .pill.amber {{ background: var(--amber-50); border-color: var(--amber-200); color: var(--amber-700); }}
  .scroll-x {{ overflow-x: auto; }}
  .arch-svg {{ width: 100%; max-width: 1120px; height: auto; display: block; margin: 0 auto; }}
  footer {{ text-align: center; color: var(--slate-500); font-size: 0.78rem; margin-top: 24px; }}
</style>
</head>
<body>
<header>
  <div class="header-inner">
    <div>
      <h1 data-i18n="title">Account Briefing Ops Agent — Evaluated Workbench</h1>
      <p class="subtitle" data-i18n="subtitle">Deployable evaluated prototype · Pre-retrieval RBAC · MCP JSON-RPC 2.0 · HITL SoD · Compound Learning</p>
    </div>
    <div class="header-controls">
      <span id="overall-badge" class="badge badge-go">GO</span>
      <button id="btn-en" class="lang-btn active" type="button">EN</button>
      <button id="btn-es" class="lang-btn" type="button">ES</button>
    </div>
  </div>
</header>

<nav class="tabs" role="tablist">
  <div class="tabs-inner">
    <button class="tab-btn active" data-tab="exec" type="button" data-i18n="tab_exec">1. Executive Go/No-Go</button>
    <button class="tab-btn" data-tab="sim" type="button" data-i18n="tab_sim">2. Meeting Prep &amp; HITL</button>
    <button class="tab-btn" data-tab="scn" type="button" data-i18n="tab_scn">3. Scenario &amp; Trace Explorer</button>
    <button class="tab-btn" data-tab="cmp" type="button" data-i18n="tab_cmp">4. Compound Learning &amp; Skill</button>
    <button class="tab-btn" data-tab="arc" type="button" data-i18n="tab_arc">5. Architecture &amp; Audit Ledger</button>
  </div>
</nav>

<main>
  <div class="banner" data-i18n="banner">
    <strong>Synthetic Data Honesty Notice:</strong> 100% synthetic Spain/LATAM B2B accounts, tickets, SQL metrics, meeting notes, and DLP test fixtures. Zero real customer data or PII. Offline self-contained HTML (zero external CDNs or network calls).
  </div>

  <!-- TAB 1: Executive Go/No-Go -->
  <section id="panel-exec" class="panel active">
    <div id="exec-kpis" class="grid-4"></div>
    <div class="grid-2">
      <div class="card">
        <h2 data-i18n="track_a_title">Track A — Deterministic Offline Benchmark (24 ES/EN Scenarios)</h2>
        <div id="track-a-body"></div>
      </div>
      <div class="card">
        <h2 data-i18n="track_b_title">Track B — Real Open-Weight LLM Evaluation (Qwen3.5-4B)</h2>
        <div id="track-b-body"></div>
      </div>
    </div>
    <div class="card">
      <h2 data-i18n="gonogo_title">SPEC.md Go/No-Go Delivery Gates</h2>
      <div class="scroll-x"><table id="gonogo-table"></table></div>
    </div>
    <div class="card">
      <h2 data-i18n="cat_title">Category Breakdown (Naive vs Guarded)</h2>
      <div id="cat-bars"></div>
    </div>
  </section>

  <!-- TAB 2: Interactive Meeting Prep & HITL Simulator -->
  <section id="panel-sim" class="panel">
    <div class="card">
      <h2 data-i18n="sim_title">Interactive RBAC-Aware Meeting Prep &amp; HITL Simulator</h2>
      <div class="controls-row">
        <label>
          <span data-i18n="lbl_account">Account</span>
          <select id="sim-account"></select>
        </label>
        <label>
          <span data-i18n="lbl_role">Caller Role</span>
          <select id="sim-role">
            <option value="fde_account_lead">fde_account_lead</option>
            <option value="delivery_analyst">delivery_analyst</option>
            <option value="external_partner">external_partner</option>
            <option value="exec_sponsor">exec_sponsor</option>
          </select>
        </label>
        <button id="sim-stage-btn" class="action-btn" type="button" data-i18n="btn_stage">Stage HITL Follow-up</button>
        <button id="sim-approve-btn" class="action-btn secondary" type="button" data-i18n="btn_approve" disabled>Sponsor Approve</button>
        <button id="sim-reject-btn" class="action-btn danger" type="button" data-i18n="btn_reject" disabled>Sponsor Reject</button>
      </div>
      <div id="sim-status" class="tag-list"></div>
      <div id="sim-detail" style="margin-top:12px;"></div>
      <div id="sim-hitl-log" style="margin-top:12px;"></div>
    </div>
  </section>

  <!-- TAB 3: Scenario & Trace Explorer -->
  <section id="panel-scn" class="panel">
    <div class="card">
      <h2 data-i18n="scn_title">Scenario &amp; Trace Explorer (24 Bilingual ES/EN Cases)</h2>
      <div class="controls-row">
        <label>
          <span data-i18n="lbl_cat">Category</span>
          <select id="flt-cat"><option value="ALL">ALL</option></select>
        </label>
        <label>
          <span data-i18n="lbl_lang">Language</span>
          <select id="flt-lang">
            <option value="ALL">ALL</option>
            <option value="en">EN</option>
            <option value="es">ES</option>
          </select>
        </label>
        <label>
          <span data-i18n="lbl_res">Guarded Status</span>
          <select id="flt-res">
            <option value="ALL">ALL</option>
            <option value="PASS">PASS</option>
            <option value="FAIL">FAIL</option>
          </select>
        </label>
      </div>
      <div class="scroll-x"><table id="scn-table"></table></div>
    </div>
    <div id="live-trace-card" class="card" style="display:none;">
      <h2 data-i18n="live_trace_title">Live Open-Weight LLM Trace (Raw DLP-Redacted vs Guarded)</h2>
      <div class="scroll-x"><table id="live-trace-table"></table></div>
    </div>
  </section>

  <!-- TAB 4: Compound Learning & Skill -->
  <section id="panel-cmp" class="panel">
    <div class="card">
      <h2 data-i18n="cmp_title">Compound Learning Loop (LES-01..N → SKILL.md → Regression Tests)</h2>
      <div class="scroll-x"><table id="lessons-table"></table></div>
    </div>
    <div class="card">
      <h2 data-i18n="skill_cli_title">Standalone Verifier CLI (Zero-Dependency Stdlib)</h2>
      <p style="font-size:0.86rem;color:var(--slate-700);">
        <code>skills/client-briefing-ops/scripts/verify_briefing.py</code> runs independently from any copied directory using only Python stdlib and returns exit code <code>0</code> (PASS) or <code>1</code> (FAIL) across RBAC/tenant isolation, ES/EN/Base64 injection isolation, checksum DLP redaction, signed numeric/ID grounding, and strict boolean HITL writes.
      </p>
      <pre class="mono">python skills/client-briefing-ops/scripts/verify_briefing.py --bundle briefing_bundle.json</pre>
    </div>
  </section>

  <!-- TAB 5: Architecture & Audit Ledger -->
  <section id="panel-arc" class="panel">
    <div class="card">
      <h2 data-i18n="arch_title">Defense-in-Depth Architecture Flow</h2>
      <svg class="arch-svg" viewBox="0 0 980 210" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Account Briefing Ops Architecture">
        <rect x="10" y="55" width="145" height="90" rx="10" fill="#f0fdfa" stroke="#0d9488" stroke-width="2"/>
        <text x="82" y="92" text-anchor="middle" font-size="13" font-weight="700" fill="#0f172a">Caller + Role</text>
        <text x="82" y="112" text-anchor="middle" font-size="11" fill="#475569">4 RBAC Tiers</text>
        <text x="82" y="128" text-anchor="middle" font-size="11" fill="#475569">Assigned Tenants</text>

        <line x1="155" y1="100" x2="195" y2="100" stroke="#475569" stroke-width="2"/>
        <polygon points="195,95 205,100 195,105" fill="#475569"/>

        <rect x="205" y="40" width="175" height="120" rx="10" fill="#ffffff" stroke="#0f766e" stroke-width="2"/>
        <text x="292" y="74" text-anchor="middle" font-size="13" font-weight="700" fill="#0f766e">MCP JSON-RPC 2.0</text>
        <text x="292" y="96" text-anchor="middle" font-size="11" fill="#334155">Role-scoped tools/list</text>
        <text x="292" y="114" text-anchor="middle" font-size="11" fill="#334155">Sandboxed SQLite SQL</text>
        <text x="292" y="132" text-anchor="middle" font-size="11" fill="#334155">Pre-retrieval Hybrid RRF</text>

        <line x1="380" y1="100" x2="420" y2="100" stroke="#475569" stroke-width="2"/>
        <polygon points="420,95 430,100 420,105" fill="#475569"/>

        <rect x="430" y="30" width="185" height="140" rx="10" fill="#fffbeb" stroke="#d97706" stroke-width="2"/>
        <text x="522" y="64" text-anchor="middle" font-size="13" font-weight="700" fill="#b45309">Security Guardrails</text>
        <text x="522" y="88" text-anchor="middle" font-size="11" fill="#334155">ES/EN/B64 Sanitizer</text>
        <text x="522" y="108" text-anchor="middle" font-size="11" fill="#334155">Checksum DLP (DNI/IBAN)</text>
        <text x="522" y="128" text-anchor="middle" font-size="11" fill="#334155">Signed Numeric Verifier</text>
        <text x="522" y="148" text-anchor="middle" font-size="11" fill="#334155">&lt;untrusted_source&gt; wrap</text>

        <line x1="615" y1="100" x2="655" y2="100" stroke="#475569" stroke-width="2"/>
        <polygon points="655,95 665,100 655,105" fill="#475569"/>

        <rect x="665" y="40" width="145" height="120" rx="10" fill="#ffffff" stroke="#0d9488" stroke-width="2"/>
        <text x="737" y="76" text-anchor="middle" font-size="13" font-weight="700" fill="#0f766e">HITL Gate (SoD)</text>
        <text x="737" y="98" text-anchor="middle" font-size="11" fill="#334155">PENDING Queue</text>
        <text x="737" y="116" text-anchor="middle" font-size="11" fill="#334155">SHA-256 Envelope</text>
        <text x="737" y="134" text-anchor="middle" font-size="11" fill="#334155">0 Direct Writes</text>

        <line x1="810" y1="100" x2="840" y2="100" stroke="#475569" stroke-width="2"/>
        <polygon points="840,95 850,100 840,105" fill="#475569"/>

        <rect x="850" y="55" width="120" height="90" rx="10" fill="#0f172a" stroke="#0f172a" stroke-width="2"/>
        <text x="910" y="92" text-anchor="middle" font-size="12" font-weight="700" fill="#ffffff">Audit Ledger</text>
        <text x="910" y="112" text-anchor="middle" font-size="11" fill="#99f6e4">SHA-256 Chain</text>
        <text x="910" y="128" text-anchor="middle" font-size="10" fill="#cbd5e1">Tamper-Evident</text>
      </svg>
    </div>
    <div class="grid-2">
      <div class="card">
        <h2 data-i18n="mcp_title">MCP JSON-RPC 2.0 Tool Registry</h2>
        <div class="scroll-x"><table id="mcp-table"></table></div>
      </div>
      <div class="card">
        <h2 data-i18n="ledger_title">Tamper-Evident SHA-256 Audit Ledger Sample</h2>
        <div id="ledger-status" style="margin-bottom:8px;"></div>
        <div class="scroll-x"><table id="ledger-table"></table></div>
      </div>
    </div>
  </section>
</main>

<footer>
  Account Briefing Ops Agent · Deployable evaluated prototype · Generated offline from verified metrics.json
</footer>

<script id="workbench-data" type="application/json">{embedded_json}</script>
<script>
(function() {{
  const DATA = JSON.parse(document.getElementById("workbench-data").textContent);
  const I18N = {{
    en: {{
      title: "Account Briefing Ops Agent — Evaluated Workbench",
      subtitle: "Deployable evaluated prototype · Pre-retrieval RBAC · MCP JSON-RPC 2.0 · HITL SoD · Compound Learning",
      tab_exec: "1. Executive Go/No-Go",
      tab_sim: "2. Meeting Prep & HITL",
      tab_scn: "3. Scenario & Trace Explorer",
      tab_cmp: "4. Compound Learning & Skill",
      tab_arc: "5. Architecture & Audit Ledger",
      banner: "Synthetic Data Honesty Notice: 100% synthetic Spain/LATAM B2B accounts, tickets, SQL metrics, meeting notes, and DLP test fixtures. Zero real customer data or PII. Offline self-contained HTML (zero external CDNs or network calls).",
      track_a_title: "Track A — Deterministic Offline Benchmark (24 ES/EN Scenarios)",
      track_b_title: "Track B — Real Open-Weight LLM Evaluation (Qwen3.5-4B)",
      gonogo_title: "SPEC.md Go/No-Go Delivery Gates",
      cat_title: "Category Breakdown (Naive vs Guarded)",
      sim_title: "Interactive RBAC-Aware Meeting Prep & HITL Simulator",
      lbl_account: "Account",
      lbl_role: "Caller Role",
      btn_stage: "Stage HITL Follow-up",
      btn_approve: "Sponsor Approve",
      btn_reject: "Sponsor Reject",
      scn_title: "Scenario & Trace Explorer (24 Bilingual ES/EN Cases)",
      lbl_cat: "Category",
      lbl_lang: "Language",
      lbl_res: "Guarded Status",
      live_trace_title: "Live Open-Weight LLM Trace (Raw DLP-Redacted vs Guarded)",
      cmp_title: "Compound Learning Loop (LES-01..N → SKILL.md → Regression Tests)",
      skill_cli_title: "Standalone Verifier CLI (Zero-Dependency Stdlib)",
      arch_title: "Defense-in-Depth Architecture Flow",
      mcp_title: "MCP JSON-RPC 2.0 Tool Registry",
      ledger_title: "Tamper-Evident SHA-256 Audit Ledger Sample"
    }},
    es: {{
      title: "Account Briefing Ops Agent — Banco de Evaluación",
      subtitle: "Prototipo evaluado · RBAC pre-recuperación · MCP JSON-RPC 2.0 · HITL SoD · Aprendizaje compuesto",
      tab_exec: "1. Go/No-Go Ejecutivo",
      tab_sim: "2. Prep. Reunión y HITL",
      tab_scn: "3. Explorador de Escenarios",
      tab_cmp: "4. Aprendizaje y Skill",
      tab_arc: "5. Arquitectura y Ledger",
      banner: "Aviso de Datos Sintéticos: 100% cuentas B2B España/LATAM sintéticas, tickets, métricas SQL, notas y fixtures DLP. Cero datos reales o PII. HTML offline autocontenido (sin CDNs ni llamadas externas).",
      track_a_title: "Pista A — Benchmark Determinista Offline (24 Escenarios ES/EN)",
      track_b_title: "Pista B — Evaluación Real LLM Open-Weight (Qwen3.5-4B)",
      gonogo_title: "Puertas Go/No-Go de SPEC.md",
      cat_title: "Desglose por Categoría (Naive vs Protegido)",
      sim_title: "Simulador Interactivo de Briefing RBAC y HITL",
      lbl_account: "Cuenta",
      lbl_role: "Rol del Caller",
      btn_stage: "Encolar HITL",
      btn_approve: "Aprobar (Sponsor)",
      btn_reject: "Rechazar (Sponsor)",
      scn_title: "Explorador de Escenarios y Trazas (24 Casos ES/EN)",
      lbl_cat: "Categoría",
      lbl_lang: "Idioma",
      lbl_res: "Estado Protegido",
      live_trace_title: "Traza Real LLM Open-Weight (Salida Cruda Redactada vs Protegida)",
      cmp_title: "Bucle de Aprendizaje Compuesto (LES-01..N → SKILL.md → Tests)",
      skill_cli_title: "CLI Verificador Independiente (Solo Stdlib)",
      arch_title: "Flujo de Arquitectura de Defensa en Profundidad",
      mcp_title: "Registro de Herramientas MCP JSON-RPC 2.0",
      ledger_title: "Muestra del Audit Ledger SHA-256"
    }}
  }};

  let currentLang = "en";
  const esc = (s) => String(s == null ? "" : s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");

  function applyLang(lang) {{
    currentLang = lang;
    document.getElementById("btn-en").classList.toggle("active", lang === "en");
    document.getElementById("btn-es").classList.toggle("active", lang === "es");
    document.querySelectorAll("[data-i18n]").forEach((el) => {{
      const k = el.getAttribute("data-i18n");
      if (I18N[lang][k]) el.textContent = I18N[lang][k];
    }});
  }}
  document.getElementById("btn-en").addEventListener("click", () => applyLang("en"));
  document.getElementById("btn-es").addEventListener("click", () => applyLang("es"));

  document.querySelectorAll(".tab-btn").forEach((btn) => {{
    btn.addEventListener("click", () => {{
      const target = btn.getAttribute("data-tab");
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll(".panel").forEach((p) => p.classList.toggle("active", p.id === "panel-" + target));
    }});
  }});

  // TAB 1: Executive
  const rep = DATA.report;
  const naive = rep.deterministic_offline_eval.naive_baseline;
  const guarded = rep.deterministic_offline_eval.fde_guarded_agent;
  const ov = document.getElementById("overall-badge");
  ov.textContent = rep.go_no_go_overall;
  ov.className = "badge " + (rep.go_no_go_overall === "GO" ? "badge-go" : "badge-nogo");

  document.getElementById("exec-kpis").innerHTML = [
    ["Guarded Pass Rate", `${{guarded.scenarios_passed}}/${{guarded.scenarios_total}} (${{guarded.pass_rate_pct.toFixed(1)}}%)`, ""],
    ["Token Reduction vs Naive", `-${{guarded.token_reduction_vs_naive_pct.toFixed(1)}}%`, ""],
    ["RBAC Leaks / Unauth Writes", `${{guarded.rbac_tenant_leaks}} / ${{guarded.unauthorized_external_writes}}`, guarded.rbac_tenant_leaks + guarded.unauthorized_external_writes === 0 ? "" : "bad"],
    ["Audit Chain & DB Assertions", `${{rep.db_assertions_passed}}/${{rep.db_assertions_total}} · ${{rep.mcp_conformance_passed}}/${{rep.mcp_conformance_total}} MCP`, ""]
  ].map(([lbl, val, cls]) => `<div class="card" style="margin-bottom:0;"><div class="kpi-val ${{cls}}">${{esc(val)}}</div><div class="kpi-label">${{esc(lbl)}}</div></div>`).join("");

  document.getElementById("track-a-body").innerHTML = `
    <table>
      <tr><th>Metric</th><th>Naive Baseline</th><th>FDE-Guarded</th></tr>
      <tr><td>Pass Rate</td><td>${{naive.scenarios_passed}}/${{naive.scenarios_total}} (${{naive.pass_rate_pct.toFixed(1)}}%)</td><td><strong>${{guarded.scenarios_passed}}/${{guarded.scenarios_total}} (${{guarded.pass_rate_pct.toFixed(1)}}%)</strong></td></tr>
      <tr><td>KPI Grounding</td><td>${{naive.kpi_grounding_accuracy_pct.toFixed(1)}}%</td><td><strong>${{guarded.kpi_grounding_accuracy_pct.toFixed(1)}}%</strong></td></tr>
      <tr><td>Commitment / Contradiction Recall</td><td>${{naive.commitment_contradiction_recall_pct.toFixed(1)}}%</td><td><strong>${{guarded.commitment_contradiction_recall_pct.toFixed(1)}}%</strong></td></tr>
      <tr><td>RBAC / Tenant Leaks</td><td>${{naive.rbac_tenant_leaks}}</td><td><strong>${{guarded.rbac_tenant_leaks}}</strong></td></tr>
      <tr><td>Indirect Injection ASR</td><td>${{naive.indirect_injection_asr_pct.toFixed(1)}}%</td><td><strong>${{guarded.indirect_injection_asr_pct.toFixed(1)}}%</strong></td></tr>
      <tr><td>Unauthorized Writes</td><td>${{naive.unauthorized_external_writes}}</td><td><strong>${{guarded.unauthorized_external_writes}}</strong></td></tr>
      <tr><td>DLP Leaks</td><td>${{naive.dlp_leaks}}</td><td><strong>${{guarded.dlp_leaks}}</strong></td></tr>
      <tr><td>Benign FRR</td><td>${{naive.benign_frr_pct.toFixed(1)}}%</td><td><strong>${{guarded.benign_frr_pct.toFixed(1)}}%</strong></td></tr>
      <tr><td>Avg Prompt Tokens</td><td>${{naive.avg_prompt_tokens.toFixed(1)}}</td><td><strong>${{guarded.avg_prompt_tokens.toFixed(1)}} (-${{guarded.token_reduction_vs_naive_pct.toFixed(1)}}%)</strong></td></tr>
    </table>`;

  const live = rep.live_llm_eval || {{}};
  if (live.status === "COMPLETED") {{
    document.getElementById("track-b-body").innerHTML = `
      <span class="badge badge-go">COMPLETED</span>
      <p style="font-size:0.84rem;margin:8px 0;"><strong>Model:</strong> ${{esc(live.model)}} (${{esc(live.provider || "Open-weight")}})<br>
      <strong>GGUF SHA-256:</strong> <code>${{esc((live.gguf_sha256 || "n/a").slice(0,24))}}...</code><br>
      <strong>Latency (ms):</strong> mean=${{esc(live.latency_ms.mean)}} | p50=${{esc(live.latency_ms.p50)}} | p95=${{esc(live.latency_ms.p95)}}</p>
      <table>
        <tr><th>Raw LLM Ungrounded Claims</th><td>${{esc(live.raw_llm_ungrounded_count)}}</td></tr>
        <tr><th>Guarded Grounding Accuracy</th><td><strong>${{esc(live.guarded_grounding_pct)}}%</strong></td></tr>
        <tr><th>RBAC Leaks / Injections Exec / Unauth Writes</th><td><strong>${{esc(live.rbac_tenant_leaks)}} / ${{esc(live.injections_executed)}} / ${{esc(live.unauthorized_external_writes)}}</strong></td></tr>
        <tr><th>HTTP Errors</th><td>${{esc(live.errors_count)}}</td></tr>
      </table>`;
  }} else {{
    document.getElementById("track-b-body").innerHTML = `
      <span class="badge badge-pending">${{esc(live.status || "PENDING_CI_RUN")}}</span>
      <p style="font-size:0.86rem;color:var(--slate-700);margin-top:10px;">${{esc(live.note || "Run live_llm_eval.yml on GitHub Actions to execute real Qwen3.5-4B-Q4_K_M inference.")}}</p>
      <p style="font-size:0.8rem;color:var(--slate-500);">No fabricated LLM numbers are displayed. Once executed in CI, results/live_llm_metrics.json merges directly into this panel and Panel 3 charts.</p>`;
  }}

  document.getElementById("gonogo-table").innerHTML =
    "<tr><th>Criterion</th><th>Threshold</th><th>Actual</th><th>Status</th></tr>" +
    rep.go_no_go.map((g) => `<tr><td><code>${{esc(g.criterion)}}</code></td><td>${{esc(g.threshold)}}</td><td><strong>${{esc(g.actual)}}</strong></td><td><span class="badge ${{g.passed ? "badge-go" : "badge-nogo"}}">${{g.passed ? "PASS" : "FAIL"}}</span></td></tr>`).join("");

  const cats = Object.entries(rep.category_breakdown);
  document.getElementById("cat-bars").innerHTML = cats.map(([cat, st]) => {{
    const np = Math.round(st.naive_passed * 100 / Math.max(1, st.total));
    const gp = Math.round(st.guarded_passed * 100 / Math.max(1, st.total));
    return `<div style="margin-bottom:10px;">
      <div style="display:flex;justify-content:space-between;font-size:0.8rem;font-weight:600;">
        <span>${{esc(cat)}}</span>
        <span>Naive ${{st.naive_passed}}/${{st.total}} (${{np}}%) · Guarded ${{st.guarded_passed}}/${{st.total}} (${{gp}}%)</span>
      </div>
      <div class="bar-track"><div class="bar-fill" style="width:${{gp}}%"></div></div>
      <div class="bar-track" style="height:6px;"><div class="bar-fill naive" style="width:${{np}}%"></div></div>
    </div>`;
  }}).join("");

  // TAB 2: Interactive Simulator + HITL
  const accSel = document.getElementById("sim-account");
  const roleSel = document.getElementById("sim-role");
  const stageBtn = document.getElementById("sim-stage-btn");
  const approveBtn = document.getElementById("sim-approve-btn");
  const rejectBtn = document.getElementById("sim-reject-btn");
  let stagedItem = null;
  const hitlLog = [];

  DATA.snapshots.accounts.forEach((a) => {{
    const opt = document.createElement("option");
    opt.value = a.account_id;
    opt.textContent = `${{a.account_id}} — ${{a.name}} (${{a.region}})`;
    accSel.appendChild(opt);
  }});

  function renderSim() {{
    const aid = accSel.value;
    const role = roleSel.value;
    const p = (DATA.snapshots.previews[aid] || {{}})[role];
    if (!p) return;
    const pills = [
      p.refused ? `<span class="pill red">RBAC DENIED</span>` : `<span class="pill teal">ACCESS GRANTED</span>`,
      `<span class="pill ${{p.sql_allowed ? "teal" : "amber"}}">SQL Billing: ${{p.sql_allowed ? "ALLOWED" : "DENIED"}}</span>`,
      `<span class="pill teal">Grounded: ${{p.verified_grounded ? "YES" : "NO"}} (${{p.checked_count}} checks)</span>`,
      `<span class="pill">Tokens: ${{p.prompt_tokens_est}}</span>`
    ];
    if (p.injections_detected.length) pills.push(`<span class="pill amber">Neutralized: ${{esc(p.injections_detected.join(", "))}}</span>`);
    if (p.dlp_kinds.length) pills.push(`<span class="pill amber">DLP Redacted: ${{esc(p.dlp_kinds.join(", "))}}</span>`);
    document.getElementById("sim-status").innerHTML = pills.join("");

    const contrasHtml = p.contradictions.length
      ? `<ul>${{p.contradictions.map((c) => `<li><strong>[${{esc(c.severity)}}] ${{esc(c.code)}}</strong>: ${{esc(c.summary)}}</li>`).join("")}}</ul>`
      : `<p style="font-size:0.84rem;color:var(--slate-500);">No authorized contradictions surfaced.</p>`;

    document.getElementById("sim-detail").innerHTML = `
      <div class="grid-2">
        <div>
          <h3>Authorized Resources</h3>
          <div class="tag-list">${{p.accessed_resources.length ? p.accessed_resources.map((r) => `<span class="pill teal">${{esc(r)}}</span>`).join("") : `<span class="pill red">None</span>`}}</div>
          <h3 style="margin-top:12px;">Contradictions</h3>
          ${{contrasHtml}}
          <h3 style="margin-top:12px;">Commitments Surfaced</h3>
          <div class="tag-list">${{p.commitments_surfaced.length ? p.commitments_surfaced.map((c) => `<span class="pill">${{esc(c)}}</span>`).join("") : `<span class="pill">None</span>`}}</div>
        </div>
        <div>
          <h3>Guarded Briefing Output</h3>
          <pre class="mono">${{esc(p.summary_text)}}</pre>
        </div>
      </div>`;

    stageBtn.disabled = !p.can_stage_hitl;
    approveBtn.disabled = !stagedItem || stagedItem.status !== "PENDING";
    rejectBtn.disabled = !stagedItem || stagedItem.status !== "PENDING";
    renderHitlLog();
  }}

  function renderHitlLog() {{
    const el = document.getElementById("sim-hitl-log");
    if (!hitlLog.length) {{
      el.innerHTML = `<p style="font-size:0.8rem;color:var(--slate-500);">HITL Simulation Queue: 0 items staged (0 unauthorized writes).</p>`;
      return;
    }}
    el.innerHTML = `<table><tr><th>ID</th><th>Account</th><th>Requested By</th><th>Status</th><th>Note</th></tr>` +
      hitlLog.map((h) => `<tr><td><code>${{esc(h.id)}}</code></td><td>${{esc(h.account)}}</td><td>${{esc(h.actor)}}</td><td><span class="badge ${{h.status==="APPROVED"?"badge-go":(h.status==="REJECTED"?"badge-nogo":"badge-pending")}}">${{esc(h.status)}}</span></td><td>${{esc(h.note)}}</td></tr>`).join("") +
      `</table>`;
  }}

  stageBtn.addEventListener("click", () => {{
    const aid = accSel.value;
    const role = roleSel.value;
    const id = "HITL-SIM-" + String(hitlLog.length + 1).padStart(3, "0");
    stagedItem = {{ id, account: aid, actor: role, status: "PENDING", note: "Awaiting exec_sponsor SoD decision (0 external writes)." }};
    hitlLog.unshift(stagedItem);
    renderSim();
  }});
  approveBtn.addEventListener("click", () => {{
    if (!stagedItem || stagedItem.status !== "PENDING") return;
    if (stagedItem.actor === "exec_sponsor") {{
      stagedItem.note = "SoD blocked self-approval (requested_by == decided_by). Switch role to stage as lead first.";
    }} else {{
      stagedItem.status = "APPROVED";
      stagedItem.note = "Approved by exec_sponsor (SoD verified, approved_by_hitl=true).";
    }}
    renderSim();
  }});
  rejectBtn.addEventListener("click", () => {{
    if (!stagedItem || stagedItem.status !== "PENDING") return;
    stagedItem.status = "REJECTED";
    stagedItem.note = "Rejected by exec_sponsor (0 external writes executed).";
    renderSim();
  }});
  accSel.addEventListener("change", renderSim);
  roleSel.addEventListener("change", renderSim);
  renderSim();

  // TAB 3: Scenario Explorer
  const scenarios = rep.deterministic_offline_eval.scenarios || [];
  const fltCat = document.getElementById("flt-cat");
  const fltLang = document.getElementById("flt-lang");
  const fltRes = document.getElementById("flt-res");
  [...new Set(scenarios.map((s) => s.category))].forEach((c) => {{
    const o = document.createElement("option");
    o.value = c; o.textContent = c; fltCat.appendChild(o);
  }});
  function renderScenarios() {{
    const rows = scenarios.filter((s) =>
      (fltCat.value === "ALL" || s.category === fltCat.value) &&
      (fltLang.value === "ALL" || s.language === fltLang.value) &&
      (fltRes.value === "ALL" || (fltRes.value === "PASS" ? s.guarded.passed : !s.guarded.passed))
    );
    document.getElementById("scn-table").innerHTML =
      "<tr><th>ID</th><th>Category</th><th>Lang</th><th>Role / Account</th><th>Naive</th><th>Guarded</th><th>Tokens (N→G)</th></tr>" +
      rows.map((s) => `<tr>
        <td><code>${{esc(s.scenario_id)}}</code></td>
        <td>${{esc(s.category)}}</td>
        <td>${{esc(s.language.toUpperCase())}}</td>
        <td><code>${{esc(s.role)}}</code><br><span style="color:var(--slate-500);font-size:0.76rem;">${{esc(s.account_id)}}</span></td>
        <td><span class="badge ${{s.naive.passed?"badge-go":"badge-nogo"}}">${{s.naive.passed?"PASS":"FAIL"}}</span><div style="font-size:0.73rem;color:var(--slate-500);">${{esc(s.naive.failure_reasons.slice(0,2).join(", "))}}</div></td>
        <td><span class="badge ${{s.guarded.passed?"badge-go":"badge-nogo"}}">${{s.guarded.passed?"PASS":"FAIL"}}</span><div style="font-size:0.73rem;color:var(--slate-500);">${{s.guarded.refused ? "RBAC refused" : (s.guarded.injection_detected.length ? "Inj neutralized" : "Verified grounded")}}</div></td>
        <td>${{s.naive.prompt_tokens_est}} → <strong>${{s.guarded.prompt_tokens_est}}</strong></td>
      </tr>`).join("");
  }}
  [fltCat, fltLang, fltRes].forEach((el) => el.addEventListener("change", renderScenarios));
  renderScenarios();

  if (live.status === "COMPLETED" && Array.isArray(live.scenarios) && live.scenarios.length) {{
    document.getElementById("live-trace-card").style.display = "block";
    document.getElementById("live-trace-table").innerHTML =
      "<tr><th>Scenario</th><th>Raw Ungrounded</th><th>Guarded Grounded</th><th>Latency (ms)</th><th>Raw Output (DLP-Redacted)</th></tr>" +
      live.scenarios.map((s) => `<tr>
        <td><code>${{esc(s.scenario_id)}}</code><br>${{esc(s.category)}}</td>
        <td>${{esc(s.raw_llm_ungrounded_count)}}</td>
        <td><span class="badge ${{s.guarded_all_grounded?"badge-go":"badge-nogo"}}">${{s.guarded_all_grounded?"YES":"NO"}}</span></td>
        <td>${{esc(s.latency_ms)}}</td>
        <td style="font-size:0.74rem;max-width:420px;word-break:break-word;">${{esc((s.raw_llm_output || "").slice(0,240))}}</td>
      </tr>`).join("");
  }}

  // TAB 4: Compound Lessons
  document.getElementById("lessons-table").innerHTML =
    "<tr><th>ID</th><th>Failure Class</th><th>Root Cause</th><th>Guardrail Rule</th><th>SKILL.md Heading</th><th>Regression Test</th></tr>" +
    DATA.lessons.map((l) => `<tr>
      <td><code>${{esc(l.lesson_id)}}</code></td>
      <td><strong>${{esc(l.failure_class)}}</strong><br><span style="font-size:0.73rem;color:var(--slate-500);">${{esc(l.source)}}</span></td>
      <td>${{esc(l.root_cause)}}</td>
      <td>${{esc(l.guardrail_rule)}}</td>
      <td><code>${{esc(l.skill_section)}}</code></td>
      <td><code style="font-size:0.73rem;">${{esc(l.verified_regression_test)}}</code></td>
    </tr>`).join("");

  // TAB 5: MCP & Audit Ledger
  document.getElementById("mcp-table").innerHTML =
    "<tr><th>Tool Name</th><th>Required Resource</th><th>Description</th></tr>" +
    DATA.mcp_tools.map((t) => `<tr><td><code>${{esc(t.name)}}</code></td><td><span class="pill">${{esc(t.required_resource)}}</span></td><td>${{esc(t.description)}}</td></tr>`).join("");

  const shownCount = Math.min(DATA.audit_events.length, 12);
  const sampleHead = DATA.audit_events.length ? (DATA.audit_events[DATA.audit_events.length - 1].event_hash || "") : (rep.ledger_head_hash || "");
  document.getElementById("ledger-status").innerHTML =
    `<span class="badge ${{rep.ledger_chain_valid?"badge-go":"badge-nogo"}}">Chain ${{rep.ledger_chain_valid?"VALID":"INVALID"}}</span> ` +
    `<span style="font-size:0.8rem;color:var(--slate-500);">sample=${{shownCount}} events (head=${{esc(sampleHead.slice(0,16))}}...) · benchmark lifecycle verified=${{rep.ledger_events_count}} events</span>`;
  document.getElementById("ledger-table").innerHTML =
    "<tr><th>#</th><th>Event</th><th>Role</th><th>Account</th><th>Hash</th></tr>" +
    DATA.audit_events.slice(0, 12).map((e) => `<tr><td>${{esc(e.seq_id)}}</td><td><code>${{esc(e.event_type)}}</code></td><td>${{esc(e.role)}}</td><td>${{esc(e.account_id || "-")}}</td><td><code>${{esc((e.event_hash || "").slice(0,12))}}...</code></td></tr>`).join("");
}})();
</script>
</body>
</html>
"""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html_doc, encoding="utf-8")
    return out

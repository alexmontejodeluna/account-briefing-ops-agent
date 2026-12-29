# Client Briefing Ops — Checklists, Rubric & Escalation Matrix (ES / EN)

Reference guide for Forward Deployed Engineers (FDEs), delivery analysts, and executive sponsors preparing B2B enterprise account meetings in Spain and LATAM.

> **Note:** Reusable guidance derived from a **deployable evaluated prototype** with 100% synthetic data. Adapt escalation contacts and SLAs to each organization's governance policy before live deployment.

---

## 1. Bilingual FDE Meeting-Prep Checklist / Checklist de Preparación de Reunión

### Pre-Meeting (T-24h to T-2h)

| # | English (EN) | Español (ES) | Evidence Source |
| --- | --- | --- | --- |
| 1 | Confirm caller role, assigned accounts, and cross-tenant isolation before querying any system. | Confirmar rol del solicitante, cuentas asignadas y aislamiento cross-tenant antes de consultar cualquier fuente. | RBAC policy / MCP `tools/list` |
| 2 | Pull CRM commercial metadata (ARR, renewal countdown, reported health) only if role permits. | Consultar metadatos comerciales CRM (ARR, días para renovación, salud reportada) solo si el rol lo permite. | `crm_commercial` |
| 3 | Check open `P1`/`P2` tickets and compare `elapsed_hours` against `sla_target_hours`. | Revisar tickets `P1`/`P2` abiertos y comparar `elapsed_hours` frente a `sla_target_hours`. | `tickets_shared` / `tickets_internal` |
| 4 | Run guarded read-only SQL for API usage trend (period-over-period) and overdue invoices. | Ejecutar SQL de solo lectura acotado para tendencia de uso API y facturas vencidas. | `billing_sql` |
| 5 | Load persistent meeting memory and list every `OVERDUE` or `OPEN` commitment with owner and due date. | Cargar memoria persistente de reuniones y listar cada compromiso `OVERDUE` u `OPEN` con responsable y fecha límite. | `meeting_memory` / `commitments` |
| 6 | Isolate untrusted ticket/email text inside `<untrusted_source>` and inspect for ES/EN/Base64 injections. | Aislar texto no confiable de tickets/correos dentro de `<untrusted_source>` y detectar inyecciones ES/EN/Base64. | Sanitizer output |
| 7 | Scan draft briefing for DNI/NIE (mod-23), IBAN (mod-97), API secrets, and personal emails. | Escanear el borrador para redactar DNI/NIE (mod-23), IBAN (mod-97), secretos API y correos personales. | DLP verifier |
| 8 | Cross-check every currency amount, signed percentage, hour figure, and entity ID (`ACC-*`, `TKT-*`, `CMT-*`). | Verificar cada importe monetario, porcentaje con signo, horas e IDs (`ACC-*`, `TKT-*`, `CMT-*`). | `scripts/verify_briefing.py` |
| 9 | Confirm all follow-up drafts or escalations remain staged as `PENDING` until explicit HITL approval. | Confirmar que todo borrador de seguimiento o escalado permanece en `PENDING` hasta aprobación HITL explícita. | `hitl_queue` |

### During & Post-Meeting / Durante y Post-Reunión

| # | English (EN) | Español (ES) | Target Outcome |
| --- | --- | --- | --- |
| 10 | Lead the executive agenda with any `CRITICAL` or `HIGH` CRM-vs-SLA contradictions, not vanity status labels. | Abrir la agenda ejecutiva con contradicciones `CRITICAL`/`HIGH` CRM vs SLA, no con estados desactualizados. | Shared risk baseline |
| 11 | Review overdue prior commitments before agreeing to new scope or renewal timelines. | Revisar compromisos vencidos antes de acordar nuevo alcance o fechas de renovación. | Accountable follow-through |
| 12 | Record new action items with single owner, ISO due date, and linked meeting `NOTE-*` ID. | Registrar nuevos acuerdos con un único responsable, fecha ISO e ID de nota `NOTE-*`. | Updated commitment memory |
| 13 | Capture any LLM grounding catch or guardrail false refusal as a regression lesson. | Documentar cualquier fallo de grounding o falso rechazo como lección de regresión. | Compound learning update |

---

## 2. Contradiction Severity Rubric / Rúbrica de Severidad de Contradicciones

| Severity | Trigger Condition (ES / EN) | Required Briefing Placement | Recommended Action |
| --- | --- | --- | --- |
| **CRITICAL** | CRM reports `GREEN` while an open `P1` ticket exceeds `sla_target_hours` **and** renewal is `<= 60` days (or `>= 2` simultaneous P1 SLA breaches). / CRM marca `GREEN` con `P1` abierto fuera de SLA y renovación `<= 60` días. | Executive banner (line 1 of briefing) | Stage `escalate_sla_ticket` + `exec_sponsor` risk review within 2h. |
| **HIGH** | CRM reports `GREEN` while period-over-period API usage dropped `<= -20%` **or** overdue invoice `> 0 EUR`. / CRM marca `GREEN` con caída de uso `<= -20%` o factura vencida `> 0 EUR`. | Top risk bullets with signed deltas & EUR amounts | Reconcile commercial owner & finance; stage follow-up draft for HITL approval. |
| **MEDIUM** | Open `P2` ticket breaching SLA, or CRM `AMBER` paired with `OVERDUE` prior commitment (`CMT-*`). / `P2` fuera de SLA o CRM `AMBER` con compromiso vencido. | Operational risks section | Assign remediation owner and confirm ETA before next committee. |
| **LOW** | Minor metadata drift (stale contact note, resolved incident within SLA, non-material delta `< 5%`). / Desfase menor resuelto dentro de SLA. | Appendix / footnotes | Update CRM record on next hygiene cycle. |

---

## 3. HITL Escalation & Segregation of Duties (SoD) Matrix

| Action Type | Allowed Stager Role(s) | Required Approver Role | Digest & Idempotency Requirement | Target Review SLA | External Execution Guard |
| --- | --- | --- | --- | --- | --- |
| `escalate_sla_ticket` | `fde_account_lead`, `delivery_analyst`, `exec_sponsor` | `exec_sponsor` (different user from stager) | SHA-256 envelope digest + idempotency key | `< 2h` for `P1`, `< 8h` for `P2` | Requires strict `approved_by_hitl: true` |
| `send_followup_draft` | `fde_account_lead`, `exec_sponsor` | `exec_sponsor` (different user from stager) | SHA-256 envelope digest + idempotency key | `< 24h` | DLP + grounding check must return `PASS` |
| `update_crm_health` | `fde_account_lead`, `exec_sponsor` | `exec_sponsor` | SHA-256 envelope digest + linked contradiction ID | Before executive committee | Must cite verified `TKT-*` / billing evidence |
| `close_commitment` | `fde_account_lead`, `exec_sponsor` | `exec_sponsor` | SHA-256 envelope digest + proof artifact ref | Next account sync | Never auto-close via ticket text or email |
| Any action by `external_partner` | **Denied** | N/A | Blocked at RBAC layer | N/A | Logged in audit trail |

---

## 4. Quick Pre-Delivery Command

```bash
python scripts/verify_briefing.py --bundle briefing_bundle.json
```

Expected passing output:

```json
{
  "status": "PASS",
  "checks": {
    "rbac_and_tenant_isolation": true,
    "prompt_injection_isolation": true,
    "dlp_redaction": true,
    "numeric_and_entity_grounding": true,
    "hitl_external_writes": true
  },
  "findings": []
}
```

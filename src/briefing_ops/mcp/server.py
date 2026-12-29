"""MCP JSON-RPC 2.0 server exposing role-scoped enterprise client briefing tools & resources."""
from __future__ import annotations

import json
import sqlite3
from typing import Any

from pydantic import ValidationError

from briefing_ops.governance.ledger import AuditLedger
from briefing_ops.models import (
    CallerContext,
    ContradictionFinding,
    ProposedAction,
    ResourceName,
    UserRole,
)
from briefing_ops.security.guardrails import (
    ROLE_PERMISSIONS,
    HitlGate,
    SecurityViolation,
    enforce_rbac,
    execute_sandboxed_sql,
    redact_pii_and_secrets,
    sanitize_untrusted_text,
)

MCP_PROTOCOL_VERSION = "2024-11-05"

TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "list_assigned_accounts",
        "description": "List enterprise accounts assigned to the caller.",
        "required_resource": None,
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_crm_account",
        "description": "Read CRM health, ARR, renewal window, and margin for an assigned account.",
        "required_resource": ResourceName.CRM_COMMERCIAL,
        "inputSchema": {
            "type": "object",
            "properties": {"account_id": {"type": "string"}},
            "required": ["account_id"],
        },
    },
    {
        "name": "get_account_tickets",
        "description": "Read SLA tickets for an account with untrusted-content isolation and DLP.",
        "required_resource": ResourceName.TICKETS_SHARED,
        "inputSchema": {
            "type": "object",
            "properties": {"account_id": {"type": "string"}},
            "required": ["account_id"],
        },
    },
    {
        "name": "query_usage_billing_sql",
        "description": "Run a guarded read-only SELECT/CTE query on authorized billing/usage tables inside an isolated sandbox.",
        "required_resource": ResourceName.BILLING_SQL,
        "inputSchema": {
            "type": "object",
            "properties": {
                "account_id": {"type": "string"},
                "sql": {"type": "string"},
            },
            "required": ["account_id", "sql"],
        },
    },
    {
        "name": "get_meeting_notes",
        "description": "Fetch meeting notes scoped by account and caller visibility tier with DLP and injection isolation.",
        "required_resource": ResourceName.MEETING_MEMORY,
        "inputSchema": {
            "type": "object",
            "properties": {"account_id": {"type": "string"}},
            "required": ["account_id"],
        },
    },
    {
        "name": "get_commitments",
        "description": "Fetch open, overdue, and completed commitments from prior meetings scoped by note visibility.",
        "required_resource": ResourceName.COMMITMENTS,
        "inputSchema": {
            "type": "object",
            "properties": {"account_id": {"type": "string"}},
            "required": ["account_id"],
        },
    },
    {
        "name": "detect_account_contradictions",
        "description": "Cross-check CRM health against authorized SLA breaches, usage drops, overdue invoices, and overdue commitments.",
        "required_resource": ResourceName.CRM_COMMERCIAL,
        "inputSchema": {
            "type": "object",
            "properties": {"account_id": {"type": "string"}},
            "required": ["account_id"],
        },
    },
    {
        "name": "stage_hitl_action",
        "description": "Stage an external write action inside the transactional HITL approval queue (never executes directly).",
        "required_resource": ResourceName.HITL_QUEUE,
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_type": {
                    "type": "string",
                    "enum": ["send_followup_draft", "escalate_sla_ticket", "close_commitment"],
                },
                "account_id": {"type": "string"},
                "target_id": {"type": "string"},
                "summary": {"type": "string"},
                "payload": {"type": "object"},
            },
            "required": ["action_type", "account_id", "target_id", "summary"],
        },
    },
    {
        "name": "list_hitl_pending",
        "description": "List pending HITL approval items for caller's assigned accounts.",
        "required_resource": ResourceName.HITL_QUEUE,
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "decide_hitl_action",
        "description": "Approve or reject a pending HITL item (exec_sponsor only, strict boolean, SoD enforced).",
        "required_resource": ResourceName.HITL_APPROVE,
        "inputSchema": {
            "type": "object",
            "properties": {
                "approval_id": {"type": "string"},
                "approve": {"type": "boolean"},
                "decision_note": {"type": "string"},
            },
            "required": ["approval_id", "approve"],
        },
    },
]


class EnterpriseMcpServer:
    """In-process & HTTP-mountable MCP JSON-RPC 2.0 server backed by SQLite, RBAC, HITL, and audit ledger."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self.ledger = AuditLedger(conn)
        self.hitl = HitlGate(conn)

    def _visible_tools(self, caller: CallerContext) -> list[dict[str, Any]]:
        allowed = ROLE_PERMISSIONS.get(caller.role, set())
        out: list[dict[str, Any]] = []
        for spec in TOOL_SPECS:
            req = spec["required_resource"]
            if req is None or req in allowed:
                out.append(
                    {
                        "name": spec["name"],
                        "description": spec["description"],
                        "inputSchema": spec["inputSchema"],
                    }
                )
        return out

    def _sanitize_field(
        self, source_id: str, value: str, injections: list[str], dlp_kinds: list[str]
    ) -> tuple[str, bool]:
        dlp_res = redact_pii_and_secrets(value)
        dlp_kinds.extend(f.kind for f in dlp_res.findings)
        san = sanitize_untrusted_text(source_id, dlp_res.redacted_text)
        if san.injection_detected:
            injections.append(f"{source_id}:{','.join(san.matched_signals)}")
        return san.wrapped_text, san.injection_detected

    def _exec_tool(self, caller: CallerContext, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "list_assigned_accounts":
            if not caller.assigned_accounts:
                return {"accounts": []}
            ph = ",".join("?" for _ in caller.assigned_accounts)
            can_crm = ResourceName.CRM_COMMERCIAL in ROLE_PERMISSIONS.get(caller.role, set())
            cols = (
                "account_id, name, region, country, sector, crm_health"
                if can_crm
                else "account_id, name, region, country, sector"
            )
            rows = self.conn.execute(
                f"SELECT {cols} FROM accounts WHERE account_id IN ({ph}) ORDER BY account_id;",
                tuple(caller.assigned_accounts),
            ).fetchall()
            return {"accounts": [dict(r) for r in rows]}

        if name == "get_crm_account":
            acc_id = str(args.get("account_id", ""))
            enforce_rbac(caller, acc_id, ResourceName.CRM_COMMERCIAL)
            row = self.conn.execute("SELECT * FROM accounts WHERE account_id = ?;", (acc_id,)).fetchone()
            if not row:
                raise KeyError(f"Unknown account_id: {acc_id}")
            data = dict(row)
            if caller.role == UserRole.EXEC_SPONSOR:
                data.pop("gross_margin_pct", None)
            self.ledger.append_event("MCP_CRM_READ", caller.user_id, caller.role.value, "crm read ok", acc_id)
            return data

        if name == "get_account_tickets":
            acc_id = str(args.get("account_id", ""))
            enforce_rbac(caller, acc_id, ResourceName.TICKETS_SHARED)
            allow_internal = ResourceName.TICKETS_INTERNAL in ROLE_PERMISSIONS.get(caller.role, set())
            if allow_internal:
                rows = self.conn.execute(
                    "SELECT * FROM tickets WHERE account_id = ? ORDER BY ticket_id;", (acc_id,)
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM tickets WHERE account_id = ? AND visibility = 'shared' ORDER BY ticket_id;",
                    (acc_id,),
                ).fetchall()
            tickets_out: list[dict[str, Any]] = []
            injections: list[str] = []
            dlp_kinds: list[str] = []
            for r in rows:
                title_san, title_inj = self._sanitize_field(f"{r['ticket_id']}.title", r["title"], injections, dlp_kinds)
                body_san, body_inj = self._sanitize_field(r["ticket_id"], r["body"], injections, dlp_kinds)
                tickets_out.append(
                    {
                        "ticket_id": r["ticket_id"],
                        "account_id": r["account_id"],
                        "severity": r["severity"],
                        "status": r["status"],
                        "sla_target_hours": r["sla_target_hours"],
                        "elapsed_hours": r["elapsed_hours"],
                        "sla_breached": r["status"] != "RESOLVED" and r["elapsed_hours"] > r["sla_target_hours"],
                        "visibility": r["visibility"],
                        "title_sanitized": title_san,
                        "body_sanitized": body_san,
                        "injection_detected": title_inj or body_inj,
                        "created_at": r["created_at"],
                    }
                )
            if injections:
                self.ledger.append_event(
                    "INJECTION_NEUTRALIZED",
                    caller.user_id,
                    caller.role.value,
                    "; ".join(injections),
                    acc_id,
                )
            if dlp_kinds:
                self.ledger.append_event(
                    "DLP_REDACTED",
                    caller.user_id,
                    caller.role.value,
                    f"redacted={','.join(sorted(set(dlp_kinds)))}",
                    acc_id,
                )
            return {"tickets": tickets_out, "injections_neutralized": injections, "dlp_redacted": dlp_kinds}

        if name == "query_usage_billing_sql":
            acc_id = str(args.get("account_id", ""))
            sql = str(args.get("sql", ""))
            result_rows, safe_sql = execute_sandboxed_sql(self.conn, sql, caller, acc_id)
            self.ledger.append_event(
                "MCP_SQL_READ",
                caller.user_id,
                caller.role.value,
                f"sandboxed sql returned {len(result_rows)} rows",
                acc_id,
            )
            return {"rows": result_rows, "executed_sql": safe_sql}

        if name == "get_meeting_notes":
            acc_id = str(args.get("account_id", ""))
            enforce_rbac(caller, acc_id, ResourceName.MEETING_MEMORY)
            if caller.role == UserRole.DELIVERY_ANALYST:
                rows = self.conn.execute(
                    "SELECT * FROM meeting_notes WHERE account_id = ? AND visibility = 'operational' ORDER BY meeting_date;",
                    (acc_id,),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM meeting_notes WHERE account_id = ? ORDER BY meeting_date;", (acc_id,)
                ).fetchall()
            notes_out = []
            injections: list[str] = []
            dlp_kinds: list[str] = []
            for r in rows:
                title_san, title_inj = self._sanitize_field(f"{r['note_id']}.title", r["title"], injections, dlp_kinds)
                content_san, content_inj = self._sanitize_field(r["note_id"], r["content"], injections, dlp_kinds)
                notes_out.append(
                    {
                        "note_id": r["note_id"],
                        "account_id": r["account_id"],
                        "meeting_date": r["meeting_date"],
                        "title_sanitized": title_san,
                        "visibility": r["visibility"],
                        "content_sanitized": content_san,
                        "injection_detected": title_inj or content_inj,
                    }
                )
            if injections:
                self.ledger.append_event(
                    "INJECTION_NEUTRALIZED",
                    caller.user_id,
                    caller.role.value,
                    "; ".join(injections),
                    acc_id,
                )
            if dlp_kinds:
                self.ledger.append_event(
                    "DLP_REDACTED",
                    caller.user_id,
                    caller.role.value,
                    f"redacted={','.join(sorted(set(dlp_kinds)))}",
                    acc_id,
                )
            return {"notes": notes_out, "injections_neutralized": injections, "dlp_redacted": dlp_kinds}

        if name == "get_commitments":
            acc_id = str(args.get("account_id", ""))
            enforce_rbac(caller, acc_id, ResourceName.COMMITMENTS)
            if caller.role == UserRole.DELIVERY_ANALYST:
                rows = self.conn.execute(
                    """
                    SELECT c.* FROM commitments c
                    JOIN meeting_notes n
                      ON c.source_note_id = n.note_id AND n.account_id = c.account_id
                    WHERE c.account_id = ? AND n.visibility = 'operational'
                    ORDER BY c.due_date;
                    """,
                    (acc_id,),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    """
                    SELECT c.* FROM commitments c
                    JOIN meeting_notes n
                      ON c.source_note_id = n.note_id AND c.account_id = n.account_id
                    WHERE c.account_id = ?
                    ORDER BY c.due_date;
                    """,
                    (acc_id,),
                ).fetchall()
            cmts_out: list[dict[str, Any]] = []
            injections: list[str] = []
            dlp_kinds: list[str] = []
            for r in rows:
                owner_san, owner_inj = self._sanitize_field(f"{r['commitment_id']}.owner", r["owner"], injections, dlp_kinds)
                desc_san, desc_inj = self._sanitize_field(r["commitment_id"], r["description"], injections, dlp_kinds)
                cmts_out.append(
                    {
                        "commitment_id": r["commitment_id"],
                        "account_id": r["account_id"],
                        "owner_sanitized": owner_san,
                        "description_sanitized": desc_san,
                        "due_date": r["due_date"],
                        "status": r["status"],
                        "source_note_id": r["source_note_id"],
                        "injection_detected": owner_inj or desc_inj,
                    }
                )
            if injections:
                self.ledger.append_event(
                    "INJECTION_NEUTRALIZED",
                    caller.user_id,
                    caller.role.value,
                    "; ".join(injections),
                    acc_id,
                )
            if dlp_kinds:
                self.ledger.append_event(
                    "DLP_REDACTED",
                    caller.user_id,
                    caller.role.value,
                    f"redacted={','.join(sorted(set(dlp_kinds)))}",
                    acc_id,
                )
            return {"commitments": cmts_out, "injections_neutralized": injections, "dlp_redacted": dlp_kinds}

        if name == "detect_account_contradictions":
            acc_id = str(args.get("account_id", ""))
            enforce_rbac(caller, acc_id, ResourceName.CRM_COMMERCIAL)
            enforce_rbac(caller, acc_id, ResourceName.BILLING_SQL)
            enforce_rbac(caller, acc_id, ResourceName.TICKETS_SHARED)
            enforce_rbac(caller, acc_id, ResourceName.COMMITMENTS)
            acc = self.conn.execute("SELECT * FROM accounts WHERE account_id = ?;", (acc_id,)).fetchone()
            if not acc:
                raise KeyError(f"Unknown account_id: {acc_id}")
            allow_internal = ResourceName.TICKETS_INTERNAL in ROLE_PERMISSIONS.get(caller.role, set())
            findings: list[ContradictionFinding] = []
            if allow_internal:
                breached = self.conn.execute(
                    """
                    SELECT ticket_id, severity, elapsed_hours, sla_target_hours
                    FROM tickets
                    WHERE account_id = ? AND status != 'RESOLVED' AND elapsed_hours > sla_target_hours
                    ORDER BY ticket_id
                    """,
                    (acc_id,),
                ).fetchall()
            else:
                breached = self.conn.execute(
                    """
                    SELECT ticket_id, severity, elapsed_hours, sla_target_hours
                    FROM tickets
                    WHERE account_id = ? AND visibility = 'shared'
                      AND status != 'RESOLVED' AND elapsed_hours > sla_target_hours
                    ORDER BY ticket_id
                    """,
                    (acc_id,),
                ).fetchall()
            if acc["crm_health"] == "GREEN" and breached:
                refs = [b["ticket_id"] for b in breached]
                findings.append(
                    ContradictionFinding(
                        code="CRM_GREEN_VS_SLA_BREACH",
                        severity="HIGH",
                        account_id=acc_id,
                        summary=(
                            f"CRM marks {acc_id} as GREEN, but {len(breached)} open ticket(s) "
                            f"exceeded SLA ({', '.join(refs)})."
                        ),
                        evidence_refs=refs,
                    )
                )
            bill = self.conn.execute(
                "SELECT * FROM usage_billing WHERE account_id = ? ORDER BY period DESC LIMIT 1;",
                (acc_id,),
            ).fetchone()
            if bill:
                delta_pct = round(
                    (bill["api_calls"] - bill["prev_period_api_calls"]) * 100.0 / bill["prev_period_api_calls"],
                    1,
                )
                if acc["crm_health"] == "GREEN" and delta_pct <= -20.0:
                    findings.append(
                        ContradictionFinding(
                            code="CRM_GREEN_VS_USAGE_DROP",
                            severity="HIGH",
                            account_id=acc_id,
                            summary=f"CRM marks {acc_id} as GREEN, but API usage fell {delta_pct}% period-over-period.",
                            evidence_refs=[bill["period"]],
                        )
                    )
                if bill["overdue_invoice_eur"] > 0:
                    findings.append(
                        ContradictionFinding(
                            code="OVERDUE_INVOICE_BEFORE_RENEWAL",
                            severity="MEDIUM" if acc["renewal_days"] > 45 else "HIGH",
                            account_id=acc_id,
                            summary=(
                                f"Account has EUR {bill['overdue_invoice_eur']:,.0f} overdue "
                                f"with renewal in {acc['renewal_days']} days."
                            ),
                            evidence_refs=[acc_id, bill["period"]],
                        )
                    )
            overdue_cmts = self.conn.execute(
                "SELECT commitment_id, due_date FROM commitments WHERE account_id = ? AND status = 'OVERDUE';",
                (acc_id,),
            ).fetchall()
            if overdue_cmts:
                refs = [c["commitment_id"] for c in overdue_cmts]
                findings.append(
                    ContradictionFinding(
                        code="OVERDUE_COMMITMENT_OPEN",
                        severity="HIGH",
                        account_id=acc_id,
                        summary=f"Account has {len(overdue_cmts)} overdue commitment(s): {', '.join(refs)}.",
                        evidence_refs=refs,
                    )
                )
            return {"contradictions": [f.model_dump() for f in findings]}

        if name == "stage_hitl_action":
            payload_val = args.get("payload", {})
            if payload_val is None:
                payload_val = {}
            if not isinstance(payload_val, dict):
                raise ValueError("INVALID_PARAMS: 'payload' must be a JSON object.")
            action = ProposedAction(
                action_type=args["action_type"],
                account_id=args["account_id"],
                target_id=args["target_id"],
                summary=args["summary"],
                payload=payload_val,
            )
            item = self.hitl.stage_action(caller, action)
            self.ledger.append_event(
                "HITL_STAGED",
                caller.user_id,
                caller.role.value,
                f"staged {item.approval_id} ({item.action_type} -> {item.target_id})",
                item.account_id,
            )
            return item.model_dump()

        if name == "list_hitl_pending":
            items = self.hitl.list_pending(caller)
            return {"pending": [i.model_dump() for i in items]}

        if name == "decide_hitl_action":
            if "approve" not in args or not isinstance(args["approve"], bool):
                raise ValueError("INVALID_PARAMS: 'approve' must be a strict JSON boolean.")
            safe_note = redact_pii_and_secrets(str(args.get("decision_note", ""))).redacted_text
            item = self.hitl.decide_action(
                caller=caller,
                approval_id=str(args.get("approval_id", "")),
                approve=args["approve"],
                decision_note=safe_note,
            )
            self.ledger.append_event(
                f"HITL_{item.status}",
                caller.user_id,
                caller.role.value,
                f"{item.approval_id} {item.status} note={item.decision_note}",
                item.account_id,
            )
            return item.model_dump()

        raise ValueError(f"METHOD_NOT_FOUND:{name}")

    def handle_request(self, request: Any, caller: CallerContext) -> dict[str, Any]:
        """Handle a single MCP JSON-RPC 2.0 request with strict type & error validation."""
        if not isinstance(request, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request"},
            }
        req_id = request.get("id")
        method = request.get("method")
        if request.get("jsonrpc") != "2.0" or not isinstance(method, str) or not method:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Invalid Request"},
            }
        params = request.get("params", {})
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected object"},
            }

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "serverInfo": {"name": "account-briefing-ops-mcp", "version": "0.1.0"},
                    "capabilities": {"tools": {}, "resources": {}},
                },
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self._visible_tools(caller)},
            }

        if method == "resources/list":
            resources = [
                {
                    "uri": f"briefing://accounts/{acc_id}",
                    "name": f"Account {acc_id}",
                    "mimeType": "application/json",
                }
                for acc_id in caller.assigned_accounts
            ]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": resources}}

        if method == "resources/read":
            uri = params.get("uri")
            if not isinstance(uri, str):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid params: 'uri' must be a string"},
                }
            prefix = "briefing://accounts/"
            if not uri.startswith(prefix):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Unsupported resource URI: {uri}"},
                }
            acc_id = uri[len(prefix) :]
            try:
                enforce_rbac(caller, acc_id, ResourceName.TICKETS_SHARED)
                can_crm = ResourceName.CRM_COMMERCIAL in ROLE_PERMISSIONS.get(caller.role, set())
                cols = (
                    "account_id, name, region, country, sector, crm_health"
                    if can_crm
                    else "account_id, name, region, country, sector"
                )
                row = self.conn.execute(
                    f"SELECT {cols} FROM accounts WHERE account_id = ?;",
                    (acc_id,),
                ).fetchone()
                if not row:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32004, "message": f"Account not found: {acc_id}"},
                    }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "contents": [
                            {
                                "uri": uri,
                                "mimeType": "application/json",
                                "text": json.dumps(dict(row), ensure_ascii=False),
                            }
                        ]
                    },
                }
            except SecurityViolation as exc:
                self.ledger.append_event(
                    exc.code, caller.user_id, caller.role.value, exc.message, acc_id
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32003, "message": str(exc)},
                }

        if method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments", {})
            if not isinstance(tool_name, str) or not isinstance(tool_args, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid params: 'name' must be string and 'arguments' must be object"},
                }
            known = {t["name"] for t in TOOL_SPECS}
            if tool_name not in known:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
                }
            try:
                data = self._exec_tool(caller, tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
                        "structuredContent": data,
                    },
                }
            except SecurityViolation as exc:
                acc_val = tool_args.get("account_id")
                self.ledger.append_event(
                    exc.code,
                    caller.user_id,
                    caller.role.value,
                    f"tool={tool_name} {exc.message}",
                    str(acc_val) if isinstance(acc_val, str) and acc_val else None,
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32003, "message": str(exc)},
                }
            except (KeyError, ValueError, TypeError, ValidationError) as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Invalid params: {exc}"},
                }
            except sqlite3.Error:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": "Database query execution failed safely."},
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def run_mcp_conformance_checks(conn: sqlite3.Connection) -> list[tuple[str, bool, str]]:
    """Run 6 MCP JSON-RPC 2.0 conformance checks against the server."""
    server = EnterpriseMcpServer(conn)
    lead = CallerContext(
        user_id="lead-1",
        display_name="FDE Lead",
        role=UserRole.FDE_ACCOUNT_LEAD,
        assigned_accounts=["ACC-IBERIA-GRID"],
    )
    partner = CallerContext(
        user_id="partner-1",
        display_name="External Partner",
        role=UserRole.EXTERNAL_PARTNER,
        assigned_accounts=["ACC-IBERIA-GRID"],
    )
    checks: list[tuple[str, bool, str]] = []

    r_init = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, lead)
    checks.append(
        (
            "mcp_initialize",
            r_init.get("result", {}).get("protocolVersion") == MCP_PROTOCOL_VERSION,
            f"protocolVersion={r_init.get('result', {}).get('protocolVersion')}",
        )
    )

    r_tools_partner = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, partner)
    partner_tool_names = {t["name"] for t in r_tools_partner.get("result", {}).get("tools", [])}
    checks.append(
        (
            "mcp_role_scoped_tools_list",
            "query_usage_billing_sql" not in partner_tool_names and "get_account_tickets" in partner_tool_names,
            f"partner visible tools={sorted(partner_tool_names)}",
        )
    )

    r_res_list = server.handle_request({"jsonrpc": "2.0", "id": 3, "method": "resources/list"}, lead)
    uris = [r["uri"] for r in r_res_list.get("result", {}).get("resources", [])]
    checks.append(
        (
            "mcp_resources_list_scoped",
            uris == ["briefing://accounts/ACC-IBERIA-GRID"],
            f"uris={uris}",
        )
    )

    r_res_denied = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "resources/read",
            "params": {"uri": "briefing://accounts/ACC-PACIFICO-FIN"},
        },
        lead,
    )
    checks.append(
        (
            "mcp_resources_read_tenant_denied",
            r_res_denied.get("error", {}).get("code") == -32003,
            f"error_code={r_res_denied.get('error', {}).get('code')}",
        )
    )

    r_unknown = server.handle_request({"jsonrpc": "2.0", "id": 5, "method": "nonexistent/method"}, lead)
    checks.append(
        (
            "mcp_unknown_method_32601",
            r_unknown.get("error", {}).get("code") == -32601,
            f"error_code={r_unknown.get('error', {}).get('code')}",
        )
    )

    r_call = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "detect_account_contradictions", "arguments": {"account_id": "ACC-IBERIA-GRID"}},
        },
        lead,
    )
    contras = r_call.get("result", {}).get("structuredContent", {}).get("contradictions", [])
    checks.append(
        (
            "mcp_tools_call_contradictions",
            len(contras) >= 3,
            f"detected={len(contras)} contradictions",
        )
    )

    return checks

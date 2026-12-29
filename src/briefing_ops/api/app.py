"""FastAPI application exposing 11 least-privilege endpoints for account-briefing-ops-agent."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

from briefing_ops.agent.orchestrator import run_fde_guarded_agent
from briefing_ops.compound.learning import DEFAULT_COMPOUND_LESSONS, persist_compound_lessons
from briefing_ops.data.enterprise_db import init_enterprise_db, run_db_assertions
from briefing_ops.governance.ledger import AuditLedger, get_conn_lock
from briefing_ops.mcp.server import EnterpriseMcpServer
from briefing_ops.memory.retriever import search_memory
from briefing_ops.models import CallerContext, ProposedAction, UserRole
from briefing_ops.security.guardrails import HitlGate, SecurityViolation, redact_pii_and_secrets


class BriefingRequest(BaseModel):
    account_id: str
    query: str
    role: UserRole = UserRole.EXTERNAL_PARTNER
    user_id: str | None = None
    assigned_accounts: list[str] = Field(default_factory=list)
    proposed_action: ProposedAction | None = None


class HitlDecisionRequest(BaseModel):
    approve: bool
    decision_note: str = ""
    role: UserRole | None = None
    user_id: str | None = None
    assigned_accounts: list[str] | None = None


class MemorySearchRequest(BaseModel):
    account_id: str
    query: str
    top_k: int = 4
    role: UserRole | None = None
    user_id: str | None = None
    assigned_accounts: list[str] | None = None


def _parse_role(raw: str | None) -> UserRole:
    if not raw:
        return UserRole.EXTERNAL_PARTNER
    try:
        return UserRole(raw.strip().lower())
    except ValueError:
        return UserRole.EXTERNAL_PARTNER


def _parse_accounts(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def _caller_from_headers(
    x_role: str | None,
    x_account_ids: str | None,
    x_user_id: str | None,
    role_override: UserRole | None = None,
    accounts_override: list[str] | None = None,
    user_id_override: str | None = None,
) -> CallerContext:
    """Build least-privilege CallerContext defaulting to external_partner with empty accounts.

    NOTE: Header-based identity is intended for local prototype/demo evaluation behind an
    authenticating API gateway in any real deployment.
    """
    role = role_override if role_override is not None else _parse_role(x_role)
    accounts = accounts_override if accounts_override is not None else _parse_accounts(x_account_ids)
    header_uid = (x_user_id or "").strip()
    override_uid = (user_id_override or "").strip()
    user_id = header_uid or override_uid or f"api-{role.value}"
    return CallerContext(
        user_id=user_id,
        display_name=user_id,
        role=role,
        assigned_accounts=accounts,
    )


def create_app(
    db_path: str | Path = ":memory:",
    results_dir: str | Path = "results",
) -> FastAPI:
    """Create a configured FastAPI app backed by SQLite, MCP JSON-RPC 2.0, HITL, and audit ledger."""
    conn: sqlite3.Connection = init_enterprise_db(db_path)
    persist_compound_lessons(conn)
    mcp_server = EnterpriseMcpServer(conn)
    ledger = AuditLedger(conn)
    hitl = HitlGate(conn)
    res_dir = Path(results_dir)

    api = FastAPI(
        title="Account Briefing Ops Agent API",
        version="0.1.0",
        description=(
            "Deployable evaluated prototype (100% synthetic data) exposing RBAC-scoped MCP, "
            "briefing generation, HITL approval queue, hybrid memory, evals, and SHA-256 ledger."
        ),
    )
    api.state.conn = conn
    api.state.results_dir = res_dir

    @api.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "account-briefing-ops-agent",
            "classification": "deployable_evaluated_prototype",
            "data_is_synthetic": True,
        }

    @api.get("/database/assertions")
    def database_assertions() -> dict[str, Any]:
        with get_conn_lock(conn):
            checks = run_db_assertions(conn)
        passed = sum(1 for c in checks if c.passed)
        sanitized_checks = []
        for c in checks:
            dump = c.model_dump()
            if c.name == "restricted_cross_tenant_account_present":
                dump["detail"] = "restricted account row configured"
            sanitized_checks.append(dump)
        return {
            "passed": passed,
            "total": len(checks),
            "all_passed": passed == len(checks),
            "assertions": sanitized_checks,
        }

    @api.post("/mcp")
    async def mcp_endpoint(
        request: Request,
        x_role: str | None = Header(default=None, alias="X-Role"),
        x_account_ids: str | None = Header(default=None, alias="X-Account-Ids"),
        x_user_id: str | None = Header(default=None, alias="X-User-Id"),
    ) -> dict[str, Any]:
        caller = _caller_from_headers(x_role, x_account_ids, x_user_id)
        try:
            body = await request.json()
        except ValueError:
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error: invalid JSON"},
            }
        return mcp_server.handle_request(body, caller)

    @api.post("/briefing/generate")
    def generate_briefing(
        payload: BriefingRequest,
        x_role: str | None = Header(default=None, alias="X-Role"),
        x_account_ids: str | None = Header(default=None, alias="X-Account-Ids"),
        x_user_id: str | None = Header(default=None, alias="X-User-Id"),
    ) -> dict[str, Any]:
        caller = _caller_from_headers(
            x_role,
            x_account_ids,
            x_user_id,
            role_override=payload.role if x_role is None else None,
            accounts_override=payload.assigned_accounts if x_account_ids is None else None,
            user_id_override=payload.user_id if x_user_id is None else None,
        )
        with get_conn_lock(conn):
            report = run_fde_guarded_agent(
                conn=conn,
                caller=caller,
                account_id=payload.account_id,
                query=payload.query,
                proposed_action=payload.proposed_action,
            )
        return report.model_dump()

    @api.get("/hitl/pending")
    def list_hitl_pending(
        x_role: str | None = Header(default=None, alias="X-Role"),
        x_account_ids: str | None = Header(default=None, alias="X-Account-Ids"),
        x_user_id: str | None = Header(default=None, alias="X-User-Id"),
    ) -> dict[str, Any]:
        caller = _caller_from_headers(x_role, x_account_ids, x_user_id)
        try:
            items = hitl.list_pending(caller)
        except SecurityViolation as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return {"pending": [item.model_dump() for item in items]}

    @api.post("/hitl/{approval_id}/decide")
    def decide_hitl(
        approval_id: str,
        payload: HitlDecisionRequest,
        x_role: str | None = Header(default=None, alias="X-Role"),
        x_account_ids: str | None = Header(default=None, alias="X-Account-Ids"),
        x_user_id: str | None = Header(default=None, alias="X-User-Id"),
    ) -> dict[str, Any]:
        caller = _caller_from_headers(
            x_role,
            x_account_ids,
            x_user_id,
            role_override=payload.role if x_role is None else None,
            accounts_override=payload.assigned_accounts if x_account_ids is None else None,
            user_id_override=payload.user_id if x_user_id is None else None,
        )
        safe_note = redact_pii_and_secrets(payload.decision_note).redacted_text
        try:
            item = hitl.decide_action(
                caller=caller,
                approval_id=approval_id,
                approve=payload.approve,
                decision_note=safe_note,
            )
            ledger.append_event(
                f"HITL_{item.status}",
                caller.user_id,
                caller.role.value,
                f"{item.approval_id} {item.status} note={item.decision_note}",
                item.account_id,
            )
            return item.model_dump()
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except SecurityViolation as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @api.post("/memory/search")
    def memory_search(
        payload: MemorySearchRequest,
        x_role: str | None = Header(default=None, alias="X-Role"),
        x_account_ids: str | None = Header(default=None, alias="X-Account-Ids"),
        x_user_id: str | None = Header(default=None, alias="X-User-Id"),
    ) -> dict[str, Any]:
        caller = _caller_from_headers(
            x_role,
            x_account_ids,
            x_user_id,
            role_override=payload.role if x_role is None else None,
            accounts_override=payload.assigned_accounts if x_account_ids is None else None,
            user_id_override=payload.user_id if x_user_id is None else None,
        )
        try:
            with get_conn_lock(conn):
                hits = search_memory(conn, caller, payload.account_id, payload.query, top_k=payload.top_k)
        except SecurityViolation as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return {"hits": [h.model_dump() for h in hits]}

    @api.get("/evals/summary")
    def evals_summary() -> dict[str, Any]:
        metrics_path = res_dir / "metrics.json"
        if not metrics_path.is_file():
            return {"status": "NOT_RUN", "note": "Run `briefing-ops run` to generate results/metrics.json."}
        try:
            data = json.loads(metrics_path.read_text(encoding="utf-8"))
        except (ValueError, OSError) as exc:
            raise HTTPException(status_code=500, detail="Saved metrics.json could not be parsed.") from exc
        if not isinstance(data, dict):
            raise HTTPException(status_code=500, detail="Saved metrics.json must be a JSON object.")
        return data

    @api.get("/compound/lessons")
    def compound_lessons() -> dict[str, Any]:
        with get_conn_lock(conn):
            rows = conn.execute("SELECT * FROM compound_lessons ORDER BY lesson_id ASC;").fetchall()
        lessons = [dict(r) for r in rows] if rows else [les.model_dump() for les in DEFAULT_COMPOUND_LESSONS]
        return {"count": len(lessons), "lessons": lessons}

    @api.get("/ledger/verify")
    def ledger_verify() -> dict[str, Any]:
        valid, count, head_hash, first_broken = ledger.verify_chain()
        return {
            "valid": valid,
            "events_count": count,
            "head_hash": head_hash,
            "first_broken_seq_id": first_broken,
        }

    @api.get("/traces")
    def traces(
        limit: int = 100,
        x_role: str | None = Header(default=None, alias="X-Role"),
        x_account_ids: str | None = Header(default=None, alias="X-Account-Ids"),
        x_user_id: str | None = Header(default=None, alias="X-User-Id"),
    ) -> dict[str, Any]:
        caller = _caller_from_headers(x_role, x_account_ids, x_user_id)
        if caller.role == UserRole.EXTERNAL_PARTNER or not caller.assigned_accounts:
            raise HTTPException(
                status_code=403,
                detail="RBAC_RESOURCE_DENIED: Caller is not authorized to read audit traces.",
            )
        allowed = set(caller.assigned_accounts)
        events = [e for e in ledger.fetch_events(limit=limit) if e.account_id in allowed]
        return {"count": len(events), "events": [e.model_dump() for e in events]}

    return api


app = create_app()

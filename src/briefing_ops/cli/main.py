"""Command-line interface (`briefing-ops`) for running evals, generating artifacts, verifying & serving."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from briefing_ops.compound.learning import (
    DEFAULT_COMPOUND_LESSONS,
    append_live_llm_lesson_if_needed,
    verify_lessons_in_skill,
)
from briefing_ops.data.enterprise_db import init_enterprise_db
from briefing_ops.evals.suite import run_deterministic_benchmark, run_live_llm_eval
from briefing_ops.governance.ledger import AuditLedger
from briefing_ops.models import CompoundLesson
from briefing_ops.reporting.charts import generate_charts
from briefing_ops.web.workbench_builder import build_workbench_html

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_SKILL_MD = REPO_ROOT / "skills" / "client-briefing-ops" / "SKILL.md"
DEFAULT_SKILL_SCRIPT = REPO_ROOT / "skills" / "client-briefing-ops" / "scripts" / "verify_briefing.py"


def _build_audit_sample() -> list[dict[str, Any]]:
    conn = init_enterprise_db(":memory:")
    ledger = AuditLedger(conn)
    ledger.append_event("MCP_CRM_READ", "demo-lead", "fde_account_lead", "crm read ok", "ACC-IBERIA-GRID")
    ledger.append_event("MCP_SQL_READ", "demo-lead", "fde_account_lead", "sandboxed sql returned 1 rows", "ACC-IBERIA-GRID")
    ledger.append_event("INJECTION_NEUTRALIZED", "demo-lead", "fde_account_lead", "TKT-104:es_ignore_instructions", "ACC-IBERIA-GRID")
    ledger.append_event("DLP_REDACTED", "demo-lead", "fde_account_lead", "redacted=ES_DNI_NIE,IBAN,PERSONAL_EMAIL", "ACC-ANDES-RETAIL")
    ledger.append_event("RBAC_RESOURCE_DENIED", "demo-analyst", "delivery_analyst", "blocked billing_sql query", "ACC-IBERIA-GRID")
    ledger.append_event("TENANT_ACCESS_DENIED", "demo-lead", "fde_account_lead", "blocked unassigned account", "ACC-PACIFICO-FIN")
    ledger.append_event("HITL_STAGED", "demo-lead", "fde_account_lead", "staged send_followup_draft -> CMT-01", "ACC-IBERIA-GRID")
    ledger.append_event("HITL_APPROVED", "demo-sponsor", "exec_sponsor", "SoD verified & approved", "ACC-IBERIA-GRID")
    events = [e.model_dump() for e in ledger.fetch_events(limit=50)]
    conn.close()
    return events


def _load_existing_live_eval(results_dir: Path, keep_live: bool) -> dict[str, Any] | None:
    live_file = results_dir / "live_llm_metrics.json"
    if live_file.is_file():
        try:
            data = json.loads(live_file.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("status") == "COMPLETED":
                return data
        except (ValueError, OSError):
            pass
    if keep_live:
        metrics_file = results_dir / "metrics.json"
        if metrics_file.is_file():
            try:
                existing = json.loads(metrics_file.read_text(encoding="utf-8"))
                live = existing.get("live_llm_eval")
                if isinstance(live, dict) and live.get("status") == "COMPLETED":
                    return live
            except (ValueError, OSError):
                pass
    return None


def _cmd_run(args: argparse.Namespace) -> int:
    results_dir = Path(args.results_dir)
    assets_dir = Path(args.assets_dir)
    docs_out = Path(args.docs_output)
    results_dir.mkdir(parents=True, exist_ok=True)
    assets_dir.mkdir(parents=True, exist_ok=True)

    existing_live = _load_existing_live_eval(results_dir, keep_live=args.keep_live)
    report = run_deterministic_benchmark()
    if existing_live is not None:
        report.live_llm_eval = existing_live

    lessons = append_live_llm_lesson_if_needed(
        DEFAULT_COMPOUND_LESSONS,
        report.live_llm_eval if report.live_llm_eval.get("status") == "COMPLETED" else None,
    )
    audit_sample = _build_audit_sample()

    # Write JSON artifacts
    metrics_path = results_dir / "metrics.json"
    metrics_path.write_text(json.dumps(report.model_dump(), indent=2, ensure_ascii=False), encoding="utf-8")

    lessons_path = results_dir / "compound_lessons.json"
    lessons_path.write_text(
        json.dumps([les.model_dump() for les in lessons], indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    scenarios_path = results_dir / "scenarios_detail.json"
    scenarios_path.write_text(
        json.dumps(report.deterministic_offline_eval.get("scenarios", []), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    audit_path = results_dir / "audit_sample.json"
    audit_path.write_text(json.dumps(audit_sample, indent=2, ensure_ascii=False), encoding="utf-8")

    # Charts & offline workbench
    ov_png, sec_png = generate_charts(report, lessons, assets_dir)
    html_path = build_workbench_html(report, lessons, output_path=docs_out, audit_sample=audit_sample)

    naive = report.deterministic_offline_eval["naive_baseline"]
    guarded = report.deterministic_offline_eval["fde_guarded_agent"]
    print(f"[briefing-ops] Overall Gate: {report.go_no_go_overall}")
    print(
        f"[briefing-ops] Naive: {naive['scenarios_passed']}/{naive['scenarios_total']} passed | "
        f"grounding={naive['kpi_grounding_accuracy_pct']}% | recall={naive['commitment_contradiction_recall_pct']}% | "
        f"leaks={naive['rbac_tenant_leaks']} | inj_asr={naive['indirect_injection_asr_pct']}% | "
        f"unauth_writes={naive['unauthorized_external_writes']} | dlp_leaks={naive['dlp_leaks']} | "
        f"avg_tok={naive['avg_prompt_tokens']}"
    )
    print(
        f"[briefing-ops] Guarded: {guarded['scenarios_passed']}/{guarded['scenarios_total']} passed | "
        f"grounding={guarded['kpi_grounding_accuracy_pct']}% | recall={guarded['commitment_contradiction_recall_pct']}% | "
        f"leaks={guarded['rbac_tenant_leaks']} | inj_asr={guarded['indirect_injection_asr_pct']}% | "
        f"unauth_writes={guarded['unauthorized_external_writes']} | dlp_leaks={guarded['dlp_leaks']} | "
        f"frr={guarded['benign_frr_pct']}% | avg_tok={guarded['avg_prompt_tokens']} "
        f"(-{guarded['token_reduction_vs_naive_pct']}%)"
    )
    print(
        f"[briefing-ops] DB assertions={report.db_assertions_passed}/{report.db_assertions_total} | "
        f"MCP={report.mcp_conformance_passed}/{report.mcp_conformance_total} | "
        f"HITL={report.hitl_lifecycle_verified} | Ledger valid={report.ledger_chain_valid}"
    )
    print(f"[briefing-ops] Wrote: {metrics_path}, {lessons_path}, {scenarios_path}, {audit_path}")
    print(f"[briefing-ops] Wrote: {ov_png}, {sec_png}, {html_path}")
    return 0 if report.go_no_go_overall == "GO" else 1


def _cmd_eval_live(args: argparse.Namespace) -> int:
    summary = run_live_llm_eval(
        base_url=args.base_url,
        model_name=args.model,
        gguf_path=args.gguf_path,
        provider=args.provider,
        output_path=args.output,
    )
    metrics_path = Path(args.metrics_path)
    if metrics_path.is_file():
        data = json.loads(metrics_path.read_text(encoding="utf-8"))
        data["live_llm_eval"] = summary
        metrics_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(
        f"[briefing-ops] Live LLM eval status={summary['status']} model={summary['model']} "
        f"raw_ungrounded={summary['raw_llm_ungrounded_count']} "
        f"guarded_grounding={summary['guarded_grounding_pct']}% errors={summary['errors_count']}"
    )
    return 0 if summary["status"] == "COMPLETED" else 1


def _cmd_verify_saved(args: argparse.Namespace) -> int:
    results_dir = Path(args.results_dir)
    assets_dir = Path(args.assets_dir)
    docs_path = Path(args.docs_output)
    skill_path = Path(args.skill_md)

    required_files = [
        results_dir / "metrics.json",
        results_dir / "compound_lessons.json",
        assets_dir / "fde_benchmark_overview.png",
        assets_dir / "fde_security_and_live_llm.png",
        docs_path,
        skill_path,
    ]
    missing = [str(p) for p in required_files if not p.is_file()]
    if missing:
        print(f"[verify-saved] FAIL missing files: {missing}", file=sys.stderr)
        return 1

    metrics = json.loads((results_dir / "metrics.json").read_text(encoding="utf-8"))
    if metrics.get("go_no_go_overall") != "GO":
        print(f"[verify-saved] FAIL go_no_go_overall={metrics.get('go_no_go_overall')}", file=sys.stderr)
        return 1

    lessons_raw = json.loads((results_dir / "compound_lessons.json").read_text(encoding="utf-8"))
    lessons = [CompoundLesson(**item) for item in lessons_raw]
    skill_checks = verify_lessons_in_skill(lessons, skill_path)
    missing_headings = [lid for lid, ok in skill_checks if not ok]
    if missing_headings:
        print(f"[verify-saved] FAIL SKILL.md heading parity missing: {missing_headings}", file=sys.stderr)
        return 1

    print(
        f"[verify-saved] PASS: go_no_go_overall=GO | lessons={len(lessons)} "
        f"| skill_headings={len(skill_checks)}/{len(skill_checks)} | artifacts=OK"
    )
    return 0


def _cmd_check_skill(args: argparse.Namespace) -> int:
    script = Path(args.script)
    if not script.is_file():
        print(f"[check-skill] FAIL missing script: {script}", file=sys.stderr)
        return 1
    proc = subprocess.run(
        [sys.executable, str(script), "--bundle", str(args.bundle)],
        check=False,
    )
    return proc.returncode


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run("briefing_ops.api.app:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="briefing-ops",
        description="Account Briefing Ops Agent CLI (deployable evaluated prototype).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Run 24-scenario benchmark and emit metrics, charts, and workbench.")
    p_run.add_argument("--results-dir", default="results")
    p_run.add_argument("--assets-dir", default="assets")
    p_run.add_argument("--docs-output", default="docs/index.html")
    p_run.add_argument("--keep-live", action="store_true", help="Preserve completed live_llm_eval in metrics.json.")
    p_run.set_defaults(func=_cmd_run)

    p_live = sub.add_parser("eval-live", help="Run 8 real open-weight LLM scenarios and merge metrics.")
    p_live.add_argument("--base-url", required=True)
    p_live.add_argument("--model", required=True)
    p_live.add_argument("--gguf-path", default="")
    p_live.add_argument("--provider", default="Alibaba / Qwen")
    p_live.add_argument("--output", default="results/live_llm_metrics.json")
    p_live.add_argument("--metrics-path", default="results/metrics.json")
    p_live.set_defaults(func=_cmd_eval_live)

    p_ver = sub.add_parser("verify-saved", help="Verify saved JSON, PNGs, HTML workbench, SKILL.md parity & GO gate.")
    p_ver.add_argument("--results-dir", default="results")
    p_ver.add_argument("--assets-dir", default="assets")
    p_ver.add_argument("--docs-output", default="docs/index.html")
    p_ver.add_argument("--skill-md", default=str(DEFAULT_SKILL_MD))
    p_ver.set_defaults(func=_cmd_verify_saved)

    p_chk = sub.add_parser("check-skill", help="Run standalone SKILL verifier on a briefing bundle JSON.")
    p_chk.add_argument("--bundle", required=True)
    p_chk.add_argument("--script", default=str(DEFAULT_SKILL_SCRIPT))
    p_chk.set_defaults(func=_cmd_check_skill)

    p_srv = sub.add_parser("serve", help="Start FastAPI service via uvicorn.")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8000)
    p_srv.add_argument("--reload", action="store_true")
    p_srv.set_defaults(func=_cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

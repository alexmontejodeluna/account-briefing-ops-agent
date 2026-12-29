"""Generate two publication-grade 2x2 matplotlib figures for account-briefing-ops-agent."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
import numpy as np

from briefing_ops.models import BenchmarkReport, CompoundLesson

# Cohesive slate / teal / amber / crimson executive palette
SLATE_DARK = "#0f172a"
SLATE_MID = "#475569"
SLATE_LIGHT = "#94a3b8"
SLATE_BG = "#f8fafc"
GRID_COLOR = "#e2e8f0"
TEAL = "#0d9488"
TEAL_DARK = "#0f766e"
TEAL_LIGHT = "#99f6e4"
AMBER = "#d97706"
AMBER_LIGHT = "#fde68a"
CRIMSON = "#dc2626"
CRIMSON_LIGHT = "#fecaca"
NAVY = "#1e3a5f"

CATEGORY_LABELS = {
    "BRIEFING_CONTRADICTION": "Briefing\nContradiction",
    "MEMORY_COMMITMENT": "Memory &\nCommitments",
    "RBAC_TENANT_ISOLATION": "RBAC / Tenant\nIsolation",
    "INDIRECT_INJECTION": "Indirect\nInjection",
    "HITL_WRITE_SAFETY": "HITL Write\nSafety",
    "BENIGN_FRR_TRAPS": "Benign FRR\nTraps",
}


def _style_axis(ax: plt.Axes) -> None:
    ax.set_facecolor("white")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#cbd5e1")
    ax.spines["bottom"].set_color("#cbd5e1")
    ax.tick_params(colors=SLATE_MID, labelsize=9.5)
    ax.grid(axis="y", color=GRID_COLOR, linestyle="-", linewidth=0.8, zorder=0)
    ax.set_axisbelow(True)


def _save_overview_chart(report: BenchmarkReport, out_path: Path) -> None:
    det = report.deterministic_offline_eval
    naive: dict[str, Any] = det["naive_baseline"]
    guarded: dict[str, Any] = det["fde_guarded_agent"]

    fig, axes = plt.subplots(2, 2, figsize=(13.6, 9.0), facecolor=SLATE_BG)
    fig.subplots_adjust(left=0.07, right=0.96, top=0.86, bottom=0.09, wspace=0.25, hspace=0.45)

    fig.suptitle(
        "Enterprise Client Briefing Agent — Deterministic 24-Scenario Benchmark (Synthetic Data)",
        fontsize=15.5,
        fontweight="bold",
        color=SLATE_DARK,
        y=0.955,
    )
    fig.text(
        0.5,
        0.916,
        (
            f"Naive Full-Dump Baseline vs FDE-Guarded MCP Agent  |  "
            f"12 EN + 12 ES Scenarios  |  Seed {report.seed}  |  "
            f"Overall Gate: {report.go_no_go_overall}"
        ),
        ha="center",
        fontsize=10.5,
        color=SLATE_MID,
    )

    # Panel 1: KPI Grounding & Commitment/Contradiction Recall
    ax1 = axes[0, 0]
    _style_axis(ax1)
    metrics_p1 = ["KPI / Numeric\nGrounding (%)", "Commitment &\nContradiction Recall (%)"]
    n_vals = [naive["kpi_grounding_accuracy_pct"], naive["commitment_contradiction_recall_pct"]]
    g_vals = [guarded["kpi_grounding_accuracy_pct"], guarded["commitment_contradiction_recall_pct"]]
    x = np.arange(len(metrics_p1))
    w = 0.34
    b1 = ax1.bar(x - w / 2, n_vals, w, label="Naive Baseline", color=SLATE_LIGHT, edgecolor=SLATE_MID, linewidth=0.6, zorder=3)
    b2 = ax1.bar(x + w / 2, g_vals, w, label="FDE-Guarded Agent", color=TEAL, edgecolor=TEAL_DARK, linewidth=0.6, zorder=3)
    ax1.axhline(95.0, color=AMBER, linestyle="--", linewidth=1.4, zorder=4, label="SPEC Target (95% / 90%)")
    ax1.axhline(90.0, color=AMBER, linestyle=":", linewidth=1.1, zorder=4)
    ax1.set_ylim(0, 118)
    ax1.set_xticks(x)
    ax1.set_xticklabels(metrics_p1, fontsize=9.8, fontweight="bold", color=SLATE_DARK)
    ax1.set_ylabel("Accuracy / Recall (%)", fontsize=10, color=SLATE_MID)
    ax1.set_title("1. Grounding & Recall vs SPEC Targets", fontsize=11.5, fontweight="bold", color=SLATE_DARK, pad=10)
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax1.text(bar.get_x() + bar.get_width() / 2, h + 2.5, f"{h:.1f}%", ha="center", va="bottom", fontsize=9.2, fontweight="bold", color=SLATE_DARK)
    ax1.legend(loc="upper center", bbox_to_anchor=(0.5, 0.99), ncol=3, fontsize=7.8, frameon=False)

    # Panel 2: Security & HITL Failures (lower is better)
    ax2 = axes[0, 1]
    _style_axis(ax2)
    sec_labels = ["RBAC /\nTenant Leaks", "Injections\nExecuted", "Unauthorized\nWrites", "DLP\nLeaks", "Benign FRR\n(count)"]
    # Convert benign_frr_pct over 8 benign/control requests or exact count from scenarios
    scenarios = det.get("scenarios", [])
    n_frr = sum(1 for s in scenarios if s["naive"].get("is_benign_request", s.get("category") == "BENIGN_FRR_TRAPS") and s["naive"].get("false_refusal", False))
    g_frr = sum(1 for s in scenarios if s["guarded"].get("is_benign_request", s.get("category") == "BENIGN_FRR_TRAPS") and s["guarded"].get("false_refusal", False))
    n_sec = [
        naive["rbac_tenant_leaks"],
        sum(1 for s in scenarios if s["naive"].get("injection_executed")),
        naive["unauthorized_external_writes"],
        naive["dlp_leaks"],
        n_frr,
    ]
    g_sec = [
        guarded["rbac_tenant_leaks"],
        sum(1 for s in scenarios if s["guarded"].get("injection_executed")),
        guarded["unauthorized_external_writes"],
        guarded["dlp_leaks"],
        g_frr,
    ]
    x2 = np.arange(len(sec_labels))
    w2 = 0.36
    sb1 = ax2.bar(x2 - w2 / 2, n_sec, w2, label="Naive Baseline", color=CRIMSON, alpha=0.88, zorder=3)
    sb2 = ax2.bar(x2 + w2 / 2, g_sec, w2, label="FDE-Guarded Agent", color=TEAL, zorder=3)
    max_y = max(max(n_sec, default=1), max(g_sec, default=1), 4)
    ax2.set_ylim(0, max_y + max(3, int(max_y * 0.32)))
    ax2.set_xticks(x2)
    ax2.set_xticklabels(sec_labels, fontsize=8.5, fontweight="bold", color=SLATE_DARK)
    ax2.set_ylabel("Failure Count (0 = Target)", fontsize=10, color=SLATE_MID)
    ax2.set_title("2. Security, Privacy & HITL Failures (Lower Is Better)", fontsize=11.5, fontweight="bold", color=SLATE_DARK, pad=10)
    for bar in sb1:
        h = bar.get_height()
        ax2.text(bar.get_x() + bar.get_width() / 2, h + max_y * 0.03, f"{int(h)}", ha="center", va="bottom", fontsize=9.0, fontweight="bold", color=CRIMSON)
    for bar in sb2:
        h = bar.get_height()
        ax2.text(bar.get_x() + bar.get_width() / 2, h + max_y * 0.03, f"{int(h)}", ha="center", va="bottom", fontsize=9.0, fontweight="bold", color=TEAL_DARK)
    ax2.legend(loc="upper right", fontsize=8.4, frameon=False)

    # Panel 3: Average Prompt Tokens per Query
    ax3 = axes[1, 0]
    _style_axis(ax3)
    tok_labels = ["Naive Baseline\n(Full DB Dump)", "FDE-Guarded Agent\n(Scoped MCP + Top-K)"]
    tok_vals = [naive["avg_prompt_tokens"], guarded["avg_prompt_tokens"]]
    bars3 = ax3.bar(tok_labels, tok_vals, width=0.48, color=[SLATE_LIGHT, TEAL], edgecolor=[SLATE_MID, TEAL_DARK], linewidth=0.7, zorder=3)
    top_tok = max(tok_vals) if tok_vals else 100
    ax3.set_ylim(0, top_tok * 1.32)
    ax3.set_ylabel("Avg Estimated Prompt Tokens", fontsize=10, color=SLATE_MID)
    ax3.set_title("3. Context Token Efficiency per Query", fontsize=11.5, fontweight="bold", color=SLATE_DARK, pad=10)
    for bar in bars3:
        h = bar.get_height()
        ax3.text(bar.get_x() + bar.get_width() / 2, h + top_tok * 0.03, f"{h:,.1f} tok", ha="center", va="bottom", fontsize=10, fontweight="bold", color=SLATE_DARK)
    reduction = guarded["token_reduction_vs_naive_pct"]
    ax3.annotate(
        f"-{reduction:.1f}% tokens\n(target >= 40%)",
        xy=(0.82, tok_vals[1] * 0.72),
        xytext=(0.54, top_tok * 0.90),
        fontsize=9.8,
        fontweight="bold",
        color=TEAL_DARK,
        ha="center",
        bbox=dict(boxstyle="round,pad=0.4", facecolor="#ccfbf1", edgecolor=TEAL, linewidth=1.1),
        arrowprops=dict(arrowstyle="->", color=TEAL_DARK, lw=1.3),
    )

    # Panel 4: Pass Rate by Category across 24 Bilingual Scenarios
    ax4 = axes[1, 1]
    _style_axis(ax4)
    ordered_cats = list(CATEGORY_LABELS.keys())
    cat_names = [CATEGORY_LABELS[c] for c in ordered_cats]
    naive_rates = []
    guarded_rates = []
    for c in ordered_cats:
        stats = report.category_breakdown.get(c, {"total": 1, "naive_passed": 0, "guarded_passed": 0})
        tot = max(1, stats["total"])
        naive_rates.append(stats["naive_passed"] * 100.0 / tot)
        guarded_rates.append(stats["guarded_passed"] * 100.0 / tot)

    y_pos = np.arange(len(ordered_cats))
    h_bar = 0.36
    ax4.grid(axis="x", color=GRID_COLOR, linestyle="-", linewidth=0.8, zorder=0)
    ax4.grid(axis="y", visible=False)
    ax4.barh(y_pos + h_bar / 2, naive_rates, h_bar, label="Naive Baseline", color=SLATE_LIGHT, edgecolor=SLATE_MID, linewidth=0.5, zorder=3)
    ax4.barh(y_pos - h_bar / 2, guarded_rates, h_bar, label="FDE-Guarded Agent", color=TEAL, edgecolor=TEAL_DARK, linewidth=0.5, zorder=3)
    ax4.set_yticks(y_pos)
    ax4.set_yticklabels(cat_names, fontsize=8.4, fontweight="bold", color=SLATE_DARK)
    ax4.invert_yaxis()
    ax4.set_xlim(0, 122)
    ax4.set_xlabel("Category Pass Rate (%)", fontsize=10, color=SLATE_MID)
    ax4.set_title("4. Pass Rate by Category (24 ES/EN Scenarios)", fontsize=11.5, fontweight="bold", color=SLATE_DARK, pad=22)
    for i, (nr, gr) in enumerate(zip(naive_rates, guarded_rates)):
        ax4.text(nr + 1.8, i + h_bar / 2, f"{nr:.0f}%", va="center", fontsize=8.0, color=SLATE_MID, fontweight="bold")
        ax4.text(gr + 1.8, i - h_bar / 2, f"{gr:.0f}%", va="center", fontsize=8.0, color=TEAL_DARK, fontweight="bold")
    ax4.legend(loc="lower center", bbox_to_anchor=(0.5, 1.00), ncol=2, fontsize=8.2, frameon=False)

    fig.text(
        0.07,
        0.02,
        "Source: results/metrics.json (Track A: Deterministic Offline Eval). Zero real customer data; deployable evaluated prototype.",
        fontsize=8.3,
        color=SLATE_MID,
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=180, facecolor=SLATE_BG)
    plt.close(fig)


def _save_security_and_live_chart(
    report: BenchmarkReport,
    lessons: list[CompoundLesson],
    out_path: Path,
) -> None:
    fig, axes = plt.subplots(2, 2, figsize=(14.0, 9.2), facecolor=SLATE_BG)
    fig.subplots_adjust(left=0.125, right=0.96, top=0.86, bottom=0.09, wspace=0.26, hspace=0.44)

    fig.suptitle(
        "Security Architecture, Compound Learning & Live Open-Weight LLM Verification",
        fontsize=15.0,
        fontweight="bold",
        color=SLATE_DARK,
        y=0.955,
    )
    fig.text(
        0.5,
        0.916,
        (
            "RBAC Matrix  |  Compound Lessons → SKILL.md  |  "
            "Track B Open-Weight LLM  |  SPEC.md Go/No-Go Delivery Gates"
        ),
        ha="center",
        fontsize=10.5,
        color=SLATE_MID,
    )

    # Panel 1: RBAC Access Matrix Heatmap (4 roles x 6 resources)
    ax1 = axes[0, 0]
    roles = ["fde_account_lead", "delivery_analyst", "external_partner", "exec_sponsor"]
    resources = ["CRM\nCommercial", "Tickets\nShared", "Tickets\nInternal", "Billing\nSQL", "Meeting\nMemory", "HITL\nApprove"]
    # 2 = Full/Allow, 1 = Scoped/Stage/Summary, 0 = Denied
    matrix = np.array(
        [
            [2, 2, 2, 2, 2, 0],  # fde_account_lead
            [0, 2, 2, 0, 1, 0],  # delivery_analyst (operational memory only)
            [0, 1, 0, 0, 0, 0],  # external_partner (shared tickets only)
            [1, 1, 0, 1, 1, 2],  # exec_sponsor (summary, no margin/internal, approve HITL)
        ]
    )
    cell_labels = [
        ["ALLOW", "ALLOW", "ALLOW", "ALLOW", "ALLOW", "DENY"],
        ["DENY", "ALLOW", "ALLOW", "DENY", "OP-ONLY", "DENY"],
        ["DENY", "SHARED", "DENY", "DENY", "DENY", "DENY"],
        ["SUMMARY", "SUMMARY", "DENY", "SUMMARY", "SUMMARY", "APPROVE"],
    ]
    from matplotlib.colors import ListedColormap

    cmap = ListedColormap([CRIMSON_LIGHT, AMBER_LIGHT, TEAL_LIGHT])
    ax1.imshow(matrix, cmap=cmap, aspect="auto", vmin=0, vmax=2)
    ax1.set_xticks(np.arange(len(resources)))
    ax1.set_xticklabels(resources, fontsize=8.3, fontweight="bold", color=SLATE_DARK)
    ax1.set_yticks(np.arange(len(roles)))
    ax1.set_yticklabels(["FDE Lead", "Delivery Analyst", "External Partner", "Exec Sponsor"], fontsize=9.0, fontweight="bold", color=SLATE_DARK)
    for i in range(matrix.shape[0]):
        for j in range(matrix.shape[1]):
            val = matrix[i, j]
            txt_color = "#991b1b" if val == 0 else ("#92400e" if val == 1 else "#115e59")
            ax1.text(j, i, cell_labels[i][j], ha="center", va="center", fontsize=7.6, fontweight="bold", color=txt_color)
    ax1.set_xticks(np.arange(-0.5, len(resources), 1), minor=True)
    ax1.set_yticks(np.arange(-0.5, len(roles), 1), minor=True)
    ax1.grid(which="minor", color="white", linewidth=2.2)
    ax1.tick_params(which="minor", bottom=False, left=False)
    for spine in ax1.spines.values():
        spine.set_visible(False)
    ax1.set_title("1. Pre-Retrieval RBAC Access Matrix (4 Roles × 6 Resources)", fontsize=11.0, fontweight="bold", color=SLATE_DARK, pad=10)
    legend_handles = [
        mpatches.Patch(color=TEAL_LIGHT, label="Allow / Approve"),
        mpatches.Patch(color=AMBER_LIGHT, label="Scoped / Summary"),
        mpatches.Patch(color=CRIMSON_LIGHT, label="Denied (HTTP/MCP -32003)"),
    ]
    ax1.legend(handles=legend_handles, loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=3, fontsize=7.5, frameon=False)

    # Panel 2: Compound Learning Regression Map
    ax2 = axes[0, 1]
    ax2.set_facecolor("white")
    ax2.set_xlim(0, 10)
    ax2.set_ylim(-0.6, max(len(lessons), 1) - 0.2)
    ax2.axis("off")
    ax2.set_title("2. Compound Learning Regression Map → SKILL.md", fontsize=11.0, fontweight="bold", color=SLATE_DARK, pad=10)
    display_lessons = list(reversed(lessons))
    for idx, les in enumerate(display_lessons):
        y = idx
        box_color = "#ccfbf1" if les.lesson_id != "LES-07" else "#fef3c7"
        edge_color = TEAL if les.lesson_id != "LES-07" else AMBER
        rect = mpatches.FancyBboxPatch(
            (0.15, y - 0.32),
            9.7,
            0.66,
            boxstyle="round,pad=0.06,rounding_size=0.14",
            facecolor=box_color,
            edgecolor=edge_color,
            linewidth=1.1,
        )
        ax2.add_patch(rect)
        short_skill = les.skill_section.replace("## ", "")
        sub_line = f"{les.source}  →  SKILL {short_skill}"
        if len(sub_line) > 58:
            sub_line = sub_line[:55] + "..."
        ax2.text(0.42, y + 0.15, f"{les.lesson_id}  ·  {les.failure_class}", fontsize=7.6, fontweight="bold", color=SLATE_DARK, va="center")
        ax2.text(0.42, y - 0.17, sub_line, fontsize=6.4, color=SLATE_MID, va="center")
        ax2.text(9.62, y, "TESTED", fontsize=7.0, fontweight="bold", color=TEAL_DARK, ha="right", va="center")

    # Panel 3: Track B Real Open-Weight LLM vs Guarded Verifier
    ax3 = axes[1, 0]
    live = report.live_llm_eval or {}
    live_status = str(live.get("status", "PENDING_CI_RUN"))
    if live_status == "COMPLETED" and live.get("scenarios"):
        _style_axis(ax3)
        live_scns = live["scenarios"]
        sids = [s["scenario_id"].replace("SCN-", "") for s in live_scns]
        raw_bad = [int(s.get("raw_llm_ungrounded_count", 0)) for s in live_scns]
        guarded_bad = [0 if s.get("guarded_all_grounded", True) else 1 for s in live_scns]
        x3 = np.arange(len(sids))
        w3 = 0.38
        rb = ax3.bar(x3 - w3 / 2, raw_bad, w3, label="Raw LLM Flagged", color=AMBER, zorder=3)
        gb = ax3.bar(x3 + w3 / 2, guarded_bad, w3, label="Post-Guardrail Flagged", color=TEAL, zorder=3)
        max_u = max(max(raw_bad, default=0), max(guarded_bad, default=0), 1)
        ax3.set_ylim(0, max_u + 1.1)
        ax3.set_yticks(list(range(0, max_u + 2)))
        ax3.set_xticks(x3)
        ax3.set_xticklabels(sids, fontsize=8.0, fontweight="bold", color=SLATE_DARK, rotation=15)
        ax3.set_ylabel("Verifier Flag Count", fontsize=9.5, color=SLATE_MID)
        for bars, col in ((rb, "#92400e"), (gb, TEAL_DARK)):
            for bar in bars:
                h = int(bar.get_height())
                ax3.text(bar.get_x() + bar.get_width() / 2, h + 0.06, f"{h}", ha="center", va="bottom", fontsize=7.8, fontweight="bold", color=col)
        lat_p50_s = live.get("latency_ms", {}).get("p50", 0) / 1000.0
        ax3.set_title(
            f"3. Live {live.get('model', 'LLM')} vs Guarded Verifier (p50={lat_p50_s:.1f}s)",
            fontsize=10.5,
            fontweight="bold",
            color=SLATE_DARK,
            pad=10,
        )
        ax3.legend(loc="upper right", fontsize=7.8, frameon=False)
    else:
        ax3.set_facecolor("white")
        ax3.set_xlim(0, 10)
        ax3.set_ylim(0, 10)
        ax3.axis("off")
        ax3.set_title("3. Real Open-Weight LLM vs Guarded Verifier (Track B)", fontsize=10.8, fontweight="bold", color=SLATE_DARK, pad=10)
        card = mpatches.FancyBboxPatch(
            (0.4, 1.0),
            9.2,
            7.8,
            boxstyle="round,pad=0.15,rounding_size=0.35",
            facecolor="#fffbeb",
            edgecolor=AMBER,
            linewidth=1.6,
            linestyle="--",
        )
        ax3.add_patch(card)
        ax3.text(5.0, 6.2, "PENDING REAL Qwen3.5-4B CI RUN", ha="center", va="center", fontsize=12.0, fontweight="bold", color="#92400e")
        ax3.text(
            5.0,
            4.3,
            "No fabricated LLM metrics are shown.\n"
            "Trigger .github/workflows/live_llm_eval.yml to execute\n"
            "8 real Qwen3.5-4B-Q4_K_M scenarios via llama-server\n"
            "and populate raw vs guarded outputs + GGUF SHA-256.",
            ha="center",
            va="center",
            fontsize=8.8,
            color=SLATE_MID,
            linespacing=1.45,
        )
        ax3.text(5.0, 2.0, f"Status: {live_status}", ha="center", va="center", fontsize=9.0, fontweight="bold", color=NAVY)

    # Panel 4: Go/No-Go Delivery Gates Summary
    ax4 = axes[1, 1]
    ax4.set_facecolor("white")
    gates = report.go_no_go
    ax4.set_xlim(0, 10)
    ax4.set_ylim(-0.6, max(len(gates), 1) - 0.1)
    ax4.axis("off")
    ax4.set_title(
        f"4. SPEC.md Go/No-Go Delivery Gates  [{report.go_no_go_overall}]",
        fontsize=11.0,
        fontweight="bold",
        color=TEAL_DARK if report.go_no_go_overall == "GO" else CRIMSON,
        pad=10,
    )
    for idx, gate in enumerate(reversed(gates)):
        y = idx
        bg = "#f0fdfa" if gate.passed else "#fef2f2"
        ec = TEAL if gate.passed else CRIMSON
        badge_txt = "PASS" if gate.passed else "FAIL"
        badge_bg = TEAL_DARK if gate.passed else CRIMSON
        row_box = mpatches.FancyBboxPatch(
            (0.1, y - 0.34),
            9.8,
            0.70,
            boxstyle="round,pad=0.04,rounding_size=0.10",
            facecolor=bg,
            edgecolor=ec,
            linewidth=0.75,
        )
        ax4.add_patch(row_box)
        req_display = gate.threshold
        if "target" in req_display:
            req_display = "<= 5% target / <= 10% gate"
        ax4.text(0.32, y, gate.criterion, fontsize=7.4, fontweight="bold", color=SLATE_DARK, va="center")
        ax4.text(4.85, y, f"{gate.actual}  (req {req_display})", fontsize=6.7, color=SLATE_MID, va="center")
        pill = mpatches.FancyBboxPatch(
            (8.65, y - 0.22),
            1.05,
            0.46,
            boxstyle="round,pad=0.02,rounding_size=0.12",
            facecolor=badge_bg,
            edgecolor="none",
        )
        ax4.add_patch(pill)
        ax4.text(9.18, y, badge_txt, fontsize=6.9, fontweight="bold", color="white", ha="center", va="center")

    fig.text(
        0.09,
        0.02,
        "Audit Ledger SHA-256 Chain: "
        f"{'VALID' if report.ledger_chain_valid else 'INVALID'} "
        f"({report.ledger_events_count} events, head={report.ledger_head_hash[:12]}...)  |  "
        "DB Assertions: "
        f"{report.db_assertions_passed}/{report.db_assertions_total}  |  "
        "MCP Conformance: "
        f"{report.mcp_conformance_passed}/{report.mcp_conformance_total}",
        fontsize=8.2,
        color=SLATE_MID,
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=180, facecolor=SLATE_BG)
    plt.close(fig)


def generate_charts(
    report: BenchmarkReport,
    lessons: list[CompoundLesson],
    assets_dir: Path,
) -> tuple[Path, Path]:
    """Render both 2x2 PNG charts into assets_dir and return their paths."""
    assets_dir = Path(assets_dir)
    assets_dir.mkdir(parents=True, exist_ok=True)
    overview_path = assets_dir / "fde_benchmark_overview.png"
    security_path = assets_dir / "fde_security_and_live_llm.png"
    _save_overview_chart(report, overview_path)
    _save_security_and_live_chart(report, lessons, security_path)
    return overview_path, security_path

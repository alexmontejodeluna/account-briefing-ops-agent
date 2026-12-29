# AGENTS.md — Multi-Agent Roles, Permissions & Boundaries

This repository was built using coordinated, role-scoped AI agents operating in **isolated git worktrees** with explicit review and privacy boundaries.

| Agent Role | Branch / Worktree | Write Scope | Forbidden Actions |
| --- | --- | --- | --- |
| `builder-mcp-data` | `agent/mcp-data-security` | `pyproject.toml`, `src/briefing_ops/{__init__,models}.py`, `data/`, `security/`, `governance/`, `mcp/`, `tests/test_db_mcp_security.py` | Touching `SPEC.md`/`DECISIONS.md`, pushing to `main`, exposing secrets/local paths |
| `builder-agent-memory` | `agent/briefing-memory-agent` | `src/briefing_ops/{memory,agent,compound}/`, `tests/test_agent_memory_compound.py` | Weakening RBAC/HITL gates, editing PR #3 files, mocking live-LLM metrics as real |
| `builder-skill-ci` | `agent/skill-workbench` | `skills/`, `docs/video_script_2_3min.md`, `scripts/run_external_validation.py`, `.github/workflows/`, `tests/test_skill_standalone.py` | Adding external package deps to standalone skill script, modifying `src/` |
| `builder-eval-demo` | `agent/evals-api-demo` | `src/briefing_ops/{evals,reporting,web,api,cli}/`, `assets/`, `docs/index.html`, `results/`, `README.md`, `REVIEW_NOTES.md`, `tests/test_evals_api_demo.py` | Editing git history, claiming live production usage, hiding failed scenarios |
| `security-auditor` | Read-only across PR diffs | None (read-only comments/findings) | Writing code directly, fabricating issues, skipping real edge-case checks |
| `external-validator` | GitHub Actions `ubuntu-latest` (`Qwen3.5-4B-Q4_K_M`, Alibaba/Qwen) | Artifact output only (`results/external_validation_raw.json`, `results/live_llm_metrics.json`) | Altering repo history, self-approving without human/coordinator triage |

## Global Guardrails for Every Agent

1. **No direct pushes to `main`:** Every change enters via branch + pull request with review notes.
2. **Privacy & secret gate:** Run private scanner before every push; `TOTAL_HITS=0` is mandatory. Never commit API keys, personal emails, phone numbers, or local user paths.
3. **Honesty:** Label synthetic data explicitly, separate deterministic offline results from real-LLM evaluations, and use `"deployable evaluated prototype"` / `"prototipo evaluado"` (never `"production-grade"` without real users).
4. **Escalation:** If the same issue fails 3 attempts, stop and escalate to the human owner.
5. **Cleanup:** Always remove `.tmp_pytest` before committing; keep worktrees outside the repository directory.

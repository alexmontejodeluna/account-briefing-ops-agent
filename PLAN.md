# PLAN.md — Multi-Agent Delivery Plan

> Committed **before** implementation code. Maps workstreams to isolated git worktrees, dependencies, PR reviews, and verification gates.

## Workstream Sequence & Dependencies

```text
main (SPEC.md -> PLAN.md, AGENTS.md, DECISIONS.md)
  │
  └── PR #1: agent/mcp-data-security       [Worktree: mcp-data]
        (pyproject, models, SQLite DB, RBAC, SQL guard, DLP, HITL, SHA-256 ledger, MCP 2.0)
        └── Security audit -> real fixes if any -> merge to main
              │
              ├── PR #2: agent/briefing-memory-agent  [Worktree: briefing-memory]  (PARALLEL)
              │     (pre-RBAC hybrid retriever, OpenAI-compatible LLM client, orchestrator, compound learning)
              │
              └── PR #3: agent/skill-workbench        [Worktree: skill-workbench]  (PARALLEL)
                    (standalone SKILL.md + CLI verifier, checklists, video script, CI + live-LLM workflow)
                    └── Parallel security audits -> real fixes if any -> merge PR #2 & PR #3 to main
                          │
                          └── PR #4: agent/evals-api-demo  [Worktree: evals-demo]
                                (24-scenario benchmark, live-LLM runner, FastAPI, CLI, PNGs, offline HTML5 demo, README, REVIEW_NOTES)
                                └── Audit -> CI green -> merge to main
                                      │
                                      └── GitHub Actions: live_llm_eval.yml (real Qwen3.5-4B on ubuntu-latest)
                                            │
                                            └── PR #5: agent/live-llm-validation  [Worktree: live-val]
                                                  (apply valid external-validation fixes, commit real Qwen3.5-4B metrics, EXTERNAL_VALIDATION.md, regen charts/demo/README)
                                                  └── CI green -> merge to main
                                                        │
                                                        └── Clean-clone test -> visual review -> TOTAL_HITS=0 scan -> STOP 2
```

## Verification Gates

1. **Per PR:** Targeted `pytest --basetemp=.tmp_pytest -v`, remove `.tmp_pytest`, `scan_repo.py` returns `TOTAL_HITS=0`, independent `fde_security_auditor` review, fixes committed on the PR branch with regression tests.
2. **On `main`:** GitHub Actions `tests.yml` (Python `3.11` & `3.12`) runs `ruff`, `pytest`, `briefing-ops verify-saved`, and standalone clean-directory skill test.
3. **Real LLM & Cross-Provider Validation:** `live_llm_eval.yml` runs real `Qwen3.5-4B-Q4_K_M` (`unsloth/Qwen3.5-4B-GGUF`, Alibaba/Qwen) via `llama-server` on `ubuntu-latest`, uploading real metrics and external code-review JSON artifacts.
4. **Stop 2 Gate:** Repo remains **PRIVATE** until explicit user approval at Stop 2 after reviewing results, `DECISIONS.md`, `REVIEW_NOTES.md`, `EXTERNAL_VALIDATION.md`, `TOTAL_HITS=0` scan report, and LinkedIn draft.

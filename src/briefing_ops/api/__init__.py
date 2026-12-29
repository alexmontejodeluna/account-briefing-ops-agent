"""FastAPI service exposing account-briefing-ops MCP, briefing, HITL, memory, evals, and audit APIs."""
from __future__ import annotations

from briefing_ops.api.app import app, create_app

__all__ = ["app", "create_app"]

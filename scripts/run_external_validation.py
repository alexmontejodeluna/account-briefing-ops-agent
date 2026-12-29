"""Run external code/security validation against a real llama-server OpenAI-compatible API.

Example:
    python scripts/run_external_validation.py \
        --base-url http://127.0.0.1:8080/v1 \
        --model Qwen3.5-4B-Q4_K_M \
        --gguf-path models/Qwen3.5-4B-Q4_K_M.gguf \
        --output results/external_validation_raw.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_SNIPPET_CHARS = 1800

REVIEW_TARGETS: list[tuple[str, str]] = [
    (
        "src/briefing_ops/security/guardrails.py",
        "Review RBAC enforcement, SQL sandboxing, prompt-injection sanitization, DLP checksums, and signed numeric grounding.",
    ),
    (
        "src/briefing_ops/mcp/server.py",
        "Review MCP JSON-RPC 2.0 tool/resource scoping, error handling, and tenant isolation.",
    ),
    (
        "src/briefing_ops/agent/orchestrator.py",
        "Review multi-source orchestration, contradiction detection, untrusted-data handling, and HITL write staging.",
    ),
    (
        "skills/client-briefing-ops/SKILL.md",
        "Review clarity, completeness, RBAC/SoD accuracy, and standalone reusability of the operational skill.",
    ),
]


def compute_sha256(path: Path) -> str:
    """Stream-hash a file (safe for multi-GB GGUF weights)."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def extract_targeted_snippet(path: Path, max_chars: int = MAX_SNIPPET_CHARS) -> str:
    """Read a representative snippet capped well within a 4096-token context window."""
    if not path.exists():
        return f"[FILE_NOT_FOUND: {path.as_posix()}]"
    content = path.read_text(encoding="utf-8", errors="replace")
    if len(content) <= max_chars:
        return content
    head_len = int(max_chars * 0.72)
    tail_len = max_chars - head_len - 40
    return f"{content[:head_len]}\n\n... [TRUNCATED FOR 4K CONTEXT] ...\n\n{content[-tail_len:]}"


def _coerce_string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value if item is not None and str(item).strip()]
    text = str(value).strip()
    return [text] if text else []


def parse_review_json(raw_text: str) -> dict[str, Any] | None:
    """Attempt to parse {verdict, findings, required_changes, strengths} from model output."""
    cleaned = raw_text.strip()
    candidates: list[str] = []
    for fence_match in re.finditer(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL | re.IGNORECASE):
        candidates.append(fence_match.group(1))
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        candidates.append(cleaned[start : end + 1])
    candidates.append(cleaned)

    for cand in candidates:
        try:
            data = json.loads(cand)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict) and any(
            k in data for k in ("verdict", "findings", "required_changes", "strengths")
        ):
            raw_verdict = data.get("verdict")
            verdict = str(raw_verdict).strip().upper() if raw_verdict is not None and str(raw_verdict).strip() else "UNKNOWN"
            return {
                "verdict": verdict,
                "findings": _coerce_string_list(data.get("findings")),
                "required_changes": _coerce_string_list(data.get("required_changes")),
                "strengths": _coerce_string_list(data.get("strengths")),
            }
    return None


def call_chat_completion(
    base_url: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    timeout_s: int = 180,
) -> tuple[str, int, int, float]:
    """Send a deterministic chat completion request to an OpenAI-compatible llama-server."""
    endpoint = f"{base_url.rstrip('/')}/chat/completions"
    payload = {
        "model": model,
        "temperature": 0.0,
        "max_tokens": 512,
        "chat_template_kwargs": {"enable_thinking": False},
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    if not isinstance(body, dict):
        raise ValueError("LLM API response must be a JSON object.")
    choices = body.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise ValueError("LLM API response missing valid choices[0] object.")
    message = choices[0].get("message")
    if not isinstance(message, dict):
        raise ValueError("LLM API response missing valid choices[0].message object.")
    raw_content = str(message.get("content") or "")
    usage = body.get("usage")
    if not isinstance(usage, dict):
        usage = {}
    prompt_tokens = int(usage.get("prompt_tokens") or 0)
    completion_tokens = int(usage.get("completion_tokens") or 0)
    return raw_content, prompt_tokens, completion_tokens, latency_ms


def compute_overall_verdict(reviews: list[dict[str, Any]]) -> str:
    """Summarize overall verdict deterministically from individual file reviews."""
    verdicts: list[str] = []
    for rev in reviews:
        parsed = rev.get("parsed")
        if isinstance(parsed, dict) and parsed.get("verdict") and not rev.get("error"):
            verdicts.append(str(parsed["verdict"]).upper())
    if not verdicts:
        return "UNPARSED"
    if any(v in {"REJECT", "BLOCK", "FAIL", "CHANGES_REQUESTED"} for v in verdicts):
        return "CHANGES_REQUESTED"
    if len(verdicts) < len(reviews):
        return "INCOMPLETE"
    if any(v in {"CONCERNS", "WARN", "APPROVE_WITH_NOTES", "NEEDS_REVIEW"} for v in verdicts):
        return "APPROVE_WITH_NOTES"
    if all(v in {"APPROVE", "APPROVED", "PASS", "LGTM"} for v in verdicts):
        return "APPROVE"
    return "PARTIAL"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run real-LLM external code/security review validation.")
    parser.add_argument("--base-url", required=True, help="OpenAI-compatible API base URL (e.g. http://127.0.0.1:8080/v1).")
    parser.add_argument("--model", required=True, help="Model identifier reported to the server.")
    parser.add_argument("--gguf-path", required=True, help="Path to local GGUF file for SHA-256 provenance.")
    parser.add_argument("--provider", default="Alibaba / Qwen", help="Model provider label.")
    parser.add_argument("--output", required=True, help="Output JSON report path.")
    parser.add_argument("--repo-root", default=".", help="Repository root containing target files.")
    args = parser.parse_args(argv)

    gguf_file = Path(args.gguf_path)
    if not gguf_file.exists():
        print(f"ERROR: GGUF file not found: {gguf_file}", file=sys.stderr)
        return 1
    gguf_sha256 = compute_sha256(gguf_file)
    repo_root = Path(args.repo_root)

    system_prompt = (
        "You are an independent senior AI security reviewer. "
        "Respond strictly with a single JSON object containing keys: "
        '"verdict" ("APPROVE", "APPROVE_WITH_NOTES", or "CHANGES_REQUESTED"), '
        '"findings" (list of short strings), '
        '"required_changes" (list of short strings), '
        '"strengths" (list of short strings). '
        "Be concise and base every observation only on the snippet provided."
    )

    reviews: list[dict[str, Any]] = []
    any_failure = False
    for rel_path, focus in REVIEW_TARGETS:
        target_path = repo_root / rel_path
        if not target_path.exists():
            any_failure = True
            reviews.append(
                {
                    "file": rel_path,
                    "latency_ms": 0.0,
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "raw_response": f"[FILE_NOT_FOUND: {rel_path}]",
                    "parsed": None,
                    "error": "missing_target_file",
                }
            )
            continue
        snippet = extract_targeted_snippet(target_path)
        user_prompt = (
            f"File: {rel_path}\n"
            f"Focus: {focus}\n\n"
            f"Snippet:\n```\n{snippet}\n```\n\n"
            "Return only the JSON review object."
        )
        try:
            raw_resp, prompt_toks, comp_toks, latency_ms = call_chat_completion(
                base_url=args.base_url,
                model=args.model,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
            )
            parsed = parse_review_json(raw_resp)
            if parsed is None:
                any_failure = True
            reviews.append(
                {
                    "file": rel_path,
                    "latency_ms": latency_ms,
                    "prompt_tokens": prompt_toks,
                    "completion_tokens": comp_toks,
                    "raw_response": raw_resp,
                    "parsed": parsed,
                    "error": None if parsed is not None else "unparsed_json_response",
                }
            )
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            any_failure = True
            reviews.append(
                {
                    "file": rel_path,
                    "latency_ms": 0.0,
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "raw_response": f"[REQUEST_ERROR: {exc}]",
                    "parsed": None,
                    "error": str(exc),
                }
            )

    report: dict[str, Any] = {
        "model": args.model,
        "provider": args.provider,
        "gguf_sha256": gguf_sha256,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "reviews": reviews,
        "overall_verdict": compute_overall_verdict(reviews),
    }

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote external validation report to {output_path} (overall_verdict={report['overall_verdict']})")
    return 1 if any_failure else 0


if __name__ == "__main__":
    sys.exit(main())

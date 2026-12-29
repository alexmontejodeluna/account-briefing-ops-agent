"""OpenAI-compatible httpx LLM client supporting llama-server, Ollama, vLLM, and OpenAI endpoints."""
from __future__ import annotations

import ipaddress
import json
import math
import re
import threading
import time
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx
from pydantic import BaseModel

_JSON_FENCE_RE = re.compile(r"```json\s*([\s\S]*?)```", re.IGNORECASE)
_ANY_FENCE_RE = re.compile(r"```(?:[A-Za-z0-9_-]+)?\s*([\s\S]*?)```")
_MAX_RETRIES = 2
_TRANSIENT_STATUS_CODES = {429, 500, 502, 503, 504}


class LLMClientError(RuntimeError):
    """Raised when an OpenAI-compatible LLM request fails or returns malformed output."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class LLMCompletionResult(BaseModel):
    content: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    latency_ms: float


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Invalid non-standard JSON constant: {token}")


def _is_loopback_host(hostname: str) -> bool:
    host = hostname.strip().lower().rstrip(".")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _parse_token_count(usage: dict[str, Any], key: str) -> int:
    val = usage.get(key)
    if val is None:
        return 0
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise LLMClientError(f"LLM response contains invalid usage.{key}: {val!r}")
    return val


def extract_json_object(text: str) -> dict[str, Any]:
    """Extract a JSON object from raw model output, preferring ```json fences over untagged fences."""
    if not text or not text.strip():
        raise LLMClientError("Cannot extract JSON object from empty LLM response.")

    json_fences = [m.group(1).strip() for m in _JSON_FENCE_RE.finditer(text) if m.group(1).strip()]
    other_fences = [
        m.group(1).strip()
        for m in _ANY_FENCE_RE.finditer(text)
        if m.group(1).strip() and m.group(1).strip() not in json_fences
    ]
    candidates: list[str] = [*json_fences, *other_fences, text.strip()]

    for candidate in candidates:
        try:
            parsed = json.loads(candidate, parse_constant=_reject_json_constant)
            if isinstance(parsed, dict):
                return parsed
        except (ValueError, json.JSONDecodeError):
            pass

    decoder = json.JSONDecoder(parse_constant=_reject_json_constant)
    for match in re.finditer(r"\{", text):
        try:
            parsed, _ = decoder.raw_decode(text[match.start() :])
            if isinstance(parsed, dict):
                return parsed
        except (ValueError, json.JSONDecodeError):
            continue

    raise LLMClientError("No valid JSON object found in LLM response.")


class OpenAICompatibleLLMClient:
    """Minimal httpx client for `/chat/completions` with zero hardcoded keys and bounded retries."""

    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str | None = None,
        timeout_s: float = 120.0,
        retry_backoff_s: float = 0.05,
        extra_body: dict[str, Any] | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        cleaned_url = base_url.strip()
        if not cleaned_url:
            raise ValueError("base_url must be a non-empty URL.")
        parts = urlsplit(cleaned_url)
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            raise ValueError("base_url must use http:// or https:// with a valid hostname.")

        if not model.strip():
            raise ValueError("model must be a non-empty model identifier.")

        if (
            isinstance(timeout_s, bool)
            or not isinstance(timeout_s, (int, float))
            or not math.isfinite(timeout_s)
            or timeout_s <= 0
        ):
            raise ValueError("timeout_s must be a positive finite number.")

        cleaned_key = api_key.strip() if api_key is not None else ""
        if cleaned_key and parts.scheme.lower() == "http" and not _is_loopback_host(parts.hostname):
            raise ValueError("Refusing to send api_key over cleartext http:// to a non-loopback host.")

        self.base_url = cleaned_url
        self._url_parts = parts
        self.model = model.strip()
        self.api_key: str | None = cleaned_key or None
        self.timeout_s = float(timeout_s)
        self.retry_backoff_s = max(0.0, retry_backoff_s)
        self.extra_body = dict(extra_body) if extra_body else {}
        self._transport = transport
        self._stats_lock = threading.Lock()

        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.latency_ms = 0.0
        self.total_prompt_tokens = 0
        self.total_completion_tokens = 0
        self.total_calls = 0

    def _endpoint(self) -> str:
        path = self._url_parts.path.rstrip("/")
        if not path.endswith("/chat/completions"):
            path = f"{path}/chat/completions"
        return urlunsplit(
            (
                self._url_parts.scheme,
                self._url_parts.netloc,
                path,
                self._url_parts.query,
                "",
            )
        )

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def complete(
        self,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int = 512,
        enable_thinking: bool | None = None,
        extra_body: dict[str, Any] | None = None,
    ) -> LLMCompletionResult:
        """Send a deterministic (`temperature=0.0`) chat completion request with bounded retries."""
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.0,
            "max_tokens": max_tokens,
        }
        if enable_thinking is not None:
            payload["chat_template_kwargs"] = {"enable_thinking": enable_thinking}
        if self.extra_body:
            payload.update(self.extra_body)
        if extra_body:
            payload.update(extra_body)

        endpoint = self._endpoint()
        headers = self._headers()
        last_error: LLMClientError | None = None
        t0 = time.perf_counter()

        with httpx.Client(timeout=self.timeout_s, transport=self._transport) as client:
            for attempt in range(_MAX_RETRIES + 1):
                try:
                    response = client.post(endpoint, headers=headers, json=payload)
                except httpx.TransportError as exc:
                    last_error = LLMClientError(f"LLM transport error ({type(exc).__name__}): {exc}")
                    if attempt < _MAX_RETRIES:
                        if self.retry_backoff_s > 0:
                            time.sleep(self.retry_backoff_s * (attempt + 1))
                        continue
                    raise last_error from exc
                except httpx.HTTPError as exc:
                    raise LLMClientError(f"LLM HTTP client error ({type(exc).__name__}): {exc}") from exc

                if response.status_code in _TRANSIENT_STATUS_CODES and attempt < _MAX_RETRIES:
                    last_error = LLMClientError(
                        f"Transient LLM HTTP {response.status_code}: {response.text[:300]}",
                        status_code=response.status_code,
                    )
                    if self.retry_backoff_s > 0:
                        time.sleep(self.retry_backoff_s * (attempt + 1))
                    continue

                if response.status_code >= 400:
                    raise LLMClientError(
                        f"LLM HTTP {response.status_code}: {response.text[:300]}",
                        status_code=response.status_code,
                    )

                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                try:
                    data = json.loads(response.text, parse_constant=_reject_json_constant)
                except ValueError as exc:
                    raise LLMClientError(f"LLM endpoint returned invalid JSON: {exc}") from exc

                if not isinstance(data, dict):
                    raise LLMClientError("LLM response JSON root must be an object.")

                choices = data.get("choices")
                if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
                    raise LLMClientError("LLM response missing non-empty object 'choices[0]'.")

                message = choices[0].get("message")
                if not isinstance(message, dict) or not isinstance(message.get("content"), str):
                    raise LLMClientError("LLM response missing string 'choices[0].message.content'.")

                usage_raw = data.get("usage")
                if usage_raw is None:
                    usage: dict[str, Any] = {}
                elif isinstance(usage_raw, dict):
                    usage = usage_raw
                else:
                    raise LLMClientError("LLM response field 'usage' must be a JSON object.")

                p_tokens = _parse_token_count(usage, "prompt_tokens")
                c_tokens = _parse_token_count(usage, "completion_tokens")

                with self._stats_lock:
                    self.prompt_tokens = p_tokens
                    self.completion_tokens = c_tokens
                    self.latency_ms = latency_ms
                    self.total_prompt_tokens += p_tokens
                    self.total_completion_tokens += c_tokens
                    self.total_calls += 1

                return LLMCompletionResult(
                    content=message["content"],
                    model=str(data.get("model") or self.model),
                    prompt_tokens=p_tokens,
                    completion_tokens=c_tokens,
                    latency_ms=latency_ms,
                )

        raise last_error or LLMClientError("LLM request failed after bounded retries.")

"""OpenAI-compatible httpx LLM client supporting llama-server, Ollama, vLLM, and OpenAI endpoints."""
from __future__ import annotations

import json
import re
import time
from typing import Any

import httpx
from pydantic import BaseModel

_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)```", re.IGNORECASE)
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


def extract_json_object(text: str) -> dict[str, Any]:
    """Extract a JSON object from raw model output, cleanly handling markdown code fences."""
    if not text or not text.strip():
        raise LLMClientError("Cannot extract JSON object from empty LLM response.")

    candidates: list[str] = [text.strip()]
    for match in _FENCE_RE.finditer(text):
        inner = match.group(1).strip()
        if inner:
            candidates.insert(0, inner)

    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", text):
        try:
            parsed, _ = decoder.raw_decode(text[match.start() :])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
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
        cleaned_url = base_url.strip().rstrip("/")
        if not cleaned_url:
            raise ValueError("base_url must be a non-empty URL.")
        if not model.strip():
            raise ValueError("model must be a non-empty model identifier.")

        self.base_url = cleaned_url
        self.model = model.strip()
        self.api_key = api_key
        self.timeout_s = timeout_s
        self.retry_backoff_s = max(0.0, retry_backoff_s)
        self.extra_body = dict(extra_body) if extra_body else {}
        self._transport = transport

        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.latency_ms = 0.0
        self.total_prompt_tokens = 0
        self.total_completion_tokens = 0
        self.total_calls = 0

    def _endpoint(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        return f"{self.base_url}/chat/completions"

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
        enable_thinking: bool = False,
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
            "chat_template_kwargs": {"enable_thinking": enable_thinking},
        }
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
                except (httpx.ConnectTimeout, httpx.ConnectError, httpx.ReadTimeout) as exc:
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
                    data = response.json()
                except ValueError as exc:
                    raise LLMClientError("LLM endpoint returned invalid JSON.") from exc

                choices = data.get("choices")
                if not isinstance(choices, list) or not choices:
                    raise LLMClientError("LLM response missing non-empty 'choices' array.")

                message = choices[0].get("message")
                if not isinstance(message, dict) or not isinstance(message.get("content"), str):
                    raise LLMClientError("LLM response missing string 'choices[0].message.content'.")

                usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
                p_tokens = int(usage.get("prompt_tokens") or 0)
                c_tokens = int(usage.get("completion_tokens") or 0)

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

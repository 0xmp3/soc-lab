"""Model client — any OpenAI-compatible chat endpoint, plus a scripted one for tests.

llama.cpp's server, Strata, and anything else that speaks `/v1/chat/completions` all work.
Stdlib only, so the harness has no dependencies a reviewer has to install.

The interesting part is `json_schema`: llama.cpp compiles a JSON schema into a GBNF grammar
and constrains decoding, so the model physically cannot emit malformed JSON. The original
project asked OpenAI for `{"type": "json_object"}` and hoped.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Sequence


@dataclass
class Completion:
    text: str
    reasoning: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    seconds: float = 0.0
    finish_reason: str | None = None

    @property
    def tokens_per_second(self) -> float:
        return self.completion_tokens / self.seconds if self.seconds > 0 else 0.0

    @property
    def truncated(self) -> bool:
        """True when the model ran out of budget mid-generation.

        Matters more with thinking models: the answer arrives after the reasoning block, so
        a token budget that only covers the reasoning produces empty content and a
        `length` finish reason rather than an error.
        """
        return self.finish_reason == "length"


def _estimate_tokens(text: str) -> int:
    """Rough, and only used when the server does not report usage."""
    return max(1, len(text) // 4)


class ChatModel:
    """OpenAI-compatible chat completions over urllib."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8088/v1",
        model: str = "local",
        *,
        api_key: str | None = None,
        timeout: float = 300.0,
        temperature: float = 0.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout = timeout
        self.temperature = temperature

    def complete(
        self,
        messages: Sequence[dict[str, str]],
        *,
        json_schema: dict | None = None,
        max_tokens: int = 1024,
    ) -> Completion:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": list(messages),
            "temperature": self.temperature,
            "max_tokens": max_tokens,
            "stream": False,
        }
        if json_schema is not None:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "findings", "schema": json_schema, "strict": True},
            }

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        request = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        started = time.monotonic()
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = json.loads(response.read())
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:500]
            raise RuntimeError(f"model endpoint {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(
                f"model endpoint unreachable at {self.base_url}: {exc}. "
                "Is the server running? See docs/MODEL.md."
            ) from exc
        elapsed = time.monotonic() - started

        choice = (body.get("choices") or [{}])[0]
        message = choice.get("message") or {}
        text = message.get("content") or ""
        # Thinking models (Gemma 4, DeepSeek R1, Qwen) return the reasoning separately and
        # the answer in `content`. Ignoring the block makes every reply look empty.
        reasoning = message.get("reasoning_content") or message.get("reasoning") or ""
        usage = body.get("usage") or {}
        prompt_tokens = usage.get("prompt_tokens") or sum(
            _estimate_tokens(m["content"]) for m in messages
        )
        # completion_tokens already covers reasoning + answer on llama.cpp.
        completion_tokens = usage.get("completion_tokens") or (
            _estimate_tokens(text) + _estimate_tokens(reasoning)
        )
        return Completion(
            text=text,
            reasoning=reasoning,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            seconds=elapsed,
            finish_reason=choice.get("finish_reason"),
        )


@dataclass
class ScriptedModel:
    """Returns queued responses in order. Lets the loop be tested with no model at all."""

    responses: list[str] = field(default_factory=list)
    model: str = "scripted"
    calls: list[list[dict[str, str]]] = field(default_factory=list, init=False)

    def complete(
        self,
        messages: Sequence[dict[str, str]],
        *,
        json_schema: dict | None = None,
        max_tokens: int = 1024,
    ) -> Completion:
        self.calls.append(list(messages))
        if not self.responses:
            raise RuntimeError("ScriptedModel ran out of responses")
        text = self.responses.pop(0)
        return Completion(
            text=text,
            prompt_tokens=sum(_estimate_tokens(m["content"]) for m in messages),
            completion_tokens=_estimate_tokens(text),
            seconds=0.01,
        )


def strip_fences(text: str) -> str:
    """Models love markdown fences even when told not to. Remove them."""
    cleaned = text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    return cleaned

"""LLM access: OpenAI chat completions in JSON mode, with a record/replay cache and cost
accounting. `ScriptedLLM` replays fixed responses for the offline demo; traces it produces
are marked `scripted`."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

# USD per 1M tokens (input, output), platform.openai.com/docs/pricing, checked 2026-11-27.
# Cached-input discounts are ignored, so reported cost is an upper bound.
PRICES: dict[str, tuple[float, float]] = {
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
}


def price(model: str) -> tuple[float, float]:
    base = max((k for k in PRICES if model.startswith(k)), key=len, default=None)
    if base is None:
        raise ValueError(f"no price for {model}; add it to temma.agent.llm.PRICES")
    return PRICES[base]


@dataclass
class Usage:
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    cached_calls: int = 0

    def add(self, model: str, inp: int, out: int, cached: bool) -> None:
        self.calls += 1
        self.cached_calls += int(cached)
        self.input_tokens += inp
        self.output_tokens += out
        if not cached:
            pi, po = price(model)
            self.cost_usd += (inp * pi + out * po) / 1e6

    def as_dict(self) -> dict[str, Any]:
        return {**self.__dict__, "cost_usd": round(self.cost_usd, 5)}


Message = dict[str, str]


@dataclass
class LLM:
    """`mode`: live (call the API), record (call and cache), replay (cache only, never calls)."""

    model: str
    cache: Path | None = None
    mode: Literal["live", "record", "replay"] = "record"
    usage: Usage = field(default_factory=Usage)
    scripted: bool = False

    def __post_init__(self) -> None:
        self._client = None
        self._store: dict[str, dict[str, Any]] = {}
        if self.cache and self.cache.exists():
            for line in self.cache.read_text().splitlines():
                rec = json.loads(line)
                self._store[rec["key"]] = rec

    def json(self, messages: list[Message]) -> dict[str, Any]:
        key = hashlib.sha256(json.dumps([self.model, messages], sort_keys=True).encode()).hexdigest()
        if key in self._store:
            rec = self._store[key]
            self.usage.add(self.model, rec["input_tokens"], rec["output_tokens"], cached=True)
            return _loads(rec["content"])
        if self.mode == "replay":
            raise LookupError("replay mode: no recorded response for this prompt")
        content, inp, out = self._call(messages)
        self.usage.add(self.model, inp, out, cached=False)
        if self.mode == "record" and self.cache:
            rec = {
                "key": key,
                "model": self.model,
                "content": content,
                "input_tokens": inp,
                "output_tokens": out,
            }
            self._store[key] = rec
            self.cache.parent.mkdir(parents=True, exist_ok=True)
            with self.cache.open("a") as f:
                f.write(json.dumps(rec) + "\n")
        return _loads(content)

    def _call(self, messages: list[Message]) -> tuple[str, int, int]:
        if self._client is None:
            from dotenv import load_dotenv
            from openai import OpenAI

            load_dotenv()
            if not os.environ.get("OPENAI_API_KEY"):
                raise RuntimeError("OPENAI_API_KEY is not set; put it in .env (see .env.example)")
            self._client = OpenAI()
        resp = self._client.chat.completions.create(
            model=self.model,
            messages=messages,  # type: ignore[arg-type]
            temperature=0,
            response_format={"type": "json_object"},
        )
        u = resp.usage
        return (
            resp.choices[0].message.content or "{}",
            u.prompt_tokens if u else 0,
            u.completion_tokens if u else 0,
        )


class ScriptedLLM(LLM):
    """Returns fixed responses in order. For the offline demo and tests only."""

    def __init__(self, responses: list[dict[str, Any]], model: str = "scripted"):
        super().__init__(model=model, cache=None, mode="live", scripted=True)
        self._responses = list(responses)

    def json(self, messages: list[Message]) -> dict[str, Any]:
        if not self._responses:
            raise LookupError("scripted LLM ran out of responses")
        self.usage.calls += 1
        return self._responses.pop(0)


def _loads(content: str) -> dict[str, Any]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {"value": data}

"""Small builders for plan JSON, so benchmark plans read like the plans an LLM writes."""

from __future__ import annotations

from typing import Any


def _e(v: Any) -> dict[str, Any]:
    return v if isinstance(v, dict) else {"const": v}


def ref(r: str) -> dict[str, str]:
    return {"ref": r}


def call(sid: str, tool: str, out: str | None = None, **args: Any) -> dict[str, Any]:
    step = {"id": sid, "op": "call", "tool": tool, "args": {k: _e(v) for k, v in args.items()}}
    return step | ({"out": out} if out else {})


def parse(sid: str, src: str, instruction: str, out: str, **schema: str) -> dict[str, Any]:
    return {"id": sid, "op": "parse", "sources": [src], "instruction": instruction, "schema": schema, "out": out}


def if_(sid: str, cond: dict[str, Any], then: list[dict], else_: list[dict] | None = None) -> dict[str, Any]:
    return {"id": sid, "op": "if", "cond": cond, "then": then, "else": else_ or []}


def ret(sid: str, *parts: Any) -> dict[str, Any]:
    return {"id": sid, "op": "return", "value": {"concat": [_e(p) for p in parts]}}


def member(r: str, set_name: str) -> dict[str, Any]:
    return {"item": ref(r), "within": {"set": set_name}}


def cmp(op: str, r: str, value: Any) -> dict[str, Any]:
    return {"op": op, "left": ref(r), "right": _e(value)}


def plan(goal: str, *steps: dict[str, Any]) -> dict[str, Any]:
    return {"goal": goal, "steps": list(steps)}

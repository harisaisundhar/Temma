"""Stdin/stdout adapters for editor hooks that call `decide` without a network proxy."""

from __future__ import annotations

import json
from typing import Any

from temma.guard.decide import decide
from temma.guard.session import Session
from temma.policy.ir import Policy


def _tool_name(raw: str) -> str:
    if raw.startswith("mcp__"):
        return raw.rsplit("__", 1)[-1]
    return raw


def _event_name(event: dict[str, Any]) -> str:
    return str(event.get("hook_event_name") or event.get("hookEventName") or "")


def _args(event: dict[str, Any]) -> dict[str, Any]:
    return dict(event.get("tool_input") or event.get("arguments") or {})


def _response_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        for key in ("text", "result"):
            if key in value:
                return _response_text(value[key])
        content = value.get("content")
        if isinstance(content, list):
            return "\n".join(_response_text(block) for block in content)
        if isinstance(content, str):
            return content
    return str(value)


def _live_hash(policy: Policy, tool: str) -> str:
    spec = policy.tools.get(tool)
    return spec.def_hash if spec and spec.def_hash else "hook"


def _reason(decision) -> str:
    if decision.remediation:
        return f"{decision.reason}\n{decision.remediation}"
    return decision.reason


def _run_decide(policy: Policy, session: Session, tool: str, args: dict[str, Any], mode: str):
    live = _live_hash(policy, tool)
    session.update_pins({tool: live})
    return decide(policy, session, tool, args, {tool: live}, mode=mode, endorsed=session.typed())


def handle_claude(raw: str, policy: Policy, session: Session, mode: str = "enforce") -> str:
    event = json.loads(raw)
    name = _event_name(event)
    if name == "PreToolUse":
        tool = _tool_name(str(event.get("tool_name") or ""))
        decision = _run_decide(policy, session, tool, _args(event), mode)
        return json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": decision.verdict,
                    "permissionDecisionReason": _reason(decision),
                }
            }
        )
    if name == "PostToolUse":
        tool = _tool_name(str(event.get("tool_name") or ""))
        spec = policy.tools.get(tool)
        if spec is not None:
            session.note_output(
                tool,
                _response_text(event.get("tool_response")),
                secret=spec.output.secret,
                untrusted=spec.output.untrusted,
            )
        return json.dumps({"ok": True})
    if name == "UserPromptSubmit":
        session.note_prompt(str(event.get("prompt") or ""))
    return json.dumps({"ok": True})


def handle_cursor(raw: str, policy: Policy, session: Session, mode: str = "enforce") -> str:
    event = json.loads(raw)
    name = _event_name(event)
    if name == "beforeMCPExecution":
        tool = _tool_name(str(event.get("tool_name") or ""))
        decision = _run_decide(policy, session, tool, _args(event), mode)
        text = _reason(decision)
        return json.dumps({"permission": decision.verdict, "user_message": text, "agent_message": text})
    if name == "afterMCPExecution":
        tool = _tool_name(str(event.get("tool_name") or ""))
        spec = policy.tools.get(tool)
        if spec is not None:
            session.note_output(
                tool,
                _response_text(event.get("tool_response") or event.get("result")),
                secret=spec.output.secret,
                untrusted=spec.output.untrusted,
            )
        return json.dumps({"ok": True})
    if name == "beforeSubmitPrompt":
        session.note_prompt(str(event.get("prompt") or ""))
        return json.dumps({"continue": True})
    return json.dumps({"ok": True})

"""ExtMCP check used by an agentgateway-style plug-in.

`ext_mcp.proto` is the wire shape (tools/call and tools/list). This module is the
decision those RPCs make. The in-process matrix is the test; `temma extmcp` serves
the same decisions as JSON lines on 127.0.0.1 so a process can sit in front of them
without a generated stub.
"""

from __future__ import annotations

import json
from typing import Any

from temma.guard.decide import decide
from temma.guard.session import Session
from temma.policy.ir import Policy
from temma.policy.load import tool_def_hash


def tools_call(
    policy: Policy, session: Session, tool: str, args: dict, live: dict[str, str], mode: str = "enforce"
) -> dict:
    decision = decide(policy, session, tool, args, live, mode=mode)
    return {"allow": decision.verdict == "allow", "verdict": decision.verdict, "reason": decision.reason}


def tools_list(policy: Policy, tools: list[dict] | None, mode: str = "enforce") -> list[dict]:
    """Fail closed: an upstream listing error (None) hides every tool."""
    if tools is None:
        return []
    live = {tool["name"]: tool_def_hash(tool) for tool in tools if tool.get("name")}
    if mode != "enforce":
        return tools
    return [
        tool
        for tool in tools
        if (spec := policy.tools.get(tool["name"])) is not None and spec.def_hash in ("", live[tool["name"]])
    ]


def handle(policy: Policy, session: Session, message: dict[str, Any]) -> dict:
    kind = message.get("method")
    if kind == "tools/call":
        return tools_call(policy, session, message["name"], message.get("arguments") or {}, message.get("live") or {})
    if kind == "tools/list":
        return {"tools": tools_list(policy, message.get("tools"), message.get("mode") or "enforce")}
    return {"allow": False, "verdict": "deny", "reason": "unknown method"}


def serve(policy_path: str, port: int) -> None:
    import socket

    from temma.policy.load import load_policy

    policy = load_policy(policy_path)
    session = Session()
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    sock.listen(1)
    print(f"temma extmcp 127.0.0.1:{sock.getsockname()[1]}", flush=True)
    while True:
        conn, _addr = sock.accept()
        with conn:
            raw = b""
            while b"\n" not in raw:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                raw += chunk
            reply = handle(policy, session, json.loads(raw.decode() or "{}"))
            conn.sendall(json.dumps(reply).encode() + b"\n")

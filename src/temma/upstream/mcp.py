"""Temma at the MCP boundary.

`McpTools` is the executor's `Tools` over any MCP server: an in-process FastMCP object, a
stdio command, or a URL. Every call goes through the gateway first. Tool definitions are
re-read from `tools/list` at every check, so a server that changes a tool after the policy
review or after the proof (a rug pull, or a poisoned description) is denied before the call.
"""

from __future__ import annotations

import asyncio
import threading
from pathlib import Path
from typing import Any

from fastmcp import Client

from temma.policy.ir import Policy
from temma.policy.load import build_policy, load_yaml, tool_def_hash


class McpTools:
    def __init__(self, target: Any):
        self._client = Client(target)
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()
        self._run(self._client.__aenter__())

    def _run(self, coro: Any) -> Any:
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result()

    def list_tools(self) -> list[dict[str, Any]]:
        """Tool definitions as MCP sends them (camelCase: inputSchema, annotations.readOnlyHint, ...)."""
        tools = self._run(self._client.list_tools())
        return [t.model_dump(mode="json", by_alias=True, exclude_none=True) for t in tools]

    def call(self, name: str, args: dict[str, Any]) -> Any:
        result = self._run(self._client.call_tool(name, args))
        if result.data is not None:
            return result.data
        if result.structured_content is not None:
            return result.structured_content
        return "\n".join(getattr(c, "text", "") for c in result.content)

    def definition_hashes(self) -> dict[str, str]:
        return {t["name"]: tool_def_hash(t) for t in self.list_tools()}

    def close(self) -> None:
        self._run(self._client.__aexit__(None, None, None))
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=5)

    def __enter__(self) -> McpTools:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def policy_from_mcp(
    name: str, tools: McpTools, overrides: str | Path | dict[str, Any] | None = None, iam: dict[str, Any] | None = None
) -> Policy:
    """Annotations from `tools/list` (untrusted hints) < IAM JSON < the policy YAML."""
    over = load_yaml(overrides) if isinstance(overrides, (str, Path)) else overrides
    return build_policy(name, tools.list_tools(), over, iam)

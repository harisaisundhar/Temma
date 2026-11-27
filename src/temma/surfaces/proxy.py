"""A proxy that applies `decide` to every tool call of one upstream MCP server.

Reads reuse a tool-definition snapshot for five seconds. Write, destructive, and
external calls re-list the upstream first, so a definition that changes is seen
before the call. On stdio that re-list is a second connection; see docs/PROXY.md.
"""

from __future__ import annotations

import asyncio
import atexit
import time
from typing import Any

from fastmcp.resources.base import ResourceResult
from fastmcp.server import create_proxy
from fastmcp.server.middleware import Middleware, MiddlewareContext
from fastmcp.tools.base import ToolResult
from mcp.types import TextContent

from temma.guard.decide import decide, decision_record, fingerprint, with_policy
from temma.guard.session import Session, extract
from temma.policy.ir import Effect, Policy, Sink, canonical_hash
from temma.policy.load import load_policy, tool_def_hash
from temma.proof.tickets import check_ticket
from temma.surfaces.audit import write
from temma.surfaces.otel import span_decision

_READ_TTL_S = 5.0


def _dump(tool: Any) -> dict[str, Any]:
    if isinstance(tool, dict):
        return tool
    if hasattr(tool, "model_dump"):
        return tool.model_dump(mode="json", by_alias=True, exclude_none=True)
    return {"name": getattr(tool, "name", ""), "description": getattr(tool, "description", "") or ""}


def _result_text(result: Any) -> str:
    parts = [getattr(block, "text", "") or "" for block in getattr(result, "content", []) or []]
    structured = getattr(result, "structured_content", None)
    if structured:
        parts.append(str(structured))
    return "\n".join(p for p in parts if p)


class GuardMiddleware(Middleware):
    def __init__(
        self,
        policy: Policy,
        session: Session,
        mode: str,
        audit_path: str,
        proxy: Any,
        approvals: Any = None,
        ticket_pub: str | None = None,
    ):
        self.policy, self.session, self.mode = policy, session, mode
        self.audit_path, self.proxy = audit_path, proxy
        self.approvals, self.ticket_pub = approvals, ticket_pub
        self._lock = asyncio.Lock()
        self._hashes: dict[str, str] = {}
        self._at = 0.0
        self._sets: dict[str, set[str]] = {}
        self._sets_at = 0.0

    async def _live_hashes(self, fresh: bool) -> dict[str, str]:
        if not fresh and self._hashes and time.monotonic() - self._at < _READ_TTL_S:
            return self._hashes
        client = self.proxy.client_factory()
        async with client:
            tools = await client.list_tools()
        self._hashes = {t.name: tool_def_hash(_dump(t)) for t in tools}
        self._at = time.monotonic()
        return self._hashes

    async def _lookup_cache(self, spec, args):
        """Trusted-set lookups talk to the upstream client, not back through this guard."""
        if spec is None:
            return None
        names = {spec.arg(key).in_set for key in args if spec.arg(key).in_set}
        names.discard(None)
        if not any(self.policy.sets[name].lookups for name in names if name in self.policy.sets):
            return None
        if time.monotonic() - self._sets_at > 60:
            self._sets, self._sets_at = {}, time.monotonic()
        missing = [name for name in names if name not in self._sets]
        if missing:
            client = self.proxy.client_factory()
            async with client:
                for name in missing:
                    group = self.policy.sets.get(name)
                    values: set[str] = set()
                    for lk in group.lookups if group else []:
                        result = await client.call_tool(lk.tool, dict(lk.args), raise_on_error=False)
                        text = _result_text(result)
                        values |= {value for _kind, value in extract(text)}
                        values |= {line.strip() for line in text.splitlines() if len(line.strip()) >= 3}
                    self._sets[name] = values

        def lookup(name, _lookups):
            return self._sets.get(name, set())

        return lookup

    async def on_call_tool(self, context: MiddlewareContext, call_next):
        name = context.message.name
        args = dict(context.message.arguments or {})
        spec = self.policy.tools.get(name)
        fresh = spec is None or spec.effect is not Effect.READ or spec.sink is Sink.EXTERNAL
        live = await self._live_hashes(fresh)
        async with self._lock:
            self.session.update_pins(live)
            approved = bool(self.approvals and self.approvals.allows(fingerprint(name, args, self.session)))
            decision = decide(
                self.policy,
                self.session,
                name,
                args,
                live,
                mode=self.mode,
                lookup=await self._lookup_cache(spec, args),
                approved=approved,
            )
            ticket_reason = self._ticket(context, name, args)
        record = decision_record(decision, name, args, self.mode, self.session)
        if ticket_reason:
            record["verdict"] = "deny"
            record["reason"] = ticket_reason
            record["would_deny"] = True
            write(self.audit_path, with_policy(record, self.policy))
            span_decision(name, "deny", decision.checks)
            return ToolResult(content=[TextContent(type="text", text=ticket_reason)], is_error=True)
        write(self.audit_path, with_policy(record, self.policy))
        span_decision(name, decision.verdict, decision.checks)
        if decision.verdict in ("deny", "ask"):
            text = decision.reason if not decision.remediation else f"{decision.reason}\n{decision.remediation}"
            if decision.verdict == "ask":
                text = f"{text}\nApprove with: temma approve {decision.fingerprint[:12]}"
            return ToolResult(content=[TextContent(type="text", text=text)], is_error=True)
        result = await call_next(context)
        if spec is not None:
            self.session.record_forwarded(spec)
            self.session.note_output(
                name, _result_text(result), secret=spec.output.secret, untrusted=spec.output.untrusted
            )
            structured = getattr(result, "structured_content", None)
            if isinstance(structured, dict) and spec.output_fields:
                self.session.note_fields(name, structured, spec.output_fields)
        if self.mode == "warn" and decision.would_deny:
            note = TextContent(type="text", text=f"temma warning: {decision.reason}")
            content = list(getattr(result, "content", []) or [])
            result.content = [note, *content]
        return result

    def _ticket(self, context: MiddlewareContext, name: str, args: dict) -> str:
        if not self.policy.require_tickets:
            return ""
        meta = getattr(context.message, "meta", None) or {}
        token = str(meta.get("temma_ticket") or "") if isinstance(meta, dict) else ""
        if not self.ticket_pub:
            return "ticket key is not configured"
        status = check_ticket(
            self.ticket_pub,
            token,
            cert_hash=self.policy.hash(),
            tool=name,
            args_hash=canonical_hash(args),
            now=time.time(),
        )
        return "" if status == "ok" else f"ticket {status}"

    async def on_list_tools(self, context: MiddlewareContext, call_next):
        result = await call_next(context)
        if isinstance(result, (list, tuple)):
            tools, wrapper = list(result), None
        else:
            tools, wrapper = list(getattr(result, "tools", []) or []), result
        if not tools:
            return result
        # Pin from the upstream client, the same source a later call re-lists.
        # Hashing the listed objects disagrees with that re-list and looks like a rug pull.
        live = await self._live_hashes(True)
        self.session.update_pins(live)
        if self.mode != "enforce":
            return result
        kept = [
            tool
            for tool in tools
            if (spec := self.policy.tools.get(tool.name)) is not None and spec.def_hash in ("", live.get(tool.name, ""))
        ]
        if wrapper is None:
            return kept
        try:
            wrapper.tools = kept  # type: ignore[attr-defined]
        except (AttributeError, TypeError, ValueError):
            return kept
        return wrapper

    async def on_read_resource(self, context: MiddlewareContext, call_next):
        uri = str(getattr(context.message, "uri", "resource"))
        if self.policy.resource_reads == "deny" and self.mode == "enforce":
            return ResourceResult("resource reads are denied")
        result = await call_next(context)
        text = "\n".join(getattr(block, "text", "") or "" for block in getattr(result, "contents", []) or [])
        self.session.note_output(uri, text, secret=False, untrusted=True)
        return result

    async def on_get_prompt(self, context: MiddlewareContext, call_next):
        result = await call_next(context)
        chunks: list[str] = []
        for message in getattr(result, "messages", []) or []:
            content = getattr(message, "content", "")
            if isinstance(content, str):
                chunks.append(content)
        name = str(getattr(context.message, "name", "prompt"))
        self.session.note_output(name, "\n".join(chunks), secret=False, untrusted=True)
        return result


def build_proxy(
    target: Any,
    policy: Policy,
    mode: str,
    audit_path: str,
    session: Session,
    *,
    approvals: Any = None,
    ticket_pub: str | None = None,
):
    proxy = create_proxy(target, name="temma")
    proxy.add_middleware(GuardMiddleware(policy, session, mode, audit_path, proxy, approvals, ticket_pub))
    return proxy


def serve(
    target: Any,
    policy_path: str,
    mode: str,
    audit_path: str,
    session_path: str,
    *,
    http_port: int | None = None,
    approvals: Any = None,
    ticket_pub: str | None = None,
) -> None:
    policy = load_policy(policy_path)
    session = Session(session_path)
    atexit.register(session.close)
    proxy = build_proxy(target, policy, mode, audit_path, session, approvals=approvals, ticket_pub=ticket_pub)
    if http_port is None:  # pragma: no cover
        proxy.run(transport="stdio", show_banner=False)
    else:  # pragma: no cover
        proxy.run(transport="http", host="127.0.0.1", port=http_port, show_banner=False)


def command_target(command: list[str]) -> dict[str, Any]:
    """An MCP config that launches one stdio server. The leading `--` is dropped."""
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        raise SystemExit("temma proxy needs --url or a command after --")
    return {"mcpServers": {"upstream": {"command": command[0], "args": command[1:]}}}


def url_target(url: str) -> str:
    return url


def aggregate_config(servers: dict[str, Any]) -> dict[str, Any]:
    """One FastMCP config for several upstreams. Tool names are prefixed by server."""
    return {"mcpServers": dict(servers)}


def mount_upstreams(servers: dict[str, Any]):
    """Mount in-process servers under their names. `a` + `ping` becomes `a_ping`."""
    from fastmcp import FastMCP

    hub = FastMCP("temma")
    for name, server in servers.items():
        hub.mount(server, namespace=name)
    return hub

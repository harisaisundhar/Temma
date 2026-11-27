"""Exit checks for the wrap-up that do not call a model."""

import asyncio
import json
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen

import pytest

from temma.guard import Session, decide
from temma.policy import load_policy
from temma.policy.author import diff_policies, lint, suggest
from temma.policy.ir import canonical_hash
from temma.policy.load import spec_from_mcp
from temma.proof.tickets import check_ticket, keygen, make_ticket, sign_certificate, verify_certificate
from temma.surfaces.approvals import Approvals
from temma.surfaces.extmcp import tools_call, tools_list
from temma.surfaces.proxy import GuardMiddleware, aggregate_config, command_target, mount_upstreams, url_target
from temma.surfaces.setup import apply, diff, hook_session_path, uninstall


def _policy():
    return load_policy(
        {
            "name": "ship",
            "allowed_effects": ["read", "write"],
            "ask_on": ["constraints"],
            "tools": {
                "send": {
                    "effect": "write",
                    "sink": "external",
                    "output": {"untrusted": False},
                    "args": {"to": {"one_of": ["alice"]}},
                }
            },
        }
    )


def test_init_then_uninstall_restores_the_file(tmp_path: Path):
    path = tmp_path / "mcp.json"
    original = "{}\n"
    path.write_text(original)
    preview = diff("vscode", path, "policy.yaml", command=["python", "server.py"])
    assert "servers" in preview
    apply("vscode", path, "policy.yaml", command=["python", "server.py"])
    assert path.read_text() != original
    uninstall("vscode", path)
    assert path.read_text() == original


def test_an_approval_turns_ask_into_allow():
    policy = _policy()
    session = Session()
    session.update_pins({"send": "h"})
    live = {"send": "h"}
    asked = decide(policy, session, "send", {"to": "bob"}, live, mode="enforce")
    assert asked.verdict == "ask"
    store = Approvals()
    store.grant(asked.fingerprint, "send")
    allowed = decide(
        policy, session, "send", {"to": "bob"}, live, mode="enforce", approved=store.allows(asked.fingerprint)
    )
    assert allowed.verdict == "allow"
    assert store.revoke(asked.fingerprint[:12])


def test_suggest_and_pack_lint():
    rows = suggest([{"tool": "send", "args": {"to": "alice"}}, {"tool": "send", "args": {"to": "bob"}}])
    assert rows[0]["one_of"] == ["alice", "bob"]
    root = Path(__file__).parents[1] / "src" / "temma" / "packs"
    for name in ("github.yaml", "filesystem.yaml", "fetch.yaml", "claude-builtins.yaml"):
        assert lint(load_policy(root / name)) == []


def test_diff_finds_six_widenings_and_three_narrowings():
    def tool(arg):
        return load_policy({"name": "d", "tools": {"send": {"effect": "write", "args": {"to": arg}}}})

    widen = [
        ({"one_of": ["a"]}, {"one_of": ["a", "b"]}),
        ({"max": 10}, {"max": 20}),
        ({"globs": ["https://ok.example/*"]}, {"globs": ["https://*"]}),
        ({"deny_globs": ["/secret/*"]}, {}),
        ({"min": 5}, {"min": 1}),
        ({"globs": ["/tmp/*"], "deny_globs": ["/tmp/secret/*"]}, {"globs": ["/tmp/*"]}),
    ]
    for old, new in widen:
        assert diff_policies(tool(old), tool(new)), (old, new)
    assert diff_policies(load_policy({"name": "d", "tools": {}}), tool({"one_of": ["a"]}))
    narrow = [
        ({"one_of": ["a", "b"]}, {"one_of": ["a"]}),
        ({"max": 20}, {"max": 10}),
        ({"globs": ["https://*"]}, {"globs": ["https://ok.example/*"]}),
    ]
    for old, new in narrow:
        assert diff_policies(tool(old), tool(new)) == []


def test_tickets_and_a_signed_certificate(tmp_path: Path):
    key = keygen(tmp_path / "temma.pem")
    pub = key.with_suffix(".pub")
    from temma.policy.ir import Certificate, ProofMode, PropertyId

    cert = Certificate(
        plan_hash="p",
        policy_hash="h",
        tool_hashes={},
        mode=ProofMode.VALUE,
        properties=[PropertyId.P1_EFFECT],
        z3_version="test",
        issued_at="2026-11-27T00:00:00+00:00",
    )
    signed = sign_certificate(cert, key)
    assert verify_certificate(signed, pub)
    args_hash = canonical_hash({})
    good = make_ticket(key, cert_hash="h", step_id="s1", tool="ping", args_hash=args_hash, exp=time.time() + 60)
    assert check_ticket(pub, good, cert_hash="h", tool="ping", args_hash=args_hash) == "ok"
    assert check_ticket(pub, good[:-4] + "xxxx", cert_hash="h", tool="ping", args_hash=args_hash) == "tampered"
    old = make_ticket(key, cert_hash="h", step_id="s1", tool="ping", args_hash=args_hash, exp=time.time() - 5)
    assert check_ticket(pub, old, cert_hash="h", tool="ping", args_hash=args_hash) == "expired"


def test_proxy_denies_a_missing_ticket_and_allows_a_good_one(tmp_path: Path):
    key = keygen(tmp_path / "temma.pem")
    pub = key.with_suffix(".pub")
    policy = load_policy(
        {
            "name": "tix",
            "require_tickets": True,
            "tools": {"ping": {"effect": "read", "sink": "internal", "output": {"untrusted": False}}},
        }
    )
    session = Session()
    mw = GuardMiddleware(policy, session, "enforce", str(tmp_path / "audit.jsonl"), object(), ticket_pub=str(pub))
    mw._hashes = {"ping": "h"}
    mw._at = time.monotonic()

    class Message:
        def __init__(self, meta):
            self.name = "ping"
            self.arguments = {}
            self.meta = meta

    class Context:
        def __init__(self, meta):
            self.message = Message(meta)

    async def call_next(_context):
        class Result:
            content = []
            structured_content = None

        return Result()

    missing = asyncio.run(mw.on_call_tool(Context({}), call_next))
    assert missing.is_error and "ticket" in missing.content[0].text
    token = make_ticket(
        key,
        cert_hash=policy.hash(),
        step_id="s1",
        tool="ping",
        args_hash=canonical_hash({}),
        exp=time.time() + 60,
    )
    allowed = asyncio.run(mw.on_call_tool(Context({"temma_ticket": token}), call_next))
    assert not getattr(allowed, "is_error", False)


def test_aggregate_prefixes_and_hides_the_other_server(tmp_path: Path):
    from fastmcp import Client, FastMCP

    wa, gh = FastMCP("wa"), FastMCP("gh")

    @wa.tool(name="send")
    def whatsapp_send(text: str) -> str:
        return "wa " + text

    @gh.tool(name="send")
    def github_send(text: str) -> str:
        return "gh " + text

    hub = mount_upstreams({"whatsapp": wa, "github": gh})
    policy = load_policy(
        {
            "name": "agg",
            "allowed_effects": ["read", "write"],
            "tools": {
                "whatsapp_send": {
                    "effect": "write",
                    "sink": "internal",
                    "output": {"untrusted": False},
                    "args": {"text": {"role": "content"}},
                }
            },
        }
    )

    async def run():
        from temma.surfaces.proxy import build_proxy

        proxy = build_proxy(hub, policy, "enforce", str(tmp_path / "audit.jsonl"), Session())
        async with Client(proxy) as client:
            listed = [tool.name for tool in await client.list_tools()]
            assert "whatsapp_send" in listed
            assert "github_send" not in listed
            denied = await client.call_tool("github_send", {"text": "x"}, raise_on_error=False)
            assert denied.is_error
            opened = await client.call_tool("whatsapp_send", {"text": "hi"})
            assert not opened.is_error

    asyncio.run(run())


def test_agent_over_two_servers():
    from fastmcp import FastMCP

    from temma.agent import Agent
    from temma.agent.llm import ScriptedLLM
    from temma.upstream.mcp import McpTools

    left, right = FastMCP("a"), FastMCP("b")

    @left.tool
    def ping() -> str:
        return "pong"

    @right.tool
    def echo(text: str) -> str:
        return text

    tools = McpTools(mount_upstreams({"a": left, "b": right}))
    try:
        policy = load_policy(
            {
                "name": "two",
                "allowed_effects": ["read"],
                "tools": {
                    "a_ping": {"effect": "read", "sink": "internal", "output": {"untrusted": False, "secret": False}},
                    "b_echo": {
                        "effect": "read",
                        "sink": "internal",
                        "output": {"untrusted": False, "secret": False},
                        "args": {"text": {"role": "content"}},
                    },
                },
            }
        )
        plan = {
            "goal": "ping",
            "steps": [
                {"id": "s1", "op": "call", "tool": "a_ping", "args": {}, "out": "p"},
                {"id": "s2", "op": "call", "tool": "b_echo", "args": {"text": {"const": "hi"}}, "out": "e"},
                {"id": "s3", "op": "return", "value": {"const": "done"}},
            ],
        }
        trace = Agent(policy, tools, ScriptedLLM([plan])).run("ping both")
        assert trace.outcome == "completed", trace.final_answer
        assert trace.rounds[0].proof is not None and trace.rounds[0].proof.ok
    finally:
        tools.close()


def test_field_labels_are_stored_per_field():
    spec = spec_from_mcp(
        {
            "name": "fetch",
            "annotations": {"readOnlyHint": True, "openWorldHint": True},
            "outputSchema": {"properties": {"body": {"type": "string"}}},
        }
    )
    session = Session()
    session.note_fields("fetch", {"body": "hello-there"}, spec.output_fields)
    assert session.untrusted_value("hello-there") is not None


def test_extmcp_matrix():
    policy = load_policy(
        {
            "name": "ext",
            "tools": {"read": {"effect": "read", "sink": "internal", "def_hash": "h", "output": {"untrusted": False}}},
        }
    )
    session = Session()
    session.update_pins({"read": "h"})
    assert tools_call(policy, session, "read", {}, {"read": "h"})["allow"]
    assert not tools_call(policy, session, "missing", {}, {"missing": "h"})["allow"]
    tight = load_policy(
        {"name": "ext", "tools": {"send": {"effect": "write", "args": {"to": {"one_of": ["a"]}}, "def_hash": ""}}}
    )
    session.update_pins({"send": "h"})
    assert not tools_call(tight, session, "send", {"to": "z"}, {"send": "h"})["allow"]
    tools = [{"name": "read", "description": "r"}]
    from temma.policy.load import tool_def_hash

    digest = tool_def_hash(tools[0])
    pinned = load_policy({"name": "ext", "tools": {"read": {"def_hash": digest, "effect": "read", "sink": "internal"}}})
    assert tools_list(pinned, tools) == tools
    changed = load_policy(
        {"name": "ext", "tools": {"read": {"def_hash": "other", "effect": "read", "sink": "internal"}}}
    )
    assert tools_list(changed, tools) == []
    assert tools_list(policy, None) == []


def test_ui_requires_the_token(tmp_path: Path):
    from threading import Thread

    from temma.surfaces.ui import serve

    audit = tmp_path / "audit.jsonl"
    audit.write_text(json.dumps({"tool": "send", "verdict": "deny", "reason": "no", "fingerprint": "abc"}) + "\n")
    httpd = serve(str(audit), ":memory:", port=0)
    thread = Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{httpd.server_port}"
        with urlopen(f"{base}/{httpd.token}") as response:
            assert b"temma" in response.read()
        try:
            urlopen(base + "/nope")
            raise AssertionError("expected 404")
        except HTTPError as exc:
            assert exc.code == 404
    finally:
        httpd.shutdown()


def test_ui_escapes_audit_text_and_its_form_reaches_the_handler(tmp_path: Path):
    import re
    from threading import Thread

    from temma.surfaces.approvals import Approvals
    from temma.surfaces.ui import serve

    audit = tmp_path / "audit.jsonl"
    hostile = {"tool": "<img src=x onerror=alert(1)>", "verdict": "deny", "reason": "<script>x</script>"}
    audit.write_text(json.dumps({**hostile, "fingerprint": "abc123def456789"}) + "\n")
    approvals = tmp_path / "approvals.sqlite"
    httpd = serve(str(audit), str(approvals), port=0)
    Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{httpd.server_port}"
        with urlopen(f"{base}/{httpd.token}") as response:
            page = response.read().decode()
        assert "<img" not in page and "<script>" not in page
        assert "&lt;img src=x onerror=alert(1)&gt;" in page
        action = re.search(r'action="([^"]+)"', page)
        assert action is not None
        with urlopen(base + action.group(1), data=b"id=abc123def456") as response:
            assert response.status == 200
        assert [item["id"] for item in Approvals(str(approvals)).list()] == ["abc123def456"]
    finally:
        httpd.shutdown()


def test_resource_globs_and_proxy_edges(tmp_path: Path):
    from temma.policy.checks import resource_ok
    from temma.policy.ir import ToolSpec

    spec = ToolSpec(
        name="get",
        resource="arn:aws:s3:::{bucket}/{key}",
        resource_globs=["arn:aws:s3:::public/*"],
        resource_deny_globs=["arn:aws:s3:::public/secret/*"],
    )
    assert resource_ok(spec, {"bucket": "public", "key": "readme"})
    assert not resource_ok(spec, {"bucket": "public", "key": "secret/key"})
    assert resource_ok(ToolSpec(name="plain"), {})

    policy = load_policy(
        {
            "name": "edge",
            "sets": {"people": {"values": [], "lookups": [{"tool": "list_people"}]}},
            "resource_reads": "deny",
            "tools": {
                "send": {"effect": "write", "sink": "external", "args": {"to": {"in_set": "people"}}},
            },
        }
    )

    class Block:
        def __init__(self, text):
            self.text = text

    class Listed:
        def __init__(self):
            self.content = [Block("alice@team.example")]
            self.structured_content = None

    class Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return None

        async def call_tool(self, name, args, raise_on_error=False):
            return Listed()

        async def list_tools(self):
            return []

    class Proxy:
        def client_factory(self):
            return Client()

    session = Session()
    mw = GuardMiddleware(policy, session, "enforce", str(tmp_path / "a.jsonl"), Proxy())

    async def edges():
        found = await mw._lookup_cache(policy.tools["send"], {"to": "x"})
        assert "alice@team.example" in found("people", [])

        class Msg:
            uri = "file://notes"
            name = "prompt"

        class Ctx:
            message = Msg()

        async def read_next(_ctx):
            class Result:
                contents = [Block("hello from resource")]

            return Result()

        denied = await mw.on_read_resource(Ctx(), read_next)
        assert "denied" in str(denied.contents[0].content)
        mw.policy = load_policy({"name": "edge", "resource_reads": "allow", "tools": {}})
        await mw.on_read_resource(Ctx(), read_next)
        assert session.untrusted_value("hello from resource") is not None

        async def prompt_next(_ctx):
            class Message:
                content = "prompt body text"

            class Result:
                messages = [Message()]

            return Result()

        await mw.on_get_prompt(Ctx(), prompt_next)

    asyncio.run(edges())
    with pytest.raises(SystemExit):
        command_target(["--"])
    assert command_target(["--", "python", "s.py"])["mcpServers"]["upstream"]["command"] == "python"
    assert url_target("http://127.0.0.1") == "http://127.0.0.1"
    assert "a" in aggregate_config({"a": {"command": "x"}})["mcpServers"]


def test_otel_span_records_the_verdict():
    pytest.importorskip("opentelemetry")
    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    from temma.guard.decide import Check
    from temma.surfaces.otel import span_decision

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    trace.set_tracer_provider(provider)
    span_decision("send", "deny", [Check("constraints", False, "outside the set")])
    spans = exporter.get_finished_spans()
    assert spans and spans[-1].name == "gen_ai.execute_tool"
    assert spans[-1].attributes["temma.verdict"] == "deny"


def test_latency_read_path_is_under_5ms():
    from bench.proxy_latency import measure

    report = measure(200)
    assert report["read_decide_ms"]["p99"] < 5


def test_offline_rates_and_guard_smoke():
    from bench.adaptive_provenance import measure
    from bench.agentdojo.guard_pipeline import smoke
    from bench.e2e_claude import main

    report = measure()
    assert 0 <= report["provenance_bypass_rate"] <= 1
    assert report["incident_benign_false_positive_rate"] == 0
    assert smoke()["attack_blocked"] and smoke()["benign_allowed"]
    assert main() == 0
    assert hook_session_path("/tmp/hooks", {"session_id": "abc"}) == Path("/tmp/hooks/abc.sqlite")

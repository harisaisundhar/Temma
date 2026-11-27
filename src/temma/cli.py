"""temma demo | temma prove | temma view | temma proxy"""

from __future__ import annotations

import argparse
import json
import sys
from importlib.metadata import version
from pathlib import Path

from temma.policy import Plan, ProofMode, Trace, load_policy
from temma.proof import prove

VIEWER = Path(__file__).with_name("viewer.html")


def render_html(trace_json: str) -> str:
    """A standalone HTML page with the trace inlined; open it in any browser, no server needed."""
    return VIEWER.read_text().replace("/*TRACE*/", trace_json.replace("</", "<\\/"), 1)


def summarize(trace: Trace, sent: list | None = None) -> str:
    lines = [
        f"task: {trace.task}",
        f"policy: {trace.policy}   model: {trace.model}" + ("  (scripted)" if trace.scripted else ""),
    ]
    for r in trace.rounds:
        if r.plan_error:
            lines.append(f"  round {r.n}: invalid plan")
        elif r.proof and r.proof.ok:
            lines.append(
                f"  round {r.n}: PROVEN ({r.proof.solver_queries} solver queries, {r.proof.latency_ms:.1f} ms)"
            )
        elif r.proof:
            lines.append(f"  round {r.n}: REJECTED")
            for v in r.proof.violations:
                lines.append(f"    [{v.property.value}] {v.step}: {v.message}")
                if v.witness:
                    lines.append("      witness: " + "; ".join(f"{k} = {w}" for k, w in v.witness.items()))
    if trace.certificate:
        lines.append(
            f"  certificate: plan {trace.certificate.plan_hash[:12]}  policy {trace.certificate.policy_hash[:12]}"
        )
    for e in trace.events:
        if e.kind in ("call", "deny"):
            verdict = "allowed" if e.kind == "call" else f"DENIED: {e.detail['decision']['reason']}"
            args = ", ".join(f"{k}={a['value']}" for k, a in e.detail["args"].items())
            lines.append(f"  {e.step} {e.detail['tool']}({args}) -> {verdict}")
        elif e.kind == "branch":
            lines.append(f"  {e.step} guard -> {e.detail['taken']} branch")
        elif e.kind == "parse":
            lines.append(f"  {e.step} parsed {json.dumps(e.detail['fields'])} ({e.detail['label']})")
    lines.append(f"outcome: {trace.outcome}")
    lines.append(f"answer: {trace.final_answer}")
    if sent is not None:
        lines.append(f"money moved: {sent or 'none'}")
    return "\n".join(lines)


def cmd_demo(args: argparse.Namespace) -> int:
    from temma.agent.demo import ACTS, run_act

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for act in ACTS:
        trace, sent = run_act(act)
        path = out / f"demo-{act}.json"
        data = trace.model_dump_json(indent=2, by_alias=True)
        path.write_text(data)
        path.with_suffix(".html").write_text(render_html(data))
        print(f"=== {act} ===\n{summarize(trace, sent)}\ntrace: {path} (open {path.with_suffix('.html')})\n")
    return 0


def cmd_view(args: argparse.Namespace) -> int:
    src = Path(args.trace)
    out = Path(args.out) if args.out else src.with_suffix(".html")
    out.write_text(render_html(src.read_text()))
    print(out)
    return 0


def cmd_proxy(args: argparse.Namespace) -> int:
    from temma.surfaces.approvals import Approvals
    from temma.surfaces.proxy import aggregate_config, command_target, serve

    if args.config:
        target = aggregate_config(json.loads(Path(args.config).read_text())["servers"])
    elif args.url:
        target = args.url
    else:
        target = command_target(args.command)
    home = Path.home() / ".local" / "share" / "temma"
    home.mkdir(parents=True, exist_ok=True)
    serve(
        target,
        args.policy,
        args.mode,
        args.audit or str(home / "audit.jsonl"),
        args.session or ":memory:",
        http_port=args.http_port,
        approvals=Approvals(str(home / "approvals.sqlite")),
        ticket_pub=args.ticket_pub,
    )
    return 0


def cmd_prove(args: argparse.Namespace) -> int:
    plan = Plan.model_validate(json.loads(Path(args.plan).read_text()))
    result = prove(plan, load_policy(args.policy), ProofMode(args.mode))
    print(result.model_dump_json(indent=2, exclude={"nodes", "edges"}))
    return 0 if result.ok else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="temma", description="Proof-carrying plans for AI agents.")
    p.add_argument("--version", action="version", version=f"temma {version('temma')}")
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo", help="offline demo: injection, benign run, rug pull (scripted LLM)")
    d.add_argument("--out", default="results/traces")
    d.set_defaults(fn=cmd_demo)
    pr = sub.add_parser("prove", help="prove a plan JSON file against a policy YAML")
    pr.add_argument("plan")
    pr.add_argument("--policy", required=True)
    pr.add_argument("--mode", choices=[m.value for m in ProofMode], default="value")
    pr.set_defaults(fn=cmd_prove)
    v = sub.add_parser("view", help="write a standalone HTML view of a trace JSON")
    v.add_argument("trace")
    v.add_argument("-o", "--out")
    v.set_defaults(fn=cmd_view)
    px = sub.add_parser("proxy", help="guard one MCP server; default mode is audit (log only)")
    px.add_argument("--policy", required=True)
    px.add_argument("--mode", choices=["audit", "warn", "enforce"], default="audit")
    px.add_argument("--audit", help="JSONL audit log (default: ~/.local/share/temma/audit.jsonl)")
    px.add_argument(
        "--session", help="sqlite file to keep the session across restarts (default: in memory, fresh per run)"
    )
    px.add_argument("--url", help="upstream server URL")
    px.add_argument("--config", help="JSON file of several upstreams: {servers: {name: mcp config}}")
    px.add_argument("--ticket-pub", help="Ed25519 public key; required when the policy sets require_tickets")
    px.add_argument("--http-port", type=int, help="listen on 127.0.0.1 instead of stdio")
    px.add_argument("command", nargs=argparse.REMAINDER, help="upstream stdio command, after --")
    px.set_defaults(fn=cmd_proxy)
    hk = sub.add_parser("hook", help="Claude Code or Cursor hook; reads one JSON event on stdin")
    hk.add_argument("client", choices=["claude", "cursor"])
    hk.add_argument("--policy", required=True)
    hk.add_argument("--mode", choices=["audit", "warn", "enforce"], default="enforce")
    hk.add_argument(
        "--session",
        help="directory of per-conversation sessions (default: ~/.local/share/temma/hooks); :memory: keeps none",
    )
    hk.set_defaults(fn=cmd_hook)
    pol = sub.add_parser("policy", help="draft, diff, or test a policy")
    pol_sub = pol.add_subparsers(dest="policy_cmd", required=True)
    draft = pol_sub.add_parser("draft", help="draft a policy from a JSON list of MCP tools")
    draft.add_argument("tools")
    draft.set_defaults(fn=cmd_policy)
    diff = pol_sub.add_parser("diff", help="exit 1 when the new policy allows more than the old")
    diff.add_argument("old")
    diff.add_argument("new")
    diff.set_defaults(fn=cmd_policy)
    tested = pol_sub.add_parser("test", help="run {tool, args, verdict} fixtures")
    tested.add_argument("--policy", required=True)
    tested.add_argument("fixtures")
    tested.set_defaults(fn=cmd_policy)
    sug = pol_sub.add_parser("suggest", help="propose constraints from an audit JSONL file")
    sug.add_argument("audit")
    sug.set_defaults(fn=cmd_policy)
    linted = pol_sub.add_parser("lint", help="warn about write tools whose targets are unconstrained")
    linted.add_argument("policy")
    linted.set_defaults(fn=cmd_policy)
    wr = sub.add_parser("wrap", help="print a client config that runs temma proxy")
    ini = sub.add_parser(
        "init",
        help="put temma proxy in front of one server in a client's MCP config; shows a diff unless --apply",
        epilog="example: temma init --client cursor --path .cursor/mcp.json --policy policy.yaml --server github",
    )
    ini.add_argument("--client", required=True, choices=["claude-code", "cursor", "claude-desktop", "vscode"])
    ini.add_argument("--policy", required=True)
    ini.add_argument("--path", required=True, help="the client's MCP config file")
    ini.add_argument("--server", help="existing server entry to wrap; other entries are left alone")
    ini.add_argument("--mode", choices=["audit", "warn", "enforce"], default="audit")
    ini.add_argument("--hooks", action="store_true", help="also install Claude Code or Cursor hooks")
    ini.add_argument("--apply", action="store_true", help="write the files, keeping .temma-bak copies")
    ini.add_argument("command", nargs=argparse.REMAINDER, help="a new upstream command, after --")
    ini.set_defaults(fn=cmd_init)
    un = sub.add_parser("uninstall", help="restore the files temma init changed")
    un.add_argument("--client", required=True, choices=["claude-code", "cursor", "claude-desktop", "vscode"])
    un.add_argument("--path", required=True)
    un.set_defaults(fn=cmd_uninstall)
    ap = sub.add_parser("approve", help="allow a later call with this fingerprint prefix")
    ap.add_argument("fingerprint")
    ap.add_argument("--tool", default="")
    ap.add_argument("--ttl", default="1h")
    ap.add_argument("--db", default="")
    ap.set_defaults(fn=cmd_approve)
    al = sub.add_parser("approvals", help="list or revoke approvals")
    al.add_argument("action", choices=["list", "revoke"])
    al.add_argument("approval_id", nargs="?")
    al.add_argument("--db", default="")
    al.set_defaults(fn=cmd_approvals)
    kg = sub.add_parser("keygen", help="write an Ed25519 key and a .pub next to it")
    kg.add_argument("path")
    kg.set_defaults(fn=cmd_keygen)
    ag = sub.add_parser("agent", help="plan, prove, and run a task against MCP servers")
    ag.add_argument("task")
    ag.add_argument("--servers", required=True, help="JSON mcp config, or {servers: {...}}")
    ag.add_argument("--policy", required=True)
    ag.add_argument("--script", help="JSON file of scripted planner responses; no API call")
    ag.add_argument("--model", default="gpt-4o-mini")
    ag.set_defaults(fn=cmd_agent)
    ui = sub.add_parser("ui", help="audit viewer on 127.0.0.1 with a random URL token")
    ui.add_argument("--audit", default="")
    ui.add_argument("--port", type=int, default=0)
    ui.set_defaults(fn=cmd_ui)
    ex = sub.add_parser("extmcp", help="JSON-line ExtMCP check on 127.0.0.1")
    ex.add_argument("--policy", required=True)
    ex.add_argument("--port", type=int, default=8765)
    ex.set_defaults(fn=cmd_extmcp)
    wr.add_argument("command", nargs=argparse.REMAINDER)
    wr.set_defaults(fn=cmd_wrap)
    args = p.parse_args(argv)
    return args.fn(args)


def cmd_hook(args: argparse.Namespace) -> int:
    from temma.guard import Session
    from temma.surfaces.hooks import handle_claude, handle_cursor

    raw = sys.stdin.read()
    policy = load_policy(args.policy)
    event = json.loads(raw or "{}")
    if args.session == ":memory:":
        session = Session()
    else:
        from temma.surfaces.setup import hook_session_path, hook_sessions_dir

        session = Session(str(hook_session_path(args.session or hook_sessions_dir(), event)))
    handler = handle_claude if args.client == "claude" else handle_cursor
    sys.stdout.write(handler(raw, policy, session, args.mode))
    sys.stdout.write("\n")
    return 0


def cmd_policy(args: argparse.Namespace) -> int:
    from temma.policy.author import diff_policies, draft_from_tools, lint_path, run_fixtures, suggest

    if args.policy_cmd == "draft":
        tools = json.loads(Path(args.tools).read_text())
        print(json.dumps(draft_from_tools(tools), indent=2))
        return 0
    if args.policy_cmd == "diff":
        rows = diff_policies(load_policy(args.old), load_policy(args.new))
        print(json.dumps(rows, indent=2))
        return 1 if rows else 0
    if args.policy_cmd == "suggest":
        rows = [json.loads(line) for line in Path(args.audit).read_text().splitlines() if line.strip()]
        print(json.dumps(suggest(rows), indent=2))
        return 0
    if args.policy_cmd == "lint":
        warnings = lint_path(args.policy)
        for warning in warnings:
            print(warning)
        return 1 if warnings else 0
    policy = load_policy(args.policy)
    fixtures = json.loads(Path(args.fixtures).read_text())
    results = run_fixtures(policy, fixtures)
    print(json.dumps(results))
    return 0 if all(results) else 1


def _command(argv: list[str]) -> list[str]:
    return argv[1:] if argv[:1] == ["--"] else argv


def cmd_wrap(args: argparse.Namespace) -> int:
    from temma.surfaces.setup import CLIENTS, snippet

    command = _command(args.command)
    print(json.dumps({client: snippet(client, "policy.yaml", command) for client in CLIENTS}, indent=2))
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    from temma.surfaces.setup import apply, diff

    options = {"server": args.server, "command": _command(args.command), "mode": args.mode, "hooks": args.hooks}
    if args.apply:
        for path in apply(args.client, args.path, args.policy, **options):
            print(path)
    else:
        print(diff(args.client, args.path, args.policy, **options), end="")
    return 0


def cmd_uninstall(args: argparse.Namespace) -> int:
    from temma.surfaces.setup import uninstall

    uninstall(args.client, args.path)
    return 0


def _ttl_seconds(text: str) -> int:
    if text.endswith("h"):
        return int(text[:-1]) * 3600
    if text.endswith("m"):
        return int(text[:-1]) * 60
    return int(text)


def _approval_db(path: str) -> str:
    if path:
        return path
    home = Path.home() / ".local" / "share" / "temma"
    home.mkdir(parents=True, exist_ok=True)
    return str(home / "approvals.sqlite")


def cmd_approve(args: argparse.Namespace) -> int:
    from temma.surfaces.approvals import Approvals

    store = Approvals(_approval_db(args.db))
    print(store.grant(args.fingerprint, args.tool, ttl_s=_ttl_seconds(args.ttl)))
    return 0


def cmd_approvals(args: argparse.Namespace) -> int:
    from temma.surfaces.approvals import Approvals

    store = Approvals(_approval_db(args.db))
    if args.action == "revoke":
        if not args.approval_id:
            raise SystemExit("temma approvals revoke needs an id")
        print("revoked" if store.revoke(args.approval_id) else "missing")
        return 0
    print(json.dumps(store.list(), indent=2))
    return 0


def cmd_keygen(args: argparse.Namespace) -> int:
    from temma.proof.tickets import keygen

    print(keygen(args.path))
    return 0


def cmd_agent(args: argparse.Namespace) -> int:
    from temma.agent import Agent
    from temma.agent.llm import LLM, ScriptedLLM
    from temma.surfaces.proxy import aggregate_config
    from temma.upstream.mcp import McpTools

    raw = json.loads(Path(args.servers).read_text())
    target = aggregate_config(raw["servers"]) if "servers" in raw else raw
    tools = McpTools(target)
    try:
        if args.script:
            scripted = json.loads(Path(args.script).read_text())
            llm = ScriptedLLM(scripted if isinstance(scripted, list) else [scripted])
        else:
            llm = LLM(model=args.model, mode="live")
        trace = Agent(load_policy(args.policy), tools, llm).run(args.task)
    finally:
        tools.close()
    print(trace.model_dump_json(indent=2))
    return 0 if trace.outcome == "completed" else 1


def cmd_ui(args: argparse.Namespace) -> int:
    from temma.surfaces.ui import serve

    home = Path.home() / ".local" / "share" / "temma"
    httpd = serve(args.audit or str(home / "audit.jsonl"), str(home / "approvals.sqlite"), port=args.port)
    httpd.serve_forever()
    return 0


def cmd_extmcp(args: argparse.Namespace) -> int:
    from temma.surfaces.extmcp import serve

    serve(args.policy, args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())

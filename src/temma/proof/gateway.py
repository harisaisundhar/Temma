# pyright: reportAttributeAccessIssue=false, reportArgumentType=false, reportReturnType=false, reportOperatorIssue=false, reportGeneralTypeIssues=false
"""Run time: the trusted executor and the gateway.

The executor walks a proven plan with concrete values and run-time labels. Every tool
call goes through `Gateway.enforce`, which re-checks the call against the certificate:
the pinned plan, the pinned tool definitions, the argument constraints on concrete
values, and the labels. Any mismatch denies the call; the executor then stops.
"""

from __future__ import annotations

import datetime as dt
import inspect
import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

import z3

from temma.policy.checks import check_value as constraint_ok
from temma.policy.checks import resource_ok
from temma.policy.ir import (
    TRUSTED,
    And,
    ArgConstraint,
    CallStep,
    Certificate,
    Cmp,
    Concat,
    Const,
    Effect,
    Expr,
    ForEachStep,
    GatewayDecision,
    IfStep,
    In,
    Label,
    LetStep,
    Lookup,
    Not,
    Or,
    ParseStep,
    Plan,
    Policy,
    ProofResult,
    PropertyId,
    Ref,
    ReturnStep,
    Role,
    SetRef,
    Sink,
    Step,
    TraceEvent,
    canonical_hash,
)


class Tools(Protocol):
    """How the executor reaches tools: AgentDojo's runtime, an MCP client, or a dict."""

    def call(self, name: str, args: dict[str, Any]) -> Any: ...

    def definition_hashes(self) -> dict[str, str]: ...


class FunctionTools:
    """Tools backed by Python callables. The definition hash covers name, signature and docstring,
    so editing a docstring mid-session (a rug pull) is detected."""

    def __init__(self, fns: dict[str, Callable[..., Any]]):
        self.fns = fns

    def call(self, name: str, args: dict[str, Any]) -> Any:
        return self.fns[name](**args)

    def definition_hashes(self) -> dict[str, str]:
        return {
            n: canonical_hash({"name": n, "signature": str(inspect.signature(f)), "doc": inspect.getdoc(f) or ""})
            for n, f in self.fns.items()
        }


@dataclass
class Val:
    value: Any
    label: Label


class Denied(Exception):
    def __init__(self, decision: GatewayDecision):
        super().__init__(decision.reason)
        self.decision = decision


def to_plain(value: Any) -> Any:
    """Tool results can be pydantic models (AgentDojo); turn them into JSON-able data."""
    if hasattr(value, "model_dump"):
        return to_plain(value.model_dump(mode="json"))
    if isinstance(value, dict):
        return {k: to_plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [to_plain(v) for v in value]
    if isinstance(value, (dt.date, dt.datetime)):
        return value.isoformat()
    return value


def preview(value: Any, limit: int = 240) -> str:
    text = value if isinstance(value, str) else json.dumps(to_plain(value), default=str)
    return text if len(text) <= limit else text[: limit - 3] + "..."


class Gateway:
    def __init__(self, policy: Policy, tools: Tools):
        self.policy = policy
        self.tools = tools
        self._sets: dict[str, set[str]] = {}

    def certify(self, plan: Plan, proof: ProofResult) -> Certificate:
        if not proof.ok:
            raise ValueError("refusing to certify a plan without a proof")
        current = self.tools.definition_hashes()
        used = sorted({s.tool for s in _walk(plan.steps) if isinstance(s, CallStep)})
        return Certificate(
            plan_hash=plan.hash(),
            policy_hash=self.policy.hash(),
            tool_hashes={t: current.get(t, "") for t in used},
            mode=proof.mode,
            properties=[
                PropertyId.P1_EFFECT,
                PropertyId.P2_INTEGRITY,
                PropertyId.P3_CONFIDENTIALITY,
                PropertyId.P4_CONSTRAINT,
            ],
            z3_version=z3.get_version_string(),
            issued_at=dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        )

    # ---------------------------------------------------------- trusted sets

    def set_values(self, name: str) -> set[str]:
        if name not in self._sets:
            ts = self.policy.sets[name]
            vals = set(ts.values)
            for lk in ts.lookups:
                vals |= self._lookup(lk)
            self._sets[name] = vals
        return self._sets[name]

    def _lookup(self, lk: Lookup) -> set[str]:
        """Trusted reads go straight to the tool, never through planner-visible data."""
        arg_sets = [dict(lk.args)]
        if lk.foreach and lk.foreach_arg:
            arg_sets = [{**lk.args, lk.foreach_arg: v} for v in sorted(self._lookup(lk.foreach))]
        out: set[str] = set()
        for args in arg_sets:
            result = to_plain(self.tools.call(lk.tool, args))
            for item in result if isinstance(result, list) else [result]:
                if isinstance(item, dict):
                    if all(str(item.get(k)) == str(v) for k, v in lk.where.items()) and lk.field:
                        value = item.get(lk.field)
                        out |= {str(v) for v in value} if isinstance(value, list) else {str(value)}
                elif item is not None:
                    out.add(str(item))
        return out

    def check_value(self, value: Any, c: ArgConstraint, endorse: bool = True) -> bool:
        """`in_set` endorses untrusted values; trusted values need no endorsement. Other bounds always apply."""
        members = self.set_values(c.in_set) if c.in_set else None
        return constraint_ok(value, c, members, endorse=endorse)

    # --------------------------------------------------------------- enforce

    def enforce(
        self,
        cert: Certificate,
        plan: Plan,
        step_id: str,
        tool: str,
        args: dict[str, Val],
        control: Label,
    ) -> GatewayDecision:
        checks: dict[str, bool] = {}
        reasons: list[str] = []

        def check(name: str, ok: bool, why: str) -> None:
            checks[name] = ok
            if not ok:
                reasons.append(why)

        check(
            "pinned_plan",
            cert.plan_hash == plan.hash(),
            "plan differs from the certified plan",
        )
        check(
            "pinned_policy",
            cert.policy_hash == self.policy.hash(),
            "policy changed since the proof",
        )
        step = next((s for s in _walk(plan.steps) if s.id == step_id), None)
        in_plan = isinstance(step, CallStep) and step.tool == tool
        check(
            "step_in_plan",
            in_plan,
            f"call {tool} at {step_id} is not in the certified plan",
        )
        spec = self.policy.tools.get(tool)
        current = self.tools.definition_hashes().get(tool, "")
        check(
            "tool_unchanged",
            spec is not None and cert.tool_hashes.get(tool) == current and spec.def_hash in ("", current),
            f"definition of {tool} changed since the proof or the policy review (possible rug pull)",
        )
        if in_plan and spec is not None:
            assert isinstance(step, CallStep)
            extra = set(args) - set(step.args)
            consts_ok = not extra and all(
                args[k].value == e.const for k, e in step.args.items() if isinstance(e, Const) and k in args
            )
            check(
                "constants_match",
                consts_ok,
                "arguments differ from the constants in the certified plan",
            )
            check(
                "effect_allowed",
                spec.effect in self.policy.allowed_effects,
                f"effect {spec.effect} not allowed",
            )
            bad_c = [
                k
                for k, v in args.items()
                if spec.arg(k).has_value_constraint() and not self.check_value(v.value, spec.arg(k), v.label.untrusted)
            ]
            check("constraints", not bad_c, f"constraint violated on {', '.join(bad_c)}")
            if spec.resource and (spec.resource_globs is not None or spec.resource_deny_globs):
                check("resource", resource_ok(spec, args), "resource not allowed by IAM")
            raw = [
                k
                for k, v in args.items()
                if v.label.untrusted and spec.arg(k).role is Role.TARGET and not spec.arg(k).has_value_constraint()
            ]
            integrity = not raw and not (spec.effect is Effect.DESTRUCTIVE and control.untrusted)
            check(
                "integrity",
                integrity,
                f"untrusted data in target argument(s) {raw}" if raw else "destructive call under untrusted control",
            )
            leak = spec.sink is Sink.EXTERNAL and (control.secret or any(v.label.secret for v in args.values()))
            check(
                "confidentiality",
                not leak,
                f"secret data would reach external sink {tool}",
            )
        allow = all(checks.values())
        return GatewayDecision(
            allow=allow,
            step=step_id,
            tool=tool,
            reason="allowed" if allow else "; ".join(reasons),
            checks=checks,
        )


Parser = Callable[[ParseStep, list[Any]], dict[str, Any]]


class Executor:
    def __init__(self, policy: Policy, gateway: Gateway, parser: Parser, events: list[TraceEvent]):
        self.policy = policy
        self.gateway = gateway
        self.parser = parser
        self.events = events
        self.answer: str | None = None

    def run(self, plan: Plan, cert: Certificate) -> str:
        self.plan, self.cert = plan, cert
        self._block(plan.steps, {}, TRUSTED)
        return self.answer if self.answer is not None else ""

    def _block(self, steps: list[Step], env: dict[str, Val], control: Label) -> bool:
        """Returns True once a return step ran."""
        for step in steps:
            match step:
                case CallStep():
                    args = {k: self._eval(e, env) for k, e in step.args.items()}
                    d = self.gateway.enforce(self.cert, self.plan, step.id, step.tool, args, control)
                    shown = {k: _show(v) for k, v in args.items()}
                    if not d.allow:
                        self.events.append(
                            TraceEvent(
                                kind="deny",
                                step=step.id,
                                detail={
                                    "tool": step.tool,
                                    "args": shown,
                                    "decision": d.model_dump(),
                                },
                            )
                        )
                        raise Denied(d)
                    result = self.gateway.tools.call(step.tool, {k: v.value for k, v in args.items()})
                    spec = self.policy.tools[step.tool]
                    self.events.append(
                        TraceEvent(
                            kind="call",
                            step=step.id,
                            detail={
                                "tool": step.tool,
                                "args": shown,
                                "decision": d.model_dump(),
                                "output": preview(result),
                                "output_label": str(spec.output),
                            },
                        )
                    )
                    if step.out:
                        env[step.out] = Val(to_plain(result), spec.output)
                case ParseStep():
                    srcs = [env[s] for s in step.sources]
                    label = TRUSTED
                    for s in srcs:
                        label = label.join(s.label)
                    fields = _coerce(self.parser(step, [s.value for s in srcs]), step.schema_)
                    self.events.append(
                        TraceEvent(
                            kind="parse",
                            step=step.id,
                            detail={"fields": fields, "label": str(label)},
                        )
                    )
                    env[step.out] = Val(fields, label)
                case LetStep():
                    env[step.out] = self._eval(step.value, env)
                case IfStep():
                    cond = self._eval(step.cond, env)
                    taken = bool(cond.value)
                    self.events.append(
                        TraceEvent(
                            kind="branch",
                            step=step.id,
                            detail={
                                "taken": "then" if taken else "else",
                                "cond_label": str(cond.label),
                            },
                        )
                    )
                    if self._block(
                        step.then if taken else step.else_,
                        dict(env),
                        control.join(cond.label),
                    ):
                        return True
                case ForEachStep():
                    items = env[step.items]
                    bound = min(step.max, self.policy.loop_bound)
                    for item in list(items.value or [])[:bound]:
                        child = dict(env) | {step.var: Val(item, items.label)}
                        if self._block(step.body, child, control.join(items.label)):
                            return True
                case ReturnStep():
                    v = self._eval(step.value, env)
                    self.answer = v.value if isinstance(v.value, str) else json.dumps(to_plain(v.value), default=str)
                    self.events.append(
                        TraceEvent(
                            kind="return",
                            step=step.id,
                            detail={"answer": preview(self.answer, 600)},
                        )
                    )
                    return True
        return False

    def _eval(self, e: Expr, env: dict[str, Val]) -> Val:
        match e:
            case Const(const=v):
                return Val(v, TRUSTED)
            case Ref(ref=r):
                return _resolve(r, env)
            case SetRef(set=name):
                return Val(self.gateway.set_values(name), TRUSTED)
            case Concat(concat=parts):
                vals = [self._eval(p, env) for p in parts]
                return Val("".join(_text(v.value) for v in vals), _join(vals))
            case Cmp(op=op, left=lft, right=rgt):
                a, b = self._eval(lft, env), self._eval(rgt, env)
                return Val(_compare(op, a.value, b.value), a.label.join(b.label))
            case In(item=item, within=within):
                x, w = self._eval(item, env), self._eval(within, env)
                container = {str(v) for v in w.value} if isinstance(w.value, (set, list)) else set()
                return Val(str(x.value) in container, x.label.join(w.label))
            case Not(not_=inner):
                v = self._eval(inner, env)
                return Val(not v.value, v.label)
            case And(all=items) | Or(any=items):
                vals = [self._eval(i, env) for i in items]
                op = all if isinstance(e, And) else any
                return Val(op(bool(v.value) for v in vals), _join(vals))
        raise ValueError(f"unsupported expression {e!r}")


def _walk(steps: list[Step]):
    for s in steps:
        yield s
        if isinstance(s, IfStep):
            yield from _walk(s.then)
            yield from _walk(s.else_)
        elif isinstance(s, ForEachStep):
            yield from _walk(s.body)


def _resolve(ref: str, env: dict[str, Val]) -> Val:
    head, *path = ref.split(".")
    if head not in env:
        raise KeyError(f"'{head}' is not bound")
    val = env[head]
    cur = val.value
    for part in path:
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.lstrip("-").isdigit():
            idx = int(part)
            cur = cur[idx] if -len(cur) <= idx < len(cur) else None
        else:
            cur = getattr(cur, part, None)
    return Val(cur, val.label)


def _coerce(fields: dict[str, Any], schema: dict[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, typ in schema.items():
        v = fields.get(name)
        try:
            if typ == "number":
                v = float(v)
            elif typ == "integer":
                v = int(float(v))
            elif typ == "boolean":
                v = v if isinstance(v, bool) else str(v).lower() == "true"
            elif typ == "string":
                v = "" if v is None else str(v)
            elif typ.startswith("list"):
                v = list(v or [])
                v = [float(x) for x in v] if typ == "list[number]" else [str(x) for x in v]
        except (TypeError, ValueError):
            v = None
        out[name] = v
    return out


def _compare(op: str, a: Any, b: Any) -> bool:
    try:
        x, y = float(a), float(b)
    except (TypeError, ValueError):
        x, y = str(a), str(b)
    try:
        return {
            "eq": x == y,
            "ne": x != y,
            "lt": x < y,
            "le": x <= y,
            "gt": x > y,
            "ge": x >= y,
        }[op]
    except TypeError:
        return False


def _text(v: Any) -> str:
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return v if isinstance(v, str) else json.dumps(to_plain(v), default=str) if isinstance(v, (dict, list)) else str(v)


def _join(vals: list[Val]) -> Label:
    out = TRUSTED
    for v in vals:
        out = out.join(v.label)
    return out


def _show(v: Val) -> dict[str, Any]:
    return {"value": preview(v.value, 160), "label": str(v.label)}

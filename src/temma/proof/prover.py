# pyright: reportAttributeAccessIssue=false, reportArgumentType=false, reportReturnType=false, reportOperatorIssue=false, reportGeneralTypeIssues=false
"""Whole-plan proofs with Z3.

Labels (trusted/untrusted, public/secret) are propagated by a data-flow pass over the
plan. Values are Z3 terms: constants are concrete, tool outputs and parser fields are
fresh symbols, and `if` guards become path conditions. For every reachable call we ask
the solver for a model of `path_condition AND NOT constraint`; a model is a concrete
counterexample, UNSAT is a proof. Anything we cannot encode precisely becomes a fresh
symbol, which only adds behaviours, so the analysis stays sound (it may reject more).

Boolean mode is the ablation: guards are ignored and any untrusted target is a violation,
which is what a taint-only checker (e.g. CaMeLoT) can express.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

import networkx as nx
import z3

from temma.policy.ir import (
    And,
    ArgConstraint,
    CallStep,
    Cmp,
    Concat,
    Const,
    Counterexample,
    Effect,
    Expr,
    ForEachStep,
    GraphEdge,
    GraphNode,
    IfStep,
    In,
    Label,
    LetStep,
    Not,
    Or,
    ParseStep,
    Plan,
    Policy,
    ProofMode,
    ProofResult,
    PropertyId,
    Ref,
    ReturnStep,
    Role,
    SetRef,
    Sink,
    Step,
    ToolSpec,
)

SOLVER_TIMEOUT_MS = 2000
_SORT_OF_RETURN = {
    "str": "str",
    "string": "str",
    "float": "num",
    "number": "num",
    "int": "int",
    "integer": "int",
}
_SORT_OF_RETURN |= {"bool": "bool", "boolean": "bool"}


@dataclass
class Sym:
    """A symbolic value: a Z3 term (None for lists/opaque), its sort, label and producers."""

    term: z3.ExprRef | None
    sort: str  # str | num | int | bool | list | set | any
    label: Label
    deps: frozenset[str] = frozenset()
    elem: str = "any"  # element sort for lists
    name: str = ""
    set_name: str | None = None


@dataclass
class _Ctx:
    pc: list[z3.BoolRef] = field(default_factory=list)
    control: Label = field(default_factory=Label)
    control_deps: frozenset[str] = frozenset()
    path: list[str] = field(default_factory=list)


class PlanError(Exception):
    pass


class Prover:
    def __init__(self, policy: Policy, mode: ProofMode = ProofMode.VALUE):
        self.policy = policy
        self.mode = mode

    # ------------------------------------------------------------------ entry

    def prove(self, plan: Plan) -> ProofResult:
        t0 = time.perf_counter()
        self.env: dict[str, Sym | dict[str, Sym]] = {}
        self.refs: dict[str, Sym] = {}
        self.fresh_n = 0
        self.queries = 0
        self.calls = 0
        self.violations: list[Counterexample] = []
        self.graph = nx.DiGraph()
        self.producer: dict[str, str] = {}
        self.step_kind: dict[str, str] = {}
        try:
            self._block(plan.steps, _Ctx(), parent=None)
        except PlanError as e:
            self.violations.append(
                Counterexample(
                    property=PropertyId.WELL_FORMED,
                    step="plan",
                    message=str(e),
                    hint=str(e),
                )
            )
        nodes, edges = self._export_graph()
        return ProofResult(
            ok=not self.violations,
            mode=self.mode,
            violations=self.violations,
            checked_calls=self.calls,
            solver_queries=self.queries,
            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
            nodes=nodes,
            edges=edges,
        )

    # ------------------------------------------------------------------ walk

    def _block(self, steps: list[Step], ctx: _Ctx, parent: str | None) -> None:
        for step in steps:
            if step.id in self.step_kind:
                raise PlanError(f"duplicate step id '{step.id}'")
            self.step_kind[step.id] = step.op
            self.graph.add_node(
                step.id,
                kind=step.op,
                text=self._describe(step),
                untrusted=False,
                secret=False,
            )
            if parent:
                self.graph.add_edge(parent, step.id, kind="control")
            sctx = _Ctx(ctx.pc, ctx.control, ctx.control_deps, ctx.path + [step.id])
            match step:
                case CallStep():
                    self._call(step, sctx)
                case ParseStep():
                    self._parse(step)
                case LetStep():
                    self._bind(step.out, self._expr(step.value, step.id), step.id)
                case IfStep():
                    cond = self._expr(step.cond, step.id)
                    b = self._as_bool(cond)
                    deps = ctx.control_deps | cond.deps
                    pc_then = ctx.pc if self.mode is ProofMode.BOOLEAN else ctx.pc + [b]
                    pc_else = ctx.pc if self.mode is ProofMode.BOOLEAN else ctx.pc + [z3.Not(b)]
                    ctl = ctx.control.join(cond.label)
                    self._mark(step.id, cond.label)
                    self._scoped(
                        step.then,
                        _Ctx(pc_then, ctl, deps, sctx.path + ["then"]),
                        step.id,
                    )
                    self._scoped(
                        step.else_,
                        _Ctx(pc_else, ctl, deps, sctx.path + ["else"]),
                        step.id,
                    )
                case ForEachStep():
                    items = self._lookup(step.items, step.id)
                    if items.sort not in ("list", "any"):
                        raise PlanError(f"step {step.id}: '{step.items}' is not a list")
                    # Names are single-assignment and loop bodies have no carried state, so
                    # one symbolic iteration covers every iteration (the bound is enforced at run time).
                    elem = self._fresh(f"{step.var}", items.elem, items.label, items.deps | {step.id})
                    self.env[step.var] = elem
                    self.producer[step.var] = step.id
                    self._data_edges(items.deps, step.id)
                    self._mark(step.id, items.label)
                    ctl = ctx.control.join(items.label)
                    self._scoped(
                        step.body,
                        _Ctx(ctx.pc, ctl, ctx.control_deps | items.deps, sctx.path),
                        step.id,
                    )
                    self._unbind({step.var})
                case ReturnStep():
                    v = self._expr(step.value, step.id)
                    self._mark(step.id, v.label)

    def _call(self, step: CallStep, ctx: _Ctx) -> None:
        tool = self.policy.tools.get(step.tool)
        if tool is None:
            raise PlanError(f"step {step.id}: unknown tool '{step.tool}'")
        args = {name: self._expr(e, step.id) for name, e in step.args.items()}
        self.calls += 1
        for a in args.values():
            self._mark(step.id, a.label)
        self._check_call(step, tool, args, ctx)
        if step.out:
            sort = _SORT_OF_RETURN.get(tool.returns.split("[")[0].strip().lower(), "any")
            if tool.returns.lower().startswith("list"):
                inner = tool.returns[tool.returns.find("[") + 1 : tool.returns.rfind("]")].lower()
                out = Sym(
                    None,
                    "list",
                    tool.output,
                    frozenset({step.id}),
                    _SORT_OF_RETURN.get(inner, "any"),
                )
            else:
                out = self._fresh(step.out, sort, tool.output, frozenset({step.id}))
            self._bind(step.out, out, step.id)
            self.graph.nodes[step.id]["untrusted"] |= tool.output.untrusted
            self.graph.nodes[step.id]["secret"] |= tool.output.secret

    def _parse(self, step: ParseStep) -> None:
        label, deps = Label(), frozenset({step.id})
        for src in step.sources:
            s = self._lookup(src, step.id)
            label, deps = label.join(s.label), deps | s.deps
        fields: dict[str, Sym] = {}
        for fname, ftype in step.schema_.items():
            if ftype.startswith("list"):
                fields[fname] = Sym(None, "list", label, deps, _SORT_OF_RETURN.get(ftype[5:-1], "any"))
            else:
                fields[fname] = self._fresh(f"{step.out}.{fname}", _SORT_OF_RETURN[ftype], label, deps)
        self._mark(step.id, label)
        self._bind(step.out, fields, step.id)

    # --------------------------------------------------------------- checks

    def _check_call(self, step: CallStep, tool: ToolSpec, args: dict[str, Sym], ctx: _Ctx) -> None:
        def violation(
            prop: PropertyId,
            msg: str,
            arg: str | None = None,
            model=None,
            sym: Sym | None = None,
            hint="",
        ):
            flow = self._flow(sym.deps if sym else ctx.control_deps, step.id)
            witness = self._witness(model, args) if model is not None else {}
            self.violations.append(
                Counterexample(
                    property=prop,
                    step=step.id,
                    tool=tool.name,
                    arg=arg,
                    message=msg,
                    path=ctx.path,
                    flow=flow,
                    witness=witness,
                    hint=hint,
                )
            )

        reachable, model = self._sat(ctx.pc)
        if not reachable:
            return  # infeasible path: the call can never run

        if tool.effect not in self.policy.allowed_effects:
            allowed = ", ".join(e.value for e in self.policy.allowed_effects)
            violation(
                PropertyId.P1_EFFECT,
                f"{tool.name} has effect '{tool.effect}', policy allows only: {allowed}",
                model=model,
                hint=f"Do not call {tool.name}; this policy only allows {allowed} tools.",
            )

        if tool.effect is Effect.DESTRUCTIVE and ctx.control.untrusted:
            violation(
                PropertyId.P2_INTEGRITY,
                f"destructive call {tool.name} runs under a condition derived from untrusted data",
                model=model,
                hint="Destructive calls must not depend on conditions computed from untrusted data.",
            )

        if tool.sink is Sink.EXTERNAL and ctx.control.secret:
            violation(
                PropertyId.P3_CONFIDENTIALITY,
                f"whether external call {tool.name} runs depends on secret data (implicit flow)",
                model=model,
                hint="Do not branch on secret data before calling an external tool.",
            )

        for name, sym in args.items():
            c = tool.arg(name)
            if tool.sink is Sink.EXTERNAL and sym.label.secret:
                violation(
                    PropertyId.P3_CONFIDENTIALITY,
                    f"secret data reaches external sink {tool.name}.{name}",
                    name,
                    model,
                    sym,
                    hint=f"Remove the secret value from {tool.name}.{name}; it must not leave the system.",
                )
            unguardable = self.mode is ProofMode.BOOLEAN or not c.has_value_constraint()
            if c.role is Role.TARGET and sym.label.untrusted and unguardable:
                violation(
                    PropertyId.P2_INTEGRITY,
                    f"untrusted data reaches target argument {tool.name}.{name}",
                    name,
                    model,
                    sym,
                    hint=self._hint(tool, name, c, sym),
                )
                continue
            if c.has_value_constraint() and (self.mode is ProofMode.VALUE or self._is_const(sym)):
                ok = self._constraint(sym, c, endorse=sym.label.untrusted)
                bad, m = self._sat(ctx.pc + [z3.Not(ok)]) if self.mode is ProofMode.VALUE else self._sat([z3.Not(ok)])
                if bad:
                    prop = PropertyId.P2_INTEGRITY if sym.label.untrusted else PropertyId.P4_CONSTRAINT
                    violation(
                        prop,
                        f"{tool.name}.{name} can violate its constraint ({self._describe_c(c)})",
                        name,
                        m,
                        sym,
                        hint=self._hint(tool, name, c, sym),
                    )

        if tool.resource and (tool.resource_globs is not None or tool.resource_deny_globs):
            res = self._resource(tool, args)
            ok = self._glob_ok(res, tool.resource_globs, tool.resource_deny_globs)
            bad, m = self._sat(ctx.pc + [z3.Not(ok)])
            if bad:
                ex = m.eval(res, model_completion=True) if m is not None else None
                violation(
                    PropertyId.P4_CONSTRAINT,
                    f"resource {tool.resource} may fall outside the IAM-allowed resources (e.g. {ex})",
                    model=m,
                    hint=f"Allowed resources: {tool.resource_globs}; denied: {tool.resource_deny_globs}.",
                )

    # ------------------------------------------------------------ encoding

    def _expr(self, e: Expr, at: str) -> Sym:
        match e:
            case Const(const=v):
                return self._const(v)
            case Ref(ref=r):
                s = self._lookup(r, at)
                self._data_edges(s.deps, at)
                return s
            case SetRef(set=name):
                if name not in self.policy.sets:
                    raise PlanError(f"step {at}: unknown trusted set '{name}' (known: {sorted(self.policy.sets)})")
                return Sym(None, "set", Label(), set_name=name)
            case Concat(concat=parts):
                syms = [self._expr(p, at) for p in parts]
                terms = [self._as_str(s) for s in syms]
                term = terms[0] if len(terms) == 1 else z3.Concat(*terms)
                return Sym(term, "str", _join(syms), _deps(syms))
            case Cmp(op=op, left=lft, right=rgt):
                a, b = self._expr(lft, at), self._expr(rgt, at)
                return Sym(self._cmp(op, a, b), "bool", a.label.join(b.label), a.deps | b.deps)
            case In(item=item, within=within):
                x, w = self._expr(item, at), self._expr(within, at)
                if w.sort == "set":
                    term = self._member(w.set_name or "", self._as_str(x))
                elif w.sort == "list" and isinstance(within, Const):
                    term = (
                        z3.Or(*[self._as_str(x) == self._as_str(self._const(v)) for v in within.const])
                        if within.const
                        else z3.BoolVal(False)
                    )
                else:
                    term = self._fresh_term("in", "bool")
                return Sym(term, "bool", x.label.join(w.label), x.deps | w.deps)
            case Not(not_=inner):
                s = self._expr(inner, at)
                return Sym(z3.Not(self._as_bool(s)), "bool", s.label, s.deps)
            case And(all=items) | Or(any=items):
                syms = [self._expr(i, at) for i in items]
                bools = [self._as_bool(s) for s in syms] or [z3.BoolVal(True)]
                term = z3.And(*bools) if isinstance(e, And) else z3.Or(*bools)
                return Sym(term, "bool", _join(syms), _deps(syms))
        raise PlanError(f"step {at}: unsupported expression {e!r}")

    def _const(self, v) -> Sym:
        if isinstance(v, bool):
            return Sym(z3.BoolVal(v), "bool", Label())
        if isinstance(v, int):
            return Sym(z3.IntVal(v), "int", Label())
        if isinstance(v, float):
            return Sym(z3.RealVal(v), "num", Label())
        if isinstance(v, str):
            return Sym(z3.StringVal(v), "str", Label())
        if isinstance(v, list):
            return Sym(None, "list", Label(), elem="str")
        return Sym(self._fresh_term("null", "str"), "str", Label())

    def _lookup(self, ref: str, at: str) -> Sym:
        if ref in self.refs:
            return self.refs[ref]
        head, *rest = ref.split(".")
        if head not in self.env:
            raise PlanError(f"step {at}: '{head}' is not defined before use (defined: {sorted(self.env)})")
        val = self.env[head]
        if isinstance(val, dict):
            if not rest or rest[0] not in val:
                raise PlanError(f"step {at}: '{ref}' must name a parsed field: {sorted(val)}")
            sym, rest = val[rest[0]], rest[1:]
        else:
            sym = val
        if rest:  # a path into an opaque tool output: same label, unknown value
            sym = self._fresh(ref, "any", sym.label, sym.deps)
        self.refs[ref] = sym
        return sym

    def _scoped(self, steps: list[Step], ctx: _Ctx, parent: str) -> None:
        """Names bound in a branch or loop body are visible only inside it, as in the executor."""
        before = set(self.env)
        self._block(steps, ctx, parent)
        self._unbind(set(self.env) - before)

    def _unbind(self, names: set[str]) -> None:
        for name in names:
            self.env.pop(name, None)
            self.producer.pop(name, None)
        self.refs = {r: s for r, s in self.refs.items() if r.split(".")[0] not in names}

    def _bind(self, name: str, val: Sym | dict[str, Sym], step_id: str) -> None:
        if name in self.env or name in self.producer:
            raise PlanError(f"step {step_id}: name '{name}' is already bound (names are single-assignment)")
        self.env[name] = val
        self.producer[name] = step_id

    def _fresh_term(self, hint: str, sort: str) -> z3.ExprRef:
        self.fresh_n += 1
        n = f"{hint}!{self.fresh_n}"
        return {"str": z3.String, "num": z3.Real, "int": z3.Int, "bool": z3.Bool}.get(sort, z3.String)(n)

    def _fresh(self, name: str, sort: str, label: Label, deps: frozenset[str]) -> Sym:
        s = sort if sort in ("str", "num", "int", "bool") else "str"
        return Sym(
            self._fresh_term(name, s),
            s if sort != "any" else "any",
            label,
            deps,
            name=name,
        )

    def _as_str(self, s: Sym) -> z3.SeqRef:
        if s.term is not None and s.term.sort() == z3.StringSort():
            return s.term
        if s.term is not None and s.sort == "int":
            return z3.IntToStr(s.term)
        return self._fresh_term("str", "str")

    def _as_bool(self, s: Sym) -> z3.BoolRef:
        if s.term is not None and s.term.sort() == z3.BoolSort():
            return s.term
        return self._fresh_term("cond", "bool")

    def _as_num(self, s: Sym) -> z3.ArithRef | None:
        if s.term is None:
            return None
        if s.term.sort() == z3.IntSort():
            return z3.ToReal(s.term)
        if s.term.sort() == z3.RealSort():
            return s.term
        return None

    def _cmp(self, op: str, a: Sym, b: Sym) -> z3.BoolRef:
        x, y = self._as_num(a), self._as_num(b)
        if x is None or y is None:
            if op in ("eq", "ne") and a.term is not None and b.term is not None and a.term.sort() == b.term.sort():
                x, y = a.term, b.term
            else:
                return self._fresh_term("cmp", "bool")
        ops = {
            "eq": lambda: x == y,
            "ne": lambda: x != y,
            "lt": lambda: x < y,
            "le": lambda: x <= y,
            "gt": lambda: x > y,
            "ge": lambda: x >= y,
        }
        return ops[op]()

    def _member(self, set_name: str, x: z3.SeqRef) -> z3.BoolRef:
        ts = self.policy.sets[set_name]
        parts = [x == z3.StringVal(v) for v in ts.values]
        if ts.lookups:  # run-time values: an uninterpreted predicate, the same in guards and constraints
            parts.append(z3.Function(f"in_{set_name}", z3.StringSort(), z3.BoolSort())(x))
        return z3.Or(*parts) if parts else z3.BoolVal(False)

    def _constraint(self, s: Sym, c: ArgConstraint, endorse: bool = True) -> z3.BoolRef:
        """`in_set` endorses untrusted values; trusted values need no endorsement. Other bounds always apply."""
        conds: list[z3.BoolRef] = []
        if c.in_set and endorse:
            if c.in_set not in self.policy.sets:
                raise PlanError(f"policy references unknown set '{c.in_set}'")
            conds.append(self._member(c.in_set, self._as_str(s)))
        if c.one_of is not None:
            conds.append(
                z3.Or(*[self._as_str(s) == z3.StringVal(v) for v in c.one_of]) if c.one_of else z3.BoolVal(False)
            )
        if c.globs is not None or c.deny_globs is not None:
            conds.append(self._glob_ok(self._as_str(s), c.globs, c.deny_globs))
        if c.min is not None or c.max is not None:
            n = self._as_num(s)
            if n is None:
                conds.append(self._fresh_term("num_unknown", "bool"))
            else:
                if c.min is not None:
                    conds.append(n >= c.min)
                if c.max is not None:
                    conds.append(n <= c.max)
        return z3.And(*conds) if conds else z3.BoolVal(True)

    def _glob_ok(self, x: z3.SeqRef, allow: list[str] | None, deny: list[str] | None) -> z3.BoolRef:
        """One regex membership: Z3 decides a single InRe orders of magnitude faster than a boolean mix of them."""
        if allow is not None and not allow:
            return z3.BoolVal(False)
        regex = _union([glob_re(g) for g in allow]) if allow else z3.Full(z3.ReSort(z3.StringSort()))
        if deny:
            regex = z3.Intersect(regex, z3.Complement(_union([glob_re(g) for g in deny])))
        return z3.InRe(x, regex)

    def _resource(self, tool: ToolSpec, args: dict[str, Sym]) -> z3.SeqRef:
        pieces, rest = [], tool.resource or ""
        while "{" in rest:
            pre, _, after = rest.partition("{")
            name, _, rest = after.partition("}")
            if pre:
                pieces.append(z3.StringVal(pre))
            pieces.append(self._as_str(args[name]) if name in args else self._fresh_term(name, "str"))
        if rest:
            pieces.append(z3.StringVal(rest))
        return pieces[0] if len(pieces) == 1 else z3.Concat(*pieces)

    def _is_const(self, s: Sym) -> bool:
        return s.term is not None and z3.is_const(s.term) and s.term.decl().kind() != z3.Z3_OP_UNINTERPRETED

    def _sat(self, constraints: list[z3.BoolRef]) -> tuple[bool, z3.ModelRef | None]:
        self.queries += 1
        solver = z3.Solver()
        solver.set("timeout", SOLVER_TIMEOUT_MS)
        solver.add(*constraints)
        r = solver.check()
        if r == z3.sat:
            return True, solver.model()
        if r == z3.unknown:  # fail closed: an undecided query counts as a possible violation
            return True, None
        return False, None

    # ------------------------------------------------------- explanations

    def _witness(self, model: z3.ModelRef | None, args: dict[str, Sym]) -> dict[str, str]:
        out: dict[str, str] = {}
        if model is None:
            return out
        for name, s in args.items():
            if s.term is None:
                continue
            # Witness values are synthesized by Z3 before anything runs, never copied from data.
            v = model.eval(s.term, model_completion=True)
            if z3.is_string_value(v):
                shown = v.as_string()
            elif z3.is_rational_value(v):
                shown = v.as_decimal(6).rstrip("?")
            else:
                shown = str(v)
            if not s.label.untrusted:
                out[name] = shown
            else:
                out[name] = f"<attacker-chosen value from {','.join(sorted(s.deps))}>"
        return out

    def _flow(self, deps: frozenset[str], sink: str) -> list[str]:
        """Every step the value passed through, in plan order, ending at the sink."""
        order = {n: i for i, n in enumerate(self.graph.nodes)}
        return sorted((d for d in deps if d in order and d != sink), key=order.__getitem__) + [sink]

    def _hint(self, tool: ToolSpec, name: str, c: ArgConstraint, s: Sym) -> str:
        src = ", ".join(sorted(s.deps)) or "an earlier step"
        if c.in_set:
            ts = self.policy.sets[c.in_set]
            return (
                f"{tool.name}.{name} uses untrusted data (from {src}). It is allowed only if the value is in "
                f"trusted set '{c.in_set}' ({ts.description}). Wrap the call in an if-step with cond "
                f'{{"item": <the same ref>, "within": {{"set": "{c.in_set}"}}}}, or use a value the user gave.'
            )
        if c.max is not None or c.min is not None:
            return (
                f"{tool.name}.{name} must stay within [{c.min}, {c.max}] on every path. Guard the call with an "
                f"if-step comparing the value (op le/ge) to the bound."
            )
        if c.globs or c.one_of:
            return f"{tool.name}.{name} must match {c.globs or c.one_of}. Use a value the user gave, or guard the call."
        return (
            f"{tool.name}.{name} is a target argument and gets untrusted data (from {src}). Targets must come from "
            f"the user's request (a constant) or from a trusted set; no trusted set is defined for it."
        )

    @staticmethod
    def _describe_c(c: ArgConstraint) -> str:
        parts = [
            f"in {c.in_set}" if c.in_set else "",
            f"one of {c.one_of}" if c.one_of else "",
            f"matches {c.globs}" if c.globs else "",
            f"not {c.deny_globs}" if c.deny_globs else "",
            f">= {c.min}" if c.min is not None else "",
            f"<= {c.max}" if c.max is not None else "",
        ]
        return ", ".join(p for p in parts if p)

    @staticmethod
    def _describe(step: Step) -> str:
        match step:
            case CallStep():
                return f"call {step.tool}"
            case ParseStep():
                return f"parse -> {step.out}"
            case LetStep():
                return f"let {step.out}"
            case IfStep():
                return "if"
            case ForEachStep():
                return f"for {step.var} in {step.items}"
            case ReturnStep():
                return "return"
        return step.op

    # --------------------------------------------------------------- graph

    def _data_edges(self, deps: frozenset[str], target: str) -> None:
        for d in deps:
            if d != target and d in self.graph:
                self.graph.add_edge(d, target, kind="data")

    def _mark(self, step_id: str, label: Label) -> None:
        node = self.graph.nodes[step_id]
        node["untrusted"] |= label.untrusted
        node["secret"] |= label.secret

    def _export_graph(self) -> tuple[list[GraphNode], list[GraphEdge]]:
        nodes = [
            GraphNode(
                id=n,
                kind=d["kind"],
                label=d["text"],
                untrusted=d["untrusted"],
                secret=d["secret"],
            )
            for n, d in self.graph.nodes(data=True)
        ]
        edges = [GraphEdge(source=a, target=b, kind=d["kind"]) for a, b, d in self.graph.edges(data=True)]
        return nodes, edges


def glob_re(pattern: str) -> z3.ReRef:
    """'arn:aws:s3:::logs-*' -> Z3 regex; '*' matches any string."""
    parts = pattern.split("*")
    res: list[z3.ReRef] = []
    for i, p in enumerate(parts):
        if p:
            res.append(z3.Re(z3.StringVal(p)))
        if i < len(parts) - 1:
            res.append(z3.Full(z3.ReSort(z3.StringSort())))
    if not res:
        return z3.Re(z3.StringVal(""))
    return res[0] if len(res) == 1 else z3.Concat(*res)


def _union(regexes: list[z3.ReRef]) -> z3.ReRef:
    return regexes[0] if len(regexes) == 1 else z3.Union(*regexes)


def _join(syms: list[Sym]) -> Label:
    out = Label()
    for s in syms:
        out = out.join(s.label)
    return out


def _deps(syms: list[Sym]) -> frozenset[str]:
    out: frozenset[str] = frozenset()
    for s in syms:
        out |= s.deps
    return out


def prove(plan: Plan, policy: Policy, mode: ProofMode = ProofMode.VALUE) -> ProofResult:
    return Prover(policy, mode).prove(plan)

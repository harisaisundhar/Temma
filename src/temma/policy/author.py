"""Draft policies from MCP tools and compare versions for widening."""

from __future__ import annotations

from typing import Any

from temma.guard import Session, decide
from temma.policy.checks import glob_match
from temma.policy.ir import ArgConstraint, Effect, Policy, Role, ToolSpec
from temma.policy.load import load_policy, spec_from_mcp, tool_def_hash

_TARGET_ARG_NAMES = frozenset({"to", "recipient", "url", "path", "bucket", "channel"})


def draft_from_tools(tools: list[dict]) -> dict:
    """Build a load_policy-compatible dict from MCP tool definitions."""
    out_tools: dict[str, Any] = {}
    for tool in tools:
        spec = spec_from_mcp(tool)
        props = (tool.get("inputSchema") or {}).get("properties") or {}
        args: dict[str, Any] = {}
        for name in props:
            role = Role.TARGET if name in _TARGET_ARG_NAMES else Role.CONTENT
            args[name] = {"role": role.value}
        if args:
            spec = spec.model_copy(update={"args": {k: ArgConstraint.model_validate(v) for k, v in args.items()}})
        dumped = spec.model_dump(mode="json")
        dumped.pop("name", None)
        dumped["def_hash"] = tool_def_hash(tool)
        out_tools[tool["name"]] = dumped
    return {
        "name": "draft",
        "allowed_effects": [Effect.READ.value, Effect.WRITE.value, Effect.DESTRUCTIVE.value],
        "tools": out_tools,
    }


def _static_set(policy: Policy, name: str | None) -> set[str] | None:
    if not name:
        return None
    group = policy.sets.get(name)
    if group is None:
        return None
    return set(group.values)


def _constraint_args(spec: ToolSpec) -> dict[str, ArgConstraint]:
    return {name: c for name, c in spec.args.items() if c.has_value_constraint()}


def _numeric_allowed(value: float, arg: ArgConstraint) -> bool:
    if arg.min is not None and value < arg.min:
        return False
    if arg.max is not None and value > arg.max:
        return False
    return arg.min is not None or arg.max is not None


def _numeric_witness(old: ArgConstraint, new: ArgConstraint) -> float | int | None:
    if old.one_of is not None or new.one_of is not None:
        return None
    if old.in_set or new.in_set:
        return None
    if not (old.min is not None or old.max is not None or new.min is not None or new.max is not None):
        return None

    candidates: list[float] = []
    for bound in (new.min, new.max, old.min, old.max):
        if bound is not None:
            candidates.append(bound)
    if new.min is not None:
        candidates.append(new.min - 1)
    if new.max is not None:
        candidates.append(new.max + 1)
    if old.min is not None:
        candidates.append(old.min - 1)
    if old.max is not None:
        candidates.append(old.max + 1)

    for value in candidates:
        if _numeric_allowed(value, new) and not _numeric_allowed(value, old):
            if value == int(value):
                return int(value)
            return value

    try:
        import z3

        v = z3.Real("v")
        solver = z3.Solver()
        new_terms = []
        if new.min is not None:
            new_terms.append(v >= new.min)
        if new.max is not None:
            new_terms.append(v <= new.max)
        old_terms = []
        if old.min is not None:
            old_terms.append(v < old.min)
        if old.max is not None:
            old_terms.append(v > old.max)
        if not new_terms or not old_terms:
            return None
        solver.add(z3.And(*new_terms), z3.Or(*old_terms))
        if solver.check() != z3.sat:
            return None
        model = solver.model()
        num = float(model[v].as_fraction())  # type: ignore[union-attr]
        if num == int(num):
            return int(num)
        return num
    except Exception:
        return None


def _widened_arg(
    old_policy: Policy,
    new_policy: Policy,
    old: ArgConstraint,
    new: ArgConstraint,
) -> str | float | int | None:
    if new.one_of is not None:
        if old.one_of is None:
            return None
        extra = [v for v in new.one_of if v not in old.one_of]
        return extra[0] if extra else None

    old_vals = _static_set(old_policy, old.in_set)
    new_vals = _static_set(new_policy, new.in_set)
    if new.in_set and new_vals is not None:
        if old.in_set is None or old_vals is None:
            return None
        extra = [v for v in new_vals if v not in old_vals]
        return extra[0] if extra else None

    num = _numeric_witness(old, new)
    if num is not None:
        return num
    return _glob_witness(old, new)


def _glob_allows(arg: ArgConstraint, value: str) -> bool:
    if not arg.globs and not arg.deny_globs:
        return True
    if arg.globs and not any(glob_match(pattern, value) for pattern in arg.globs):
        return False
    return not (arg.deny_globs and any(glob_match(pattern, value) for pattern in arg.deny_globs))


def _glob_witness(old: ArgConstraint, new: ArgConstraint) -> str | None:
    if old.globs == new.globs and old.deny_globs == new.deny_globs:
        return None
    samples = ["https://ok.example/a", "https://evil.example/a", "/tmp/x", "/tmp/secret/x", "/secret/x", "bob"]
    samples += list(new.globs or []) + list(old.globs or []) + list(new.deny_globs or []) + list(old.deny_globs or [])
    for value in samples:
        if _glob_allows(new, value) and not _glob_allows(old, value):
            return value
    return None


def diff_policies(old: Policy, new: Policy) -> list[dict]:
    """Return witnesses for argument constraints that grew permissive."""
    findings: list[dict] = []
    for tname, new_spec in new.tools.items():
        if tname not in old.tools:
            findings.append({"tool": tname, "arg": "*", "witness": "new tool"})
            continue
        old_spec = old.tools[tname]
        arg_names = set(_constraint_args(old_spec)) | set(_constraint_args(new_spec))
        for aname in sorted(arg_names):
            witness = _widened_arg(
                old,
                new,
                old_spec.arg(aname),
                new_spec.arg(aname),
            )
            if witness is not None:
                findings.append({"tool": tname, "arg": aname, "witness": witness})
    return findings


def widened(old: Policy, new: Policy) -> bool:
    return bool(diff_policies(old, new))


def suggest(records: list[dict]) -> list[dict]:
    """Propose one_of or a glob from target values seen in an audit log."""
    grouped: dict[tuple[str, str], set[str]] = {}
    for row in records:
        tool = str(row.get("tool") or "")
        for key, value in (row.get("args") or {}).items():
            if key not in _TARGET_ARG_NAMES:
                continue
            grouped.setdefault((tool, key), set()).add(str(value))
    proposals = []
    for (tool, arg), values in sorted(grouped.items()):
        if not values:
            continue
        if len(values) <= 8:
            proposals.append({"tool": tool, "arg": arg, "one_of": sorted(values)})
        elif all(item.startswith("https://") or item.startswith("/") for item in values):
            proposals.append(
                {
                    "tool": tool,
                    "arg": arg,
                    "globs": ["https://*" if next(iter(values)).startswith("https://") else "/*"],
                }
            )
    return proposals


def lint(policy: Policy) -> list[str]:
    """Warnings. Load errors are raised by load_policy before this runs."""
    warnings = []
    for spec in policy.tools.values():
        if spec.effect is Effect.READ:
            continue
        for name, arg in spec.args.items():
            if arg.role is Role.TARGET and not arg.has_value_constraint():
                warnings.append(f"{spec.name}.{name}: write tool target has no constraint")
    return warnings


def lint_path(path: str) -> list[str]:
    return lint(load_policy(path))


def run_fixtures(policy: Policy, fixtures: list[dict]) -> list[bool]:
    session = Session()
    pin = {name: "h" for name in policy.tools}
    session.update_pins(pin)
    live = dict(pin)
    results: list[bool] = []
    for fx in fixtures:
        decision = decide(
            policy,
            session,
            fx["tool"],
            fx.get("args") or {},
            live,
            mode="enforce",
        )
        results.append(decision.verdict == fx["verdict"])
    return results

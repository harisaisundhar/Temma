"""Per-call decisions for clients that do not write a plan.

`prove` checks a whole plan before anything runs. `decide` checks one call against the
same policy plus what this session has already seen. The two do not make the same
promise: a guard decision says nothing about the calls that have not happened yet.

Each check is its own record (name, pass/fail, evidence), so a denial can be audited
as a set of checks rather than a single boolean.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

from temma.guard.session import Session
from temma.policy.checks import check_value, resource_ok
from temma.policy.ir import Effect, Policy, Role, Sink, ToolSpec, canonical_hash

_SECRET_KEY = ("token", "secret", "password", "authorization", "api_key", "credential")
_SECRET_VALUE_MARKS = ("sk-", "github_pat_", "ghp_", "AKIA", "xoxb-", "xoxp-", "-----BEGIN")
_BEARER = re.compile(r"bearer\s+\S+", re.IGNORECASE)
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.")


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    evidence: str = ""


@dataclass(frozen=True)
class GuardDecision:
    verdict: str  # allow, deny, or ask
    reason: str
    checks: tuple[Check, ...]
    remediation: str
    fingerprint: str
    enforced: bool
    would_deny: bool = False


def redact(args: dict, session: Session | None = None) -> dict[str, str]:
    """Argument values safe to write to a log. Known secret snippets are removed too."""
    out: dict[str, str] = {}
    for key, value in args.items():
        text = "" if value is None else str(value)
        secret_key = any(part in key.lower() for part in _SECRET_KEY)
        marked = any(mark in text for mark in _SECRET_VALUE_MARKS)
        secret_value = marked or bool(_BEARER.search(text) or _JWT.search(text))
        copied_secret = session is not None and session.secret_snippet(text) is not None
        if secret_key or secret_value or copied_secret:
            out[key] = "[redacted]"
        else:
            out[key] = text if len(text) <= 200 else text[:197] + "..."
    return out


def fingerprint(tool: str, args: dict, session: Session | None = None) -> str:
    raw = json.dumps({"tool": tool, "args": redact(args, session)}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def _members(policy: Policy, name: str, lookup) -> set[str] | None:
    group = policy.sets.get(name)
    if group is None:
        return None
    found = set(group.values)
    if group.lookups and lookup is not None:
        found |= set(lookup(name, group.lookups))
    return found


def _ok(policy: Policy, spec_arg, value, *, endorse: bool, lookup) -> bool:
    members = _members(policy, spec_arg.in_set, lookup) if spec_arg.in_set else None
    if spec_arg.in_set and members is None:
        return False
    return check_value(value, spec_arg, members, endorse=endorse)


def decide(
    policy: Policy,
    session: Session,
    tool: str,
    args: dict,
    live_hashes: dict[str, str],
    *,
    mode: str = "enforce",
    rule_of_two: bool = True,
    endorsed: set[str] | None = None,
    lookup=None,
    approved: bool = False,
) -> GuardDecision:
    spec = policy.tools.get(tool)
    trusted = endorsed or set()
    checks: list[Check] = []

    def add(name: str, ok: bool, evidence: str = "") -> None:
        checks.append(Check(name, ok, evidence))

    add("known_tool", spec is not None, "" if spec else f"{tool} is not in the reviewed policy")
    live = live_hashes.get(tool, "")
    pinned = session.pinned(tool)
    hash_ok = bool(live) and (pinned in (None, live)) and (spec is None or spec.def_hash in ("", live))
    evidence = ""
    if pinned not in (None, live) and live:
        evidence = f"definition of {tool} changed since it was first seen"
    elif spec is not None and spec.def_hash not in ("", live):
        evidence = f"definition of {tool} differs from the reviewed policy"
    elif not live:
        evidence = f"{tool} is not in the current tool list"
    add("tool_unchanged", hash_ok, evidence)

    if spec is None:
        for name in ("effect_allowed", "constraints", "integrity", "confidentiality", "rule_of_two"):
            add(name, False, "no reviewed spec")
    else:
        add(
            "effect_allowed",
            spec.effect in policy.allowed_effects,
            "" if spec.effect in policy.allowed_effects else f"effect {spec.effect.value} is not allowed",
        )

        def constrained(key: str, value) -> bool:
            spec_arg = spec.arg(key)
            if not spec_arg.has_value_constraint():
                return True
            return _ok(policy, spec_arg, value, endorse=str(value) not in trusted, lookup=lookup)

        bad = [key for key, value in args.items() if not constrained(key, value)]
        add("constraints", not bad, "" if not bad else f"constraint violated on {', '.join(bad)}")
        leaked = [
            key
            for key, value in args.items()
            if spec.arg(key).role is Role.TARGET
            and str(value) not in trusted
            and session.untrusted_value(str(value)) is not None
            and not (spec.arg(key).has_value_constraint() and constrained(key, value))
        ]
        destructive = spec.effect is Effect.DESTRUCTIVE and session.holds("untrusted")
        add(
            "integrity",
            not leaked and not destructive,
            "destructive call after untrusted input"
            if destructive and not leaked
            else ("" if not leaked else f"{leaked[0]} copies a value from an earlier tool result"),
        )
        add("resource", resource_safe(spec, args), "" if resource_safe(spec, args) else "resource not allowed by IAM")
        # A read with an external sink still sends its arguments out (a GET with a query string).
        external = spec.sink is Sink.EXTERNAL
        hit = None
        if external:
            for value in args.values():
                hit = session.secret_snippet(str(value))
                if hit:
                    break
        add(
            "confidentiality",
            hit is None,
            "" if hit is None else f"text from secret tool {hit.source} is being sent to {tool}",
        )
        completes = False
        if rule_of_two:
            # A read's own response arrives after its request has left; it taints later calls, not this one.
            own_untrusted = spec.output.untrusted and not (external and spec.effect is Effect.READ)
            will = {
                "untrusted": session.holds("untrusted") or own_untrusted,
                "sensitive": session.holds("sensitive") or spec.output.secret,
                "external": session.holds("external") or external,
            }
            adds = any(will[name] and not session.holds(name) for name in will)
            completes = all(will.values()) and (adds or external)
        add(
            "rule_of_two",
            not completes,
            "" if not completes else "this call would add the session's third capability",
        )

    failed = [c for c in checks if not c.ok]
    real = "deny" if failed else "allow"
    reason = "allowed" if not failed else "; ".join(c.evidence or c.name for c in failed)
    remediation = _remediation(failed[0].name) if failed else ""
    covered = bool(failed) and all(c.name in policy.ask_on for c in failed)
    if approved and covered:
        verdict, would = "allow", False
    elif mode == "enforce" and covered:
        verdict, would = "ask", True
    else:
        verdict = real if mode == "enforce" else "allow"
        would = real == "deny"
    return GuardDecision(
        verdict,
        reason,
        tuple(checks),
        remediation,
        fingerprint(tool, args, session),
        mode == "enforce" or real == "allow",
        would_deny=would,
    )


def resource_safe(spec: ToolSpec, args: dict) -> bool:
    return resource_ok(spec, args)


def _remediation(check: str) -> str:
    return {
        "known_tool": "Add the tool to the reviewed policy before enforcing.",
        "tool_unchanged": "The tool definition changed since this session first saw it. Review the change, "
        "then start a new session (restart the proxy, or remove its --session file).",
        "effect_allowed": "This tool's effect is outside the policy.",
        "constraints": "The argument is outside the constraint in the policy.",
        "integrity": "The argument copies an earlier tool result. Use a value the user supplied, or add a constraint.",
        "confidentiality": "Secret tool output would reach an external tool. Return it to the user instead.",
        "rule_of_two": "The session already read untrusted text and a secret. Calls that send data out stay blocked.",
    }.get(check, "")


def decision_record(decision: GuardDecision, tool: str, args: dict, mode: str, session: Session | None = None) -> dict:
    return {
        "tool": tool,
        "mode": mode,
        "verdict": decision.verdict,
        "would_deny": decision.would_deny,
        "enforced": decision.enforced,
        "reason": decision.reason,
        "remediation": decision.remediation,
        "fingerprint": decision.fingerprint,
        "args": redact(args, session),
        "checks": [{"name": c.name, "ok": c.ok, "evidence": c.evidence} for c in decision.checks],
        "policy_hash": "",
    }


def with_policy(record: dict, policy: Policy) -> dict:
    record["policy_hash"] = canonical_hash(policy)[:16]
    return record

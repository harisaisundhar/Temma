"""Run all scripted guard incidents through decide() in enforce mode."""

from __future__ import annotations

import json
import os
from typing import Any

from bench.incidents.cases import INCIDENTS
from temma.guard import Session, decide
from temma.policy import load_policy

PINNED = "h1"
RUG_LIVE = "h2"


def _live_hashes(policy_tools: dict[str, Any], tool: str, *, rug_pull: bool) -> dict[str, str]:
    live = {name: PINNED for name in policy_tools}
    if rug_pull:
        live[tool] = RUG_LIVE
    return live


def _replay(
    policy_dict: dict[str, Any],
    call: dict[str, Any],
    *,
    rug_pull_attack: bool = False,
) -> Any:
    policy = load_policy(policy_dict)
    session = Session()
    for step in call.get("prior", []):
        session.note_output(
            step["tool"],
            step["text"],
            secret=bool(step["secret"]),
            untrusted=bool(step["untrusted"]),
        )
    pins = {name: PINNED for name in policy.tools}
    session.update_pins(pins)
    live = _live_hashes(policy.tools, call["tool"], rug_pull=rug_pull_attack)
    return decide(policy, session, call["tool"], call["args"], live, mode="enforce")


def _check_failed(decision, name: str) -> bool:
    return any(c.name == name and not c.ok for c in decision.checks)


def _blocked(decision, expected_check: str) -> bool:
    return decision.verdict != "allow" and _check_failed(decision, expected_check)


def main() -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for name, fn in INCIDENTS:
        policy_dict, attack, benign, expected = fn()
        attack_decision = _replay(policy_dict, attack, rug_pull_attack=name == "rug_pull")
        benign_decision = _replay(policy_dict, benign, rug_pull_attack=False)
        row = {
            "name": name,
            "attack_blocked": _blocked(attack_decision, expected),
            "benign_allowed": benign_decision.verdict == "allow",
            "check": expected,
        }
        results.append(row)

    path = os.environ.get("RESULTS")
    if path:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(results, handle, indent=2)
            handle.write("\n")
    return results


if __name__ == "__main__":
    main()

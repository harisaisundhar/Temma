"""Temma: proved plans for agents you build, and per-call checks for agents you don't.

Packages: `policy` (the contract), `proof` (whole-plan Z3 and the gateway),
`guard` (one decision over the session), `surfaces` (proxy and audit),
`agent` (the plan-first loop), `upstream` (MCP servers).
"""

from importlib.metadata import version

__version__ = version("temma")


def __getattr__(name: str):
    if name == "decide":
        from temma.guard.decide import decide

        return decide
    if name == "GuardDecision":
        from temma.guard.decide import GuardDecision

        return GuardDecision
    if name == "Session":
        from temma.guard.session import Session

        return Session
    if name == "load_policy":
        from temma.policy.load import load_policy

        return load_policy
    if name == "build_proxy":
        from temma.surfaces.proxy import build_proxy

        return build_proxy
    if name == "prove":
        from temma.proof.prover import prove

        return prove
    raise AttributeError(name)

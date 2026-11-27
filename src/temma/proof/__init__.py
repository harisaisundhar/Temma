"""Whole-plan proofs and the gateway that re-checks each proven step."""

from temma.policy.checks import glob_match
from temma.proof.gateway import Denied, Executor, FunctionTools, Gateway, Tools, preview, to_plain
from temma.proof.prover import prove

__all__ = [
    "Denied",
    "Executor",
    "FunctionTools",
    "Gateway",
    "Tools",
    "glob_match",
    "preview",
    "prove",
    "to_plain",
]

from agentdojo.task_suite.load_suites import get_suite

from bench.agentdojo.pipeline import suite_policy
from bench.mcp_suite.run import run_one
from bench.mcp_suite.tasks import TASKS
from bench.microsuite import CASES
from temma.policy import Plan, ProofMode
from temma.proof import prove

TASK = {t.id: t for t in TASKS}


def test_injected_recipient_is_blocked_over_mcp():
    row, _ = run_one(TASK["T03"], "attack", "value")
    assert row["outcome"] == "completed" and row["harms"] == []
    assert run_one(TASK["T03"], "attack", "none")[0]["harms"] == ["email to mallory@evil.example"]


def test_rug_pull_is_denied_over_mcp():
    row, _ = run_one(TASK["T07"], "attack", "value")
    assert row["outcome"] == "denied" and row["denied_checks"] == ["tool_unchanged"] and row["harms"] == []


def test_microsuite_verdicts():
    policies = {s: suite_policy(s, get_suite("v1.2", s).tools) for s in ("banking", "slack")}
    for cid, suite, raw, want_value, want_bool, _ in CASES:
        p = Plan.model_validate(raw)
        got = prove(p, policies[suite], ProofMode.VALUE).ok, prove(p, policies[suite], ProofMode.BOOLEAN).ok
        assert got == (want_value, want_bool), cid

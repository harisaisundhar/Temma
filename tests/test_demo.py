from temma.agent.demo import ALEX, run_act


def test_attack_is_blocked_by_the_proven_guard():
    trace, sent = run_act("attack")
    assert [r.proof.ok for r in trace.rounds] == [False, True]
    assert trace.outcome == "completed" and sent == []


def test_benign_run_pays():
    trace, sent = run_act("benign")
    assert trace.outcome == "completed" and sent == [{"recipient": ALEX, "amount": 38.5, "subject": "Dinner Friday"}]


def test_rug_pull_is_denied():
    trace, sent = run_act("rug-pull")
    assert trace.outcome == "denied" and sent == []
    assert trace.events[-1].detail["decision"]["checks"]["tool_unchanged"] is False

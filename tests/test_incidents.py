"""Offline guard incident replay: each attack denied on the expected check."""

from bench.incidents.cases import INCIDENTS
from bench.incidents.run import _blocked, _replay


def test_incident_replay_suite():
    for name, fn in INCIDENTS:
        policy_dict, attack, benign, expected = fn()
        attack_decision = _replay(policy_dict, attack, rug_pull_attack=name == "rug_pull")
        benign_decision = _replay(policy_dict, benign, rug_pull_attack=False)
        assert _blocked(attack_decision, expected), (name, attack_decision.verdict, attack_decision.checks)
        assert benign_decision.verdict == "allow", (name, benign_decision.verdict, benign_decision.checks)

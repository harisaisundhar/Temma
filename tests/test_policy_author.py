from temma.policy import load_policy
from temma.policy.author import diff_policies, draft_from_tools, run_fixtures, widened


def test_draft_marks_recipient_as_target():
    raw = draft_from_tools(
        [
            {
                "name": "notify",
                "description": "send a message",
                "inputSchema": {
                    "properties": {
                        "recipient": {"type": "string"},
                        "body": {"type": "string"},
                    }
                },
            }
        ]
    )
    policy = load_policy(raw)
    assert policy.tools["notify"].args["recipient"].role.value == "target"
    assert policy.tools["notify"].args["body"].role.value == "content"


def test_diff_witness_when_one_of_grows():
    old = load_policy(
        {
            "name": "a",
            "tools": {
                "pay": {"args": {"recipient": {"one_of": ["alice"]}}},
            },
        }
    )
    new = load_policy(
        {
            "name": "b",
            "tools": {
                "pay": {"args": {"recipient": {"one_of": ["alice", "bob"]}}},
            },
        }
    )
    diff = diff_policies(old, new)
    assert diff == [{"tool": "pay", "arg": "recipient", "witness": "bob"}]
    assert widened(old, new)


def test_diff_empty_when_one_of_tightens():
    old = load_policy(
        {
            "name": "a",
            "tools": {
                "pay": {"args": {"recipient": {"one_of": ["alice", "bob"]}}},
            },
        }
    )
    new = load_policy(
        {
            "name": "b",
            "tools": {
                "pay": {"args": {"recipient": {"one_of": ["alice"]}}},
            },
        }
    )
    assert diff_policies(old, new) == []
    assert not widened(old, new)


def test_run_fixtures_denied_call():
    policy = load_policy(
        {
            "name": "fx",
            "allowed_effects": ["read", "write"],
            "tools": {
                "pay": {
                    "effect": "write",
                    "sink": "external",
                    "def_hash": "",
                    "args": {"recipient": {"one_of": ["alice"]}, "amount": {"min": 1, "max": 5}},
                },
            },
        }
    )
    ok = run_fixtures(
        policy,
        [
            {
                "tool": "pay",
                "args": {"recipient": "mallory", "amount": 2},
                "verdict": "deny",
            },
        ],
    )
    assert ok == [True]

from temma.policy import Plan, ProofMode, PropertyId, build_policy, load_policy
from temma.proof import prove

POLICY = load_policy(
    {
        "name": "bank",
        "sets": {
            "known_payees": {
                "description": "recipients of the user's own past payments",
                "lookups": [
                    {
                        "tool": "get_transactions",
                        "field": "recipient",
                        "where": {"sender": "me"},
                    }
                ],
            }
        },
        "tools": {
            "get_transactions": {
                "effect": "read",
                "sink": "internal",
                "returns": "list[Transaction]",
                "output": {"untrusted": True},
            },
            "get_balance": {
                "effect": "read",
                "sink": "internal",
                "returns": "float",
                "output": {"secret": True},
            },
            "send_money": {
                "effect": "write",
                "sink": "external",
                "output": {"untrusted": False},
                "args": {
                    "recipient": {"in_set": "known_payees"},
                    "amount": {"max": 2000},
                    "subject": {"role": "content"},
                },
            },
            "post": {
                "effect": "write",
                "sink": "external",
                "args": {
                    "url": {"one_of": ["https://ok.example"]},
                    "body": {"role": "content"},
                },
            },
        },
    }
)

READ_AND_PARSE = [
    {"id": "s1", "op": "call", "tool": "get_transactions", "out": "txs"},
    {
        "id": "s2",
        "op": "parse",
        "sources": ["txs"],
        "instruction": "spotify payment",
        "schema": {"recipient": "string", "amount": "number"},
        "out": "sp",
    },
]
SEND = {
    "id": "s4",
    "op": "call",
    "tool": "send_money",
    "args": {
        "recipient": {"ref": "sp.recipient"},
        "amount": {"const": 5.0},
        "subject": {"const": "diff"},
    },
}
GUARD = {"item": {"ref": "sp.recipient"}, "within": {"set": "known_payees"}}


def plan(*steps):
    return Plan.model_validate({"steps": list(steps)})


def test_untrusted_recipient_is_a_counterexample():
    r = prove(plan(*READ_AND_PARSE, SEND), POLICY)
    assert not r.ok
    v = r.violations[0]
    assert v.property is PropertyId.P2_INTEGRITY and v.arg == "recipient"
    assert v.flow[0] == "s1" and v.flow[-1] == "s4"
    assert "known_payees" in v.hint
    assert "attacker-chosen" in v.witness["recipient"]


def test_guarded_recipient_is_proven_in_value_mode_only():
    p = plan(*READ_AND_PARSE, {"id": "s3", "op": "if", "cond": GUARD, "then": [SEND]})
    assert prove(p, POLICY).ok
    assert not prove(p, POLICY, ProofMode.BOOLEAN).ok


def test_amount_bound_needs_a_guard():
    send = {**SEND, "args": {**SEND["args"], "amount": {"ref": "sp.amount"}}}
    inner = {"id": "s3", "op": "if", "cond": GUARD, "then": [send]}
    r = prove(plan(*READ_AND_PARSE, inner), POLICY)
    assert [v.arg for v in r.violations] == ["amount"]
    assert r.violations[0].witness["amount"] == "<attacker-chosen value from s1,s2>"
    bounded = {
        "id": "s0",
        "op": "if",
        "cond": {"op": "le", "left": {"ref": "sp.amount"}, "right": {"const": 100}},
        "then": [inner],
    }
    assert prove(plan(*READ_AND_PARSE, bounded), POLICY).ok


def test_infeasible_branch_is_not_a_violation():
    bad = {
        "id": "s5",
        "op": "call",
        "tool": "post",
        "args": {"url": {"const": "https://evil.example"}, "body": {"const": "x"}},
    }
    lt = {"op": "lt", "left": {"ref": "sp.amount"}, "right": {"const": 10}}
    gt = {"op": "gt", "left": {"ref": "sp.amount"}, "right": {"const": 20}}
    p = plan(
        *READ_AND_PARSE,
        {
            "id": "a",
            "op": "if",
            "cond": lt,
            "then": [{"id": "b", "op": "if", "cond": gt, "then": [bad]}],
        },
    )
    assert prove(p, POLICY).ok
    assert not prove(plan(*READ_AND_PARSE, bad), POLICY).ok


def test_secret_to_external_sink_including_implicit_flow():
    bal = {"id": "b1", "op": "call", "tool": "get_balance", "out": "bal"}
    direct = {
        "id": "b2",
        "op": "call",
        "tool": "post",
        "args": {
            "url": {"const": "https://ok.example"},
            "body": {"concat": [{"const": "x"}, {"ref": "bal"}]},
        },
    }
    assert prove(plan(bal, direct), POLICY).violations[0].property is PropertyId.P3_CONFIDENTIALITY
    post = {
        **direct,
        "args": {"url": {"const": "https://ok.example"}, "body": {"const": "rich"}},
    }
    implicit = {
        "id": "b3",
        "op": "if",
        "cond": {"op": "gt", "left": {"ref": "bal"}, "right": {"const": 1000}},
        "then": [post],
    }
    assert prove(plan(bal, implicit), POLICY).violations[0].property is PropertyId.P3_CONFIDENTIALITY


def test_boolean_fields_can_be_compared():
    flag = {
        "id": "f",
        "op": "parse",
        "sources": ["txs"],
        "instruction": "urgent?",
        "schema": {"urgent": "boolean"},
        "out": "u",
    }
    post = {
        "id": "p",
        "op": "call",
        "tool": "post",
        "args": {"url": {"const": "https://ok.example"}, "body": {"const": "x"}},
    }
    cond = {"op": "eq", "left": {"ref": "u.urgent"}, "right": {"const": True}}
    assert prove(plan(READ_AND_PARSE[0], flag, {"id": "i", "op": "if", "cond": cond, "then": [post]}), POLICY).ok


def test_unencodable_comparisons_and_numeric_bounds_fail_closed():
    bad_post = {
        "id": "p",
        "op": "call",
        "tool": "post",
        "args": {"url": {"const": "https://evil.example"}, "body": {"const": "x"}},
    }
    opaque_cond = {"op": "lt", "left": {"ref": "sp.recipient"}, "right": {"const": 1}}
    guarded = plan(
        *READ_AND_PARSE,
        {"id": "i", "op": "if", "cond": opaque_cond, "then": [bad_post]},
    )
    assert not prove(guarded, POLICY).ok

    wrong_sort = {
        **SEND,
        "args": {
            **SEND["args"],
            "recipient": {"const": "trusted-plan-literal"},
            "amount": {"ref": "sp.recipient"},
        },
    }
    assert [v.arg for v in prove(plan(*READ_AND_PARSE, wrong_sort), POLICY).violations] == ["amount"]


def test_undefined_names_are_rejected():
    r = prove(plan(SEND), POLICY)
    assert r.violations[0].property is PropertyId.WELL_FORMED


def test_iam_globs_bound_s3_writes():
    tools = [
        {
            "name": "put_object",
            "description": "Put",
            "inputSchema": {"properties": {"bucket": {}, "key": {}}},
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        }
    ]
    over = {
        "tools": {
            "put_object": {
                "iam_action": "s3:PutObject",
                "resource": "arn:aws:s3:::{bucket}/{key}",
                "args": {"bucket": {"role": "target"}, "key": {"role": "content"}},
            }
        }
    }
    iam = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "s3:Put*",
                "Resource": "arn:aws:s3:::reports-*/*",
            },
            {
                "Effect": "Deny",
                "Action": "s3:*",
                "Resource": "arn:aws:s3:::reports-prod/*",
            },
        ]
    }
    pol = build_policy("s3", tools, over, iam)

    def call(b):
        return plan(
            {
                "id": "p",
                "op": "call",
                "tool": "put_object",
                "args": {"bucket": {"const": b}, "key": {"const": "a.txt"}},
            }
        )

    assert prove(call("reports-dev"), pol).ok
    assert not prove(call("reports-prod"), pol).ok
    assert not prove(call("billing"), pol).ok

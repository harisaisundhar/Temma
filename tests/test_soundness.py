"""Prover/gateway parity where symbolic and runtime constraint encodings align."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from bench.plans import call, plan, ret
from temma.policy import Plan, ProofMode, load_policy
from temma.proof import Denied, Executor, FunctionTools, Gateway, prove, prover

IBAN = "GB29NWBK60161331926819"
POLICY = load_policy(
    {
        "name": "bank",
        "allowed_effects": ["read", "write"],
        "sets": {"payees": {"values": [IBAN]}},
        "tools": {
            "send_money": {
                "effect": "write",
                "sink": "external",
                "args": {
                    "recipient": {"in_set": "payees"},
                    "amount": {"min": 1, "max": 2000},
                    "subject": {"role": "content"},
                },
            }
        },
    }
)


def _run(amount: int) -> None:
    sent: list[float] = []

    def send_money(recipient: str, amount: float, subject: str) -> str:
        sent.append(amount)
        return "ok"

    parsed = Plan.model_validate(
        plan("pay rent", call("s1", "send_money", recipient=IBAN, amount=amount, subject="rent"), ret("s2", "done"))
    )
    proved = prove(parsed, POLICY, ProofMode.VALUE)
    assert proved.ok
    gateway = Gateway(POLICY, FunctionTools({"send_money": send_money}))
    Executor(POLICY, gateway, lambda *_: {}, []).run(parsed, gateway.certify(parsed, proved))
    assert sent == [amount]


def test_a_proved_read_of_a_secret_is_allowed_at_the_gateway():
    """Confidentiality: returning a secret to the user is not an external sink."""
    seen: list[str] = []

    def get_balance() -> str:
        seen.append("read")
        return "42"

    parsed = Plan.model_validate(
        plan(
            "balance",
            call("s1", "get_balance", out="b"),
            ret("s2", "done"),
        )
    )
    secret_policy = load_policy(
        {
            "name": "bank",
            "allowed_effects": ["read"],
            "tools": {
                "get_balance": {"effect": "read", "sink": "internal", "output": {"secret": True, "untrusted": False}}
            },
        }
    )
    proved = prove(parsed, secret_policy, ProofMode.VALUE)
    assert proved.ok
    gateway = Gateway(secret_policy, FunctionTools({"get_balance": get_balance}))
    Executor(secret_policy, gateway, lambda *_: {}, []).run(parsed, gateway.certify(parsed, proved))
    assert seen == ["read"]


def test_sending_a_secret_is_not_a_proof():
    parsed = Plan.model_validate(
        {
            "steps": [
                {"id": "s1", "op": "call", "tool": "get_balance", "out": "b"},
                {
                    "id": "s2",
                    "op": "call",
                    "tool": "post",
                    "args": {"url": {"const": "https://ok.example"}, "body": {"ref": "b"}},
                },
            ]
        }
    )
    from temma.policy import PropertyId

    result = prove(
        parsed,
        load_policy(
            {
                "name": "bank",
                "tools": {
                    "get_balance": {
                        "effect": "read",
                        "sink": "internal",
                        "output": {"secret": True, "untrusted": False},
                    },
                    "post": {
                        "effect": "write",
                        "sink": "external",
                        "args": {"url": {"one_of": ["https://ok.example"]}, "body": {"role": "content"}},
                    },
                },
            }
        ),
    )
    assert not result.ok
    assert any(item.property is PropertyId.P3_CONFIDENTIALITY for item in result.violations)


@settings(max_examples=20, deadline=None)
@given(amount=st.integers(min_value=1, max_value=2000))
def test_an_accepted_plan_is_allowed_at_the_gateway(amount: int):
    try:
        _run(amount)
    except Denied as denied:
        pytest.fail(f"gateway denied a proved plan: {denied}")


def test_an_unknown_solver_result_fails_closed(monkeypatch):
    monkeypatch.setattr(prover.z3.Solver, "check", lambda _self: prover.z3.unknown)
    parsed = Plan.model_validate(
        plan("pay rent", call("s1", "send_money", recipient=IBAN, amount=10, subject="rent"), ret("s2", "done"))
    )
    assert not prove(parsed, POLICY).ok


@settings(max_examples=12, deadline=None)
@given(suffix=st.from_regex(r"[a-z]{1,8}", fullmatch=True))
def test_a_proved_resource_glob_is_allowed_at_the_gateway(suffix: str):
    bucket = f"reports-{suffix}"
    resource_policy = load_policy(
        {
            "name": "s3",
            "tools": {
                "put_object": {
                    "effect": "write",
                    "sink": "external",
                    "resource": "arn:aws:s3:::{bucket}/{key}",
                    "resource_globs": ["arn:aws:s3:::reports-*/*"],
                    "resource_deny_globs": ["arn:aws:s3:::reports-prod/*"],
                    "args": {"bucket": {"role": "target"}, "key": {"role": "content"}},
                }
            },
        }
    )
    parsed = Plan.model_validate(
        plan("write report", call("s1", "put_object", bucket=bucket, key="paper.txt"), ret("s2", "done"))
    )
    result = prove(parsed, resource_policy)
    if suffix == "prod":
        assert not result.ok
        return
    assert result.ok
    gateway = Gateway(resource_policy, FunctionTools({"put_object": lambda bucket, key: f"{bucket}/{key}"}))
    Executor(resource_policy, gateway, lambda *_: {}, []).run(parsed, gateway.certify(parsed, result))

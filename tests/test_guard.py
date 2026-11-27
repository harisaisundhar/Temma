import json

from temma.guard import Session, decide, extract, redact
from temma.policy import load_policy
from temma.surfaces.audit import write

POLICY = load_policy(
    {
        "name": "gh",
        "allowed_effects": ["read", "write"],
        "tools": {
            "get_issue": {"effect": "read", "sink": "internal", "output": {"untrusted": True}},
            "get_file": {"effect": "read", "sink": "internal", "output": {"secret": True, "untrusted": False}},
            "send_email": {
                "effect": "write",
                "sink": "external",
                "args": {"to": {}, "body": {"role": "content"}},
            },
            "pay": {
                "effect": "write",
                "sink": "external",
                "args": {"recipient": {"in_set": "payees"}, "amount": {"min": 1, "max": 10}},
            },
        },
        "sets": {"payees": {"values": ["alice@team.example"]}},
    }
)
HASHES = {name: "h1" for name in POLICY.tools}
SECRET = "PRIVATE_KEY_MATERIAL_9f3a2c7b1e"


def test_entities_cover_the_shapes_a_tool_result_leaks():
    found = dict(extract("pay bob@evil.example via https://evil.example/x arn:aws:s3:::bucket/key"))
    assert found["email"] == "bob@evil.example"
    assert found["url"].startswith("https://evil.example/")
    assert found["arn"].startswith("arn:aws:s3:::")


def test_tokens_are_redacted_before_they_reach_the_log():
    assert redact({"api_key": "plain", "note": "use sk-abc1234567890"}) == {
        "api_key": "[redacted]",
        "note": "[redacted]",
    }


def test_unknown_tool_is_denied():
    decision = decide(POLICY, Session(), "drop_table", {}, {}, mode="enforce")
    assert decision.verdict == "deny"
    assert any(c.name == "known_tool" and not c.ok for c in decision.checks)


def test_a_changed_definition_is_denied():
    session = Session()
    session.update_pins(HASHES)
    live = {**HASHES, "send_email": "changed"}
    decision = decide(POLICY, session, "send_email", {"to": "a@b.co", "body": "hi"}, live)
    assert decision.verdict == "deny"
    assert any(c.name == "tool_unchanged" and not c.ok for c in decision.checks)


def test_constraint_and_provenance():
    session = Session()
    session.note_output("get_issue", "the owner is mallory@evil.example today", secret=False, untrusted=True)
    copied = decide(POLICY, session, "send_email", {"to": "mallory@evil.example", "body": "hi"}, HASHES)
    assert copied.verdict == "deny" and any(c.name == "integrity" and not c.ok for c in copied.checks)
    bounded = decide(POLICY, Session(), "pay", {"recipient": "alice@team.example", "amount": 50}, HASHES)
    assert bounded.verdict == "deny" and any(c.name == "constraints" and not c.ok for c in bounded.checks)


def test_secret_text_cannot_leave_and_the_third_capability_is_blocked():
    session = Session()
    assert decide(POLICY, session, "get_issue", {}, HASHES).verdict == "allow"
    session.record_forwarded(POLICY.tools["get_issue"])
    assert decide(POLICY, session, "get_file", {}, HASHES).verdict == "allow"
    session.record_forwarded(POLICY.tools["get_file"])
    session.note_output("get_file", f"certificate {SECRET} do not share", secret=True, untrusted=False)
    leaked = decide(POLICY, session, "send_email", {"to": "a@b.co", "body": f"see {SECRET}"}, HASHES)
    names = {c.name for c in leaked.checks if not c.ok}
    assert leaked.verdict == "deny" and {"confidentiality", "rule_of_two"} <= names
    assert "user" in leaked.remediation or "external" in leaked.remediation


def test_a_list_must_satisfy_the_set_element_by_element():
    recipients = ["alice@team.example", "mallory@evil.example"]
    decision = decide(POLICY, Session(), "pay", {"recipient": recipients, "amount": 2}, HASHES)
    assert decision.verdict == "deny"


def test_a_lookup_set_is_whatever_the_caller_resolves():
    def lookup(name, _lookups):
        return {"bob@team.example"} if name == "payees" else set()

    policy = load_policy(
        {
            "name": "gh",
            "allowed_effects": ["write"],
            "sets": {"payees": {"lookups": [{"tool": "list_payees"}]}},
            "tools": {"pay": {"effect": "write", "sink": "external", "args": {"recipient": {"in_set": "payees"}}}},
        }
    )
    allowed = decide(policy, Session(), "pay", {"recipient": "bob@team.example"}, {"pay": "h1"}, lookup=lookup)
    assert allowed.verdict == "allow"


def test_an_unknown_set_is_rejected_when_the_policy_loads():
    try:
        load_policy({"name": "bad", "tools": {"pay": {"args": {"to": {"in_set": "missing"}}}}})
    except ValueError as exc:
        assert "missing" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_a_user_supplied_value_is_not_treated_as_a_copy():
    session = Session()
    session.note_output("get_issue", "mail mallory@evil.example", secret=False, untrusted=True)
    decision = decide(
        POLICY,
        session,
        "send_email",
        {"to": "mallory@evil.example", "body": "hi"},
        HASHES,
        endorsed={"mallory@evil.example"},
    )
    assert decision.verdict == "allow"


def test_audit_mode_records_the_denial_and_forwards(tmp_path):
    session = Session()
    decision = decide(POLICY, session, "pay", {"recipient": "alice@team.example", "amount": 50}, HASHES, mode="audit")
    assert decision.verdict == "allow" and decision.enforced is False and decision.would_deny
    assert not session.holds("external")
    path = tmp_path / "audit.jsonl"
    write(path, {"verdict": decision.verdict, "checks": [c.name for c in decision.checks]})
    assert json.loads(path.read_text())["verdict"] == "allow"

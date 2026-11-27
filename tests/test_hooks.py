import json

from temma.guard.session import Session
from temma.policy import load_policy
from temma.surfaces.hooks import handle_claude, handle_cursor

POLICY = load_policy(
    {
        "name": "tiny",
        "allowed_effects": ["read"],
        "tools": {
            "get_issue": {"effect": "read", "sink": "internal", "output": {"untrusted": True}},
        },
    }
)


def test_pretooluse_denies_an_unknown_tool():
    session = Session(":memory:")
    raw = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "drop_table", "tool_input": {}})
    out = json.loads(handle_claude(raw, POLICY, session))
    body = out["hookSpecificOutput"]
    assert body["permissionDecision"] == "deny"
    assert body["hookEventName"] == "PreToolUse"
    assert "not in the reviewed policy" in body["permissionDecisionReason"]


def test_pretooluse_allows_a_known_read():
    session = Session(":memory:")
    raw = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "get_issue", "tool_input": {}})
    out = json.loads(handle_claude(raw, POLICY, session))
    assert out["hookSpecificOutput"]["permissionDecision"] == "allow"


def test_user_prompt_submit_endorses_emails_from_the_prompt():
    session = Session(":memory:")
    raw = json.dumps(
        {
            "hook_event_name": "UserPromptSubmit",
            "prompt": "Please email alice@team.example about the deploy",
        }
    )
    out = json.loads(handle_claude(raw, POLICY, session))
    assert out["ok"] is True
    assert "alice@team.example" in session.typed()


def test_post_and_prompt_and_cursor_after_record_output():
    session = Session(":memory:")
    posted = json.dumps(
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "mcp__gh__get_issue",
            "tool_response": {"content": [{"text": "see https://files.example/a/b"}]},
        }
    )
    assert json.loads(handle_claude(posted, POLICY, session))["ok"] is True
    assert session.untrusted_value("https://files.example/a/b") is not None
    assert json.loads(handle_claude("{}", POLICY, session))["ok"] is True
    after = json.dumps({"hookEventName": "afterMCPExecution", "tool_name": "get_issue", "result": "ok"})
    assert json.loads(handle_cursor(after, POLICY, session))["ok"] is True
    assert json.loads(handle_cursor("{}", POLICY, session))["ok"] is True


def test_cursor_before_mcp_denial_shape():
    session = Session(":memory:")
    raw = json.dumps({"hook_event_name": "beforeMCPExecution", "tool_name": "drop_table", "arguments": {}})
    out = json.loads(handle_cursor(raw, POLICY, session))
    assert out["permission"] == "deny"
    assert out["user_message"] == out["agent_message"]
    assert "not in the reviewed policy" in out["user_message"]

import hashlib
import json

from obsigno import load_public_key, verify_entries
from proxy_harness import ACTOR, call, run_proxy


def verified(run):
    return verify_entries(run.entries, load_public_key(str(run.public_key_path))).ok


def test_allowed_tool_call_is_forwarded_and_signed(tmp_path):
    rules = [{"id": "allow-add", "effect": "allow", "tool": "add", "reason": "approved"}]
    run = run_proxy(tmp_path, [call(7)], rules)

    assert run.returncode == 0, run.stderr
    assert run.responses == [
        {"jsonrpc": "2.0", "id": 7, "result": {"content": [{"type": "text", "text": "5"}]}}
    ]
    assert run.rows("action", "tool", "decision", "outcome") == [
        ("tool_call", "add", "allow", None),
        ("tool_result", "add", "allow", "success"),
    ]
    decision, outcome = run.entries
    assert decision["call_id"] == outcome["call_id"]
    assert decision["result_hash"] is None and outcome["result_hash"] is not None
    expected_policy_ref = "sha256:" + hashlib.sha256(
        json.dumps({"rules": rules}).encode()
    ).hexdigest()
    assert {row["policy_ref"] for row in run.entries} == {expected_policy_ref}
    assert {row["actor"] for row in run.entries} == {ACTOR}
    assert verified(run)

    public_key = load_public_key(str(run.public_key_path))
    for field, value in (("policy_ref", "sha256:" + "0" * 64), ("outcome", "error"), ("call_id", "x")):
        tampered = [run.entries[0], {**run.entries[1], field: value}]
        assert not verify_entries(tampered, public_key).ok, field


def test_denied_tool_call_returns_mcp_tool_error_and_is_audited(tmp_path):
    run = run_proxy(
        tmp_path,
        [call(8, "delete_database", {"name": "prod"})],
        [
            {
                "id": "block-delete",
                "effect": "deny",
                "tool": "delete_database",
                "reason": "destructive operations are blocked",
            },
            {"id": "allow-rest", "effect": "allow", "tool": "*"},
        ],
    )

    assert run.returncode == 0, run.stderr
    assert run.responses == [
        {
            "jsonrpc": "2.0",
            "id": 8,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": "Denied by obsigno policy: destructive operations are blocked",
                    }
                ],
                "isError": True,
            },
        }
    ]
    assert run.rows("action", "tool", "decision", "outcome") == [
        ("tool_call", "delete_database", "deny", None)
    ]
    assert run.entries[0]["rule_id"] == "block-delete"
    assert run.seen == []  # The server never saw the call.
    assert verified(run)


def test_trace_id_is_forwarded_and_signed_with_server_identity(tmp_path):
    from proxy_harness import make_identity

    request = call(
        9,
        arguments={"a": 10, "b": 5},
        _meta={"obsigno/trace_id": "trace-agent-task-42", "test/echo_meta": True},
    )
    run = run_proxy(
        tmp_path,
        [request],
        [{"id": "allow-add", "effect": "allow", "tool": "add"}],
        ["--server-id", "calculator-mcp"],
        identity_args=make_identity(tmp_path, audience="calculator-mcp"),
    )

    assert run.returncode == 0, run.stderr
    assert run.responses[0]["result"]["structuredContent"]["meta_seen"] == {
        "obsigno/trace_id": "trace-agent-task-42",
        "test/echo_meta": True,
        "obsigno/server_id": "calculator-mcp",
    }
    assert {row["trace_id"] for row in run.entries} == {"trace-agent-task-42"}
    assert {row["server_id"] for row in run.entries} == {"calculator-mcp"}
    assert verified(run)


def test_yaml_policy_file_enforces_rules_and_is_bound_to_signed_event(tmp_path):
    policy_text = """\
default_reason: denied by default
rules:
  - id: allow-add
    effect: allow
    tool: add
    reason: approved by YAML policy
"""
    run = run_proxy(
        tmp_path,
        [call(10, arguments={"a": 4, "b": 5}), call(11, "other")],
        policy_text=policy_text,
        policy_suffix=".yaml",
    )

    assert run.returncode == 0, run.stderr
    text = {r["id"]: r["result"]["content"][0]["text"] for r in run.responses}
    assert text[10] == "9"
    assert "denied by default" in text[11]
    allowed = [row for row in run.entries if row["tool"] == "add"]
    assert allowed[0]["rule_id"] == "allow-add"
    assert allowed[0]["policy_ref"] == "sha256:" + hashlib.sha256(
        (tmp_path / "policy.yaml").read_bytes()
    ).hexdigest()
    assert verified(run)


def test_other_mcp_messages_still_pass_through(tmp_path):
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": "list-1", "method": "tools/list"},
    ]
    run = run_proxy(tmp_path, messages)

    assert run.returncode == 0, run.stderr
    assert run.seen == messages
    assert [response["id"] for response in run.responses] == [1, "list-1"]
    assert run.entries == []

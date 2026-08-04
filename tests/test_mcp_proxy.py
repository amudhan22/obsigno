import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from ledgergate import AuditLedger, load_public_key, verify_entries


FAKE_SERVER = r'''
import json
import sys

for line in sys.stdin:
    message = json.loads(line)
    if message.get("method") == "tools/call":
        args = message["params"].get("arguments", {})
        result = {"content": [{"type": "text", "text": str(args["a"] + args["b"])}]}
        if message["params"].get("_meta", {}).get("test/echo_meta"):
            result["structuredContent"] = {"meta_seen": message["params"]["_meta"]}
    else:
        result = {}
    print(json.dumps({"jsonrpc": "2.0", "id": message.get("id"), "result": result}), flush=True)
'''


def run_proxy(
    tmp_path: Path,
    messages: list[dict],
    rules: list[dict],
    proxy_args: list[str] | None = None,
    policy_text: str | None = None,
    policy_suffix: str = ".json",
):
    server = tmp_path / "fake_server.py"
    server.write_text(FAKE_SERVER, encoding="utf-8")
    policy = tmp_path / f"policy{policy_suffix}"
    policy.write_text(policy_text or json.dumps({"rules": rules}), encoding="utf-8")
    ledger = tmp_path / "audit.jsonl"
    private_key = tmp_path / "signing.pem"
    public_key = tmp_path / "public.pem"

    command = [
        sys.executable,
        "-m",
        "ledgergate.mcp_proxy",
        "--ledger",
        str(ledger),
        "--private-key",
        str(private_key),
        "--public-key",
        str(public_key),
        "--policy",
        str(policy),
        "--actor",
        "agent://pytest",
        *(proxy_args or []),
        "--",
        sys.executable,
        str(server),
    ]
    env = os.environ.copy()
    src = str(Path(__file__).parents[1] / "src")
    env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
    stdin = "".join(json.dumps(message) + "\n" for message in messages)
    completed = subprocess.run(
        command,
        input=stdin,
        text=True,
        capture_output=True,
        env=env,
        timeout=10,
    )
    responses = [json.loads(line) for line in completed.stdout.splitlines() if line]
    return completed, responses, ledger, public_key


def test_allowed_tool_call_is_forwarded_and_signed(tmp_path):
    request = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "add", "arguments": {"a": 2, "b": 3}},
    }
    rules = [{"id": "allow-add", "effect": "allow", "tool": "add", "reason": "approved"}]
    completed, responses, ledger_path, public_key_path = run_proxy(
        tmp_path,
        [request],
        rules,
    )

    assert completed.returncode == 0, completed.stderr
    assert responses == [
        {
            "jsonrpc": "2.0",
            "id": 7,
            "result": {"content": [{"type": "text", "text": "5"}]},
        }
    ]
    entries = [json.loads(line) for line in ledger_path.read_text().splitlines()]
    assert [(row["tool"], row["decision"]) for row in entries] == [("add", "allow")]
    expected_policy_ref = "sha256:" + hashlib.sha256(
        json.dumps({"rules": rules}).encode()
    ).hexdigest()
    assert entries[0]["policy_ref"] == expected_policy_ref
    assert verify_entries(entries, load_public_key(str(public_key_path))).ok

    tampered = [{**entries[0], "policy_ref": "sha256:" + "0" * 64}]
    assert not verify_entries(tampered, load_public_key(str(public_key_path))).ok


def test_denied_tool_call_returns_mcp_tool_error_and_is_audited(tmp_path):
    request = {
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {"name": "delete_database", "arguments": {"name": "prod"}},
    }
    completed, responses, ledger_path, public_key_path = run_proxy(
        tmp_path,
        [request],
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

    assert completed.returncode == 0, completed.stderr
    assert responses == [
        {
            "jsonrpc": "2.0",
            "id": 8,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": "Denied by ledgergate policy: destructive operations are blocked",
                    }
                ],
                "isError": True,
            },
        }
    ]
    entries = [json.loads(line) for line in ledger_path.read_text().splitlines()]
    assert [(row["tool"], row["decision"]) for row in entries] == [
        ("delete_database", "deny")
    ]
    assert entries[0]["rule_id"] == "block-delete"
    assert verify_entries(entries, load_public_key(str(public_key_path))).ok


def test_trace_id_is_forwarded_and_signed_with_server_identity(tmp_path):
    request = {
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {
            "name": "add",
            "arguments": {"a": 10, "b": 5},
            "_meta": {
                "ledgergate/trace_id": "trace-agent-task-42",
                "test/echo_meta": True,
            },
        },
    }
    completed, responses, ledger_path, public_key_path = run_proxy(
        tmp_path,
        [request],
        [{"id": "allow-add", "effect": "allow", "tool": "add"}],
        ["--server-id", "calculator-mcp"],
    )

    assert completed.returncode == 0, completed.stderr
    assert responses[0]["result"]["structuredContent"]["meta_seen"] == {
        "ledgergate/trace_id": "trace-agent-task-42",
        "test/echo_meta": True,
        "ledgergate/server_id": "calculator-mcp",
    }
    entries = [json.loads(line) for line in ledger_path.read_text().splitlines()]
    assert entries[0]["trace_id"] == "trace-agent-task-42"
    assert entries[0]["server_id"] == "calculator-mcp"
    assert verify_entries(entries, load_public_key(str(public_key_path))).ok


def test_yaml_policy_file_enforces_rules_and_is_bound_to_signed_event(tmp_path):
    policy_text = """\
default_reason: denied by default
rules:
  - id: allow-add
    effect: allow
    tool: add
    reason: approved by YAML policy
"""
    request = {
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {"name": "add", "arguments": {"a": 4, "b": 5}},
    }

    completed, responses, ledger_path, public_key_path = run_proxy(
        tmp_path,
        [request],
        [],
        policy_text=policy_text,
        policy_suffix=".yaml",
    )

    assert completed.returncode == 0, completed.stderr
    assert responses[0]["result"]["content"][0]["text"] == "9"
    entries = [json.loads(line) for line in ledger_path.read_text().splitlines()]
    assert entries[0]["rule_id"] == "allow-add"
    assert entries[0]["policy_ref"] == "sha256:" + hashlib.sha256(
        (tmp_path / "policy.yaml").read_bytes()
    ).hexdigest()
    assert verify_entries(entries, load_public_key(str(public_key_path))).ok

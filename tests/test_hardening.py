"""One section per gap the proxy and gateway must not have.

1. The decision is on disk before the tool runs, and the outcome is recorded.
2. Batches and unparseable messages are refused.
3. Calls without a request id, and reused in-flight ids, are refused.
4. The actor is a verified identity, bound to every entry.
5. There is no running without a policy.
6. Arguments such as a department are scoped with Cedar, never silently ignored.
"""

import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from obsigno import (
    AuditLedger,
    Gateway,
    PolicyDenied,
    PolicyEngine,
    Rule,
    generate_keypair,
    load_public_key,
    verify_entries,
)
from obsigno.crypto import load_private_key, save_keypair
from obsigno.identity import (
    IdentityError,
    IdentityVerifier,
    issue_token,
)
from obsigno.mcp_proxy import MCPProxy, load_policy
from proxy_harness import ACTOR, ALLOW_ALL, call, make_identity, run_proxy

ROOT = Path(__file__).resolve().parents[1]
ALLOW = PolicyEngine(rules=[Rule(id="allow-all", effect="allow")], policy_ref="test")


def verified(run):
    return verify_entries(run.entries, load_public_key(str(run.public_key_path))).ok


def tool_text(response):
    return response["result"]["content"][0]["text"]


class BrokenLedger:
    """A ledger that fails from the Nth append on."""

    def __init__(self, fail_from=1):
        self.entries, self.fail_from = [], fail_from

    def append(self, **fields):
        if len(self.entries) + 1 >= self.fail_from:
            raise OSError("disk full")
        self.entries.append(fields)
        return fields


def in_process(ledger, **options):
    proxy = MCPProxy(ALLOW, ledger, ACTOR, **options)
    return proxy, io.StringIO(), io.StringIO()


def lines(stream):
    return [json.loads(line) for line in stream.getvalue().splitlines() if line]


# --- 1. Record before execution, and record the outcome -------------------


def test_decision_is_in_the_ledger_before_the_server_sees_the_call(tmp_path):
    run = run_proxy(tmp_path, [call(1, "ledger_rows")])

    assert run.returncode == 0, run.stderr
    # What the tool itself could read from the ledger while it was running.
    assert json.loads(tool_text(run.responses[0])) == [["tool_call", "allow", "ledger_rows"]]
    assert run.rows("action", "outcome") == [("tool_call", None), ("tool_result", "success")]
    assert verified(run)


def test_ledger_entries_are_synced_to_disk(tmp_path, monkeypatch):
    synced = []
    real_fsync = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (synced.append(fd), real_fsync(fd))[1])
    AuditLedger(str(tmp_path / "audit.jsonl"), generate_keypair()).append("a", "t", "allow")
    assert len(synced) == 1


def test_call_is_not_forwarded_when_the_decision_cannot_be_recorded():
    proxy, server, client = in_process(BrokenLedger())
    proxy.handle_client_line(json.dumps(call(1)), server, client)

    assert server.getvalue() == ""
    (response,) = lines(client)
    assert response["result"]["isError"] is True
    assert "audit record could not be written" in tool_text(response)


def test_result_is_withheld_when_the_outcome_cannot_be_recorded():
    ledger = BrokenLedger(fail_from=2)
    proxy, server, client = in_process(ledger)
    proxy.handle_client_line(json.dumps(call(1)), server, client)
    secret = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "SECRET"}]}}
    proxy.handle_server_line(json.dumps(secret) + "\n", client)

    assert len(ledger.entries) == 1
    (response,) = lines(client)
    assert "SECRET" not in client.getvalue()
    assert "outcome could not be recorded" in tool_text(response)


@pytest.mark.parametrize(
    "tool, outcome",
    [("tool_error", "error"), ("rpc_error", "error"), ("add", "success")],
)
def test_outcome_distinguishes_success_from_errors(tmp_path, tool, outcome):
    run = run_proxy(tmp_path, [call(1, tool)])

    assert run.returncode == 0, run.stderr
    assert run.rows("action", "outcome") == [("tool_call", None), ("tool_result", outcome)]
    assert run.entries[1]["result_hash"] is not None
    assert len(run.responses) == 1 and run.responses[0]["id"] == 1
    assert verified(run)


def test_server_crash_is_recorded_and_reported(tmp_path):
    run = run_proxy(tmp_path, [call(1, "crash")])

    assert run.returncode == 3
    assert run.rows("action", "outcome") == [("tool_call", None), ("tool_result", "server_exit")]
    (response,) = run.responses
    assert response["id"] == 1 and response["result"]["isError"] is True
    assert "exited before answering" in tool_text(response)
    assert verified(run)


def test_timeout_is_recorded_and_the_late_result_is_dropped(tmp_path):
    run = run_proxy(
        tmp_path,
        [call(1, "slow", {"seconds": 1.5, "a": 40, "b": 2})],
        proxy_args=["--call-timeout", "0.4"],
    )

    assert run.returncode == 0, run.stderr
    assert run.rows("action", "outcome") == [("tool_call", None), ("tool_result", "timeout")]
    (response,) = run.responses  # The late "42" never reaches the client.
    assert response["id"] == 1 and "no result within 0.4 seconds" in tool_text(response)
    assert "42" not in run.completed.stdout
    assert "after its timeout" in run.stderr
    assert verified(run)


def test_timed_out_request_id_cannot_be_reused_for_a_new_call():
    ledger = BrokenLedger(fail_from=99)
    proxy, server, client = in_process(ledger, call_timeout=5)
    proxy.handle_client_line(json.dumps(call(1)), server, client)
    assert proxy.expire_overdue(client, now=time.monotonic() + 6) == 1
    assert proxy.expire_overdue(client, now=time.monotonic() + 6) == 0

    proxy.handle_client_line(json.dumps(call(1, "other")), server, client)
    assert len(lines(server)) == 1  # The second call was not forwarded.
    assert lines(client)[-1]["error"]["message"].endswith("request id is already in flight")

    late = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "LATE"}]}}
    proxy.handle_server_line(json.dumps(late) + "\n", client)
    assert "LATE" not in client.getvalue()
    assert [e["outcome"] for e in ledger.entries if e["action"] == "tool_result"] == ["timeout"]


def test_timeout_must_be_positive():
    for bad in (0, -1):
        with pytest.raises(ValueError):
            MCPProxy(ALLOW, BrokenLedger(), ACTOR, call_timeout=bad)


def gateway(tmp_path, policy=ALLOW, **options):
    ledger = AuditLedger(str(tmp_path / "audit.jsonl"), generate_keypair())
    if "identity" not in options:
        options["allow_unverified_actor"] = True
    return Gateway(policy, ledger, **options), ledger


def test_gateway_records_the_decision_before_the_handler_runs(tmp_path):
    gate, ledger = gateway(tmp_path)
    seen_inside = []

    def handler(path):
        seen_inside.extend((row["action"], row["decision"]) for row in ledger.read_all())
        return f"contents of {path}"

    assert gate.call("agent://x", "read_file", handler, {"path": "/a"}) == "contents of /a"
    assert seen_inside == [("tool_call", "allow")]
    first, second = ledger.read_all()
    assert (second["action"], second["outcome"]) == ("tool_result", "success")
    assert first["call_id"] == second["call_id"] and second["result_hash"]


def test_gateway_records_a_handler_error_and_reraises(tmp_path):
    gate, ledger = gateway(tmp_path)

    def handler():
        raise RuntimeError("tool broke")

    with pytest.raises(RuntimeError):
        gate.call("agent://x", "flaky", handler)
    with pytest.raises(KeyboardInterrupt):
        gate.call("agent://x", "flaky", lambda: (_ for _ in ()).throw(KeyboardInterrupt()))
    rows = [(row["action"], row["outcome"], row["reason"]) for row in ledger.read_all()]
    assert rows[1] == ("tool_result", "error", "handler raised RuntimeError")
    assert rows[3] == ("tool_result", "error", "handler raised KeyboardInterrupt")


def test_gateway_does_not_run_the_handler_if_the_decision_cannot_be_recorded():
    ran = []
    with pytest.raises(OSError):
        Gateway(ALLOW, BrokenLedger(), allow_unverified_actor=True).call(
            "agent://x", "t", lambda: ran.append(1)
        )
    assert ran == []
    with pytest.raises(OSError):  # Ran, but the outcome is unrecorded: no result comes back.
        Gateway(ALLOW, BrokenLedger(fail_from=2), allow_unverified_actor=True).call(
            "agent://x", "t", lambda: "SECRET"
        )


def test_gateway_treats_a_failing_policy_as_a_denial(tmp_path):
    class Broken:
        def evaluate(self, *args):
            raise ConnectionError("policy service down")

    gate, ledger = gateway(tmp_path, policy=Broken())
    ran = []
    with pytest.raises(PolicyDenied):
        gate.call("agent://x", "t", lambda: ran.append(1))
    assert ran == []
    assert [(r["decision"], r["rule_id"]) for r in ledger.read_all()] == [("deny", "policy-error")]


# --- 2. Batches and unparseable messages ----------------------------------


@pytest.mark.parametrize(
    "line, code, tool",
    [
        (json.dumps([call(1)]), -32600, "<batch>"),
        (json.dumps([call(1), call(2, "delete_database")]), -32600, "<batch>"),
        ("[]", -32600, "<batch>"),
        ('{"jsonrpc":"2.0","id":1,"method":"tools/call"', -32700, "<unparseable>"),
        ("this is not json", -32700, "<unparseable>"),
        (json.dumps(call(1)) + json.dumps(call(2)), -32700, "<unparseable>"),
        ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add","arguments":{"a":NaN}}}', -32700, "<unparseable>"),
        ('"tools/call"', -32600, "<invalid>"),
        ('{"jsonrpc":"2.0","id":1,"method":["tools/call"],"params":{"name":"add"}}', -32600, "<invalid>"),
        ("7", -32600, "<invalid>"),
    ],
)
def test_batches_and_unparseable_messages_never_reach_the_server(tmp_path, line, code, tool):
    run = run_proxy(tmp_path, raw_stdin=line + "\n")

    assert run.returncode == 0, run.stderr
    assert run.seen == []
    (response,) = run.responses
    assert response["id"] is None and response["error"]["code"] == code
    assert run.rows("action", "tool", "decision", "rule_id") == [
        ("rejected_message", tool, "deny", "protocol")
    ]
    assert verified(run)


@pytest.mark.parametrize(
    "line",
    [
        # Two parsers could disagree about which "method" wins.
        '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add","arguments":{}},"method":"ping"}',
        '{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call","params":{"name":"add","arguments":{}}}',
        '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add","name":"delete_database","arguments":{}}}',
    ],
)
def test_ambiguous_duplicate_keys_are_refused(tmp_path, line):
    run = run_proxy(tmp_path, raw_stdin=line + "\n")

    assert run.seen == []
    assert run.responses[0]["error"]["code"] == -32700
    assert run.rows("action", "decision") == [("rejected_message", "deny")]


def test_a_rejected_line_does_not_stop_later_valid_calls(tmp_path):
    stdin = json.dumps([call(1)]) + "\n" + "garbage\n\n" + json.dumps(call(2)) + "\n"
    run = run_proxy(tmp_path, raw_stdin=stdin)

    assert [message["id"] for message in run.seen] == [2]
    assert run.rows("action") == [
        ("rejected_message",), ("rejected_message",), ("tool_call",), ("tool_result",)
    ]
    assert verified(run)


def test_an_escaped_method_name_is_still_checked(tmp_path):
    spaced = '  { "jsonrpc" : "2.0", "id" : 3, "method" : "tools\\u002fcall", "params" : {"name" : "add", "arguments" : {"a":1,"b":1}} }  '
    run = run_proxy(tmp_path, raw_stdin=spaced + "\n", rules=[])  # Default deny.

    assert run.seen == []
    assert run.rows("action", "tool", "decision") == [("tool_call", "add", "deny")]


def test_the_server_receives_the_checked_message_not_the_client_bytes(tmp_path):
    spaced = '  { "jsonrpc" : "2.0", "id" : 3, "method" : "tools\\u002fcall", "params" : {"name" : "add", "arguments" : {"a":1,"b":1}} }  '
    other = '{ "jsonrpc":"2.0",   "id":4, "method":"tools/list" }'
    run = run_proxy(tmp_path, raw_stdin=spaced + "\n" + other + "\n")

    received = run.seen_path.read_text().splitlines()
    assert len(received) == 2
    for line in received:  # Re-serialized: compact, and no escape left to reinterpret.
        assert line == json.dumps(json.loads(line), separators=(",", ":"))
        assert "\\u002f" not in line
    assert run.seen[0]["method"] == "tools/call" and run.seen[1]["method"] == "tools/list"


@pytest.mark.parametrize(
    "params",
    [None, [], "add", {"arguments": {}}, {"name": 7}, {"name": ""}, {"name": "add", "arguments": [1]},
     {"name": "add", "_meta": "x"}],
)
def test_malformed_tool_calls_are_refused_without_crashing(tmp_path, params):
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}
    if params is not None:
        message["params"] = params
    run = run_proxy(tmp_path, [message, call(2)])

    assert run.returncode == 0, run.stderr
    assert [seen["id"] for seen in run.seen] == [2]
    errors = [r for r in run.responses if "error" in r]
    assert [(e["id"], e["error"]["code"]) for e in errors] == [(1, -32602)]
    assert run.entries[0]["action"] == "rejected_message"


def test_server_batches_are_not_passed_to_the_client():
    proxy, server, client = in_process(BrokenLedger(fail_from=99))
    proxy.handle_client_line(json.dumps(call(1)), server, client)
    batch = [{"jsonrpc": "2.0", "id": 1, "result": {"content": []}}]
    proxy.handle_server_line(json.dumps(batch) + "\n", client)
    assert client.getvalue() == ""


# --- 3. Request ids --------------------------------------------------------


def test_tool_call_without_a_request_id_is_refused_and_recorded(tmp_path):
    null_id = {**call(None), "id": None}
    run = run_proxy(tmp_path, [call(None), null_id, call(5)])

    assert run.returncode == 0, run.stderr
    assert [message["id"] for message in run.seen] == [5]
    rejected = [row for row in run.entries if row["action"] == "rejected_message"]
    assert [(row["decision"], row["tool"]) for row in rejected] == [("deny", "<tools/call>")] * 2
    assert all("without a request id" in row["reason"] for row in rejected)
    assert verified(run)


@pytest.mark.parametrize("bad_id", [True, False, [1], {"a": 1}])
def test_request_id_must_be_a_string_or_number(tmp_path, bad_id):
    run = run_proxy(tmp_path, [{**call(1), "id": bad_id}])

    assert run.returncode == 0, run.stderr
    assert run.seen == []
    assert run.responses[0]["id"] is None and run.responses[0]["error"]["code"] == -32600
    assert run.rows("action", "decision") == [("rejected_message", "deny")]


def test_reused_in_flight_id_is_refused_and_the_first_call_is_unaffected(tmp_path):
    first = call("same", "slow", {"seconds": 0.5, "a": 1, "b": 1})
    second = call("same", "delete_database", {"name": "prod"})
    ping = {"jsonrpc": "2.0", "id": "same", "method": "ping"}
    run = run_proxy(tmp_path, [first, second, ping])

    assert run.returncode == 0, run.stderr
    assert [message["params"]["name"] for message in run.seen] == ["slow"]
    errors = [r for r in run.responses if "error" in r]
    assert len(errors) == 2 and all("already in flight" in e["error"]["message"] for e in errors)
    results = [r for r in run.responses if "result" in r]
    assert [tool_text(r) for r in results] == ["2"]
    assert run.rows("action", "tool", "outcome") == [
        ("tool_call", "slow", None),
        ("rejected_message", "<tools/call>", None),
        ("rejected_message", "<request>", None),
        ("tool_result", "slow", "success"),
    ]
    assert verified(run)


def test_an_id_can_be_used_again_once_its_call_has_finished(tmp_path):
    proxy, server, client = in_process(BrokenLedger(fail_from=99))
    for _ in range(2):
        proxy.handle_client_line(json.dumps(call(1)), server, client)
        answer = {"jsonrpc": "2.0", "id": 1, "result": {"content": []}}
        proxy.handle_server_line(json.dumps(answer) + "\n", client)
    assert len(lines(server)) == 2 and all("result" in r for r in lines(client))


def test_a_number_and_a_string_are_different_ids(tmp_path):
    run = run_proxy(tmp_path, [call(1, "slow", {"seconds": 0.3}), call("1")])
    assert sorted(str(r["id"]) for r in run.responses) == ["1", "1"]
    assert all("result" in r for r in run.responses) and len(run.seen) == 2


@pytest.mark.parametrize("alias", ["1.0", "1e0", "10e-1"])
def test_one_number_written_two_ways_is_one_id(alias):
    # Review finding: a server with one number type answers 1 and 1.0 alike.
    proxy, server, client = in_process(BrokenLedger(fail_from=99))
    proxy.handle_client_line(json.dumps(call(1, "read_public")), server, client)
    second = json.dumps(call(0, "read_secret")).replace('"id": 0', f'"id": {alias}')
    proxy.handle_client_line(second, server, client)

    assert [m["params"]["name"] for m in lines(server)] == ["read_public"]
    assert "already in flight" in lines(client)[-1]["error"]["message"]


@pytest.mark.parametrize("bad", ["1.5", "-0.25", "1e999", "-1e999"])
def test_fractional_and_out_of_range_ids_are_refused(bad):
    proxy, server, client = in_process(BrokenLedger(fail_from=99))
    proxy.handle_client_line(json.dumps(call(0)).replace('"id": 0', f'"id": {bad}'), server, client)
    assert server.getvalue() == "" and "error" in lines(client)[0]


def test_out_of_range_numbers_are_not_forwarded_as_infinity(tmp_path):
    line = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add","arguments":{"a":1e999,"b":-1e999}}}'
    run = run_proxy(tmp_path, raw_stdin=line + "\n")
    assert run.seen == []
    assert run.rows("action", "tool") == [("rejected_message", "<unparseable>")]


def test_an_open_non_tool_request_reserves_its_id():
    # Review finding: the answer to resources/read was taken for the tool's result.
    ledger = BrokenLedger(fail_from=99)
    proxy, server, client = in_process(ledger)
    read = {"jsonrpc": "2.0", "id": 7, "method": "resources/read", "params": {"uri": "x"}}
    proxy.handle_client_line(json.dumps(read), server, client)
    proxy.handle_client_line(json.dumps(call(7, "delete_database")), server, client)

    assert [m["method"] for m in lines(server)] == ["resources/read"]
    assert "already in flight" in lines(client)[-1]["error"]["message"]
    assert [e["action"] for e in ledger.entries] == ["rejected_message"]

    answer = {"jsonrpc": "2.0", "id": 7, "result": {"contents": []}}
    proxy.handle_server_line(json.dumps(answer) + "\n", client)
    proxy.handle_client_line(json.dumps(call(7, "add")), server, client)  # The id is free again.
    assert [m.get("params", {}).get("name") for m in lines(server)] == [None, "add"]
    assert [e["action"] for e in ledger.entries] == ["rejected_message", "tool_call"]


@pytest.mark.parametrize(
    "result_line",
    [
        '{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"SECRET"}],"n":' + "9" * 5000 + "}}",
        '{"jsonrpc":"2.0","id":1,"result":{"text":"SECRET","deep":' + "[" * 100000 + "]" * 100000 + "}}",
        'SECRET not json at all',
    ],
)
def test_a_result_the_proxy_cannot_read_is_not_passed_on(result_line):
    # Review finding: such a line reached the client with no outcome entry.
    ledger = BrokenLedger(fail_from=99)
    proxy, server, client = in_process(ledger, call_timeout=5)
    proxy.handle_client_line(json.dumps(call(1, "read_file")), server, client)
    proxy.handle_server_line(result_line + "\n", client)

    assert "SECRET" not in client.getvalue()
    assert [e["action"] for e in ledger.entries] == ["tool_call"]
    proxy.expire_overdue(client, now=time.monotonic() + 6)
    assert ledger.entries[-1]["outcome"] == "timeout"
    assert len(lines(client)) == 1 and "no result within" in tool_text(lines(client)[0])


class ClosedPipe(io.StringIO):
    def write(self, text):
        raise BrokenPipeError("client went away")


def test_a_client_that_stops_reading_ends_the_session_without_losing_outcomes():
    # Review finding: the write error killed the threads that record outcomes.
    ledger = BrokenLedger(fail_from=99)
    proxy, server, _ = in_process(ledger, call_timeout=5)
    gone = ClosedPipe()
    for request_id in (1, 2):
        proxy.handle_client_line(json.dumps(call(request_id)), server, gone)
    assert proxy.expire_overdue(gone, now=time.monotonic() + 6) == 2  # Does not raise.

    assert [e.get("outcome") for e in ledger.entries] == [None, None, "timeout", "timeout"]
    assert proxy.client_gone.is_set()
    proxy.handle_client_line(json.dumps(call(3)), server, gone)
    assert len(lines(server)) == 2  # Nothing more is run once nobody reads the answers.


def test_client_closing_its_read_end_stops_the_proxy(tmp_path):
    (tmp_path / "fake_server.py").write_text(__import__("proxy_harness").FAKE_SERVER)
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"rules": ALLOW_ALL}))
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "SEEN": str(tmp_path / "seen.jsonl")}
    proxy = subprocess.Popen(
        [sys.executable, "-m", "obsigno.mcp_proxy", "--ledger", str(tmp_path / "audit.jsonl"),
         "--private-key", str(tmp_path / "k.pem"), "--public-key", str(tmp_path / "p.pem"),
         "--policy", str(policy), *make_identity(tmp_path), "--call-timeout", "30",
         "--", sys.executable, str(tmp_path / "fake_server.py")],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
    )
    proxy.stdout.close()  # The client stops reading.
    try:
        for request_id in range(1, 6):
            proxy.stdin.write((json.dumps(call(request_id, "slow", {"seconds": 0.2})) + "\n").encode())
            proxy.stdin.flush()
            time.sleep(0.4)
    except (BrokenPipeError, OSError):
        pass
    try:
        proxy.stdin.close()
    except OSError:
        pass
    proxy.wait(timeout=20)
    rows = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    opened = {row["call_id"] for row in rows if row["action"] == "tool_call" and row["decision"] == "allow"}
    closed = {row["call_id"] for row in rows if row["action"] == "tool_result"}
    assert opened and opened == closed  # Every allowed call has its outcome.
    assert len(opened) < 5  # And the proxy stopped running calls.


def test_bad_bytes_from_the_client_are_refused_and_recorded(tmp_path):
    proxy, server, client = in_process(BrokenLedger(fail_from=99))
    ledger = proxy.ledger
    proxy.handle_client_line(b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"\xff"}}\n', server, client)
    proxy.handle_client_line(json.dumps(call(2)).encode() + b"\n", server, client)

    assert [m["id"] for m in lines(server)] == [2]
    assert lines(client)[0]["error"]["code"] == -32700
    assert [(e["action"], e["tool"]) for e in ledger.entries][0] == ("rejected_message", "<unparseable>")


def test_bad_bytes_from_the_server_do_not_stop_the_recording(tmp_path):
    server = tmp_path / "bad_server.py"
    server.write_text(
        "import sys, json\n"
        "for line in sys.stdin:\n"
        "    m = json.loads(line)\n"
        "    sys.stdout.buffer.write(b'\\xff\\xfe garbage\\n'); sys.stdout.buffer.flush()\n"
        "    print(json.dumps({'jsonrpc': '2.0', 'id': m['id'], 'result': {'content': []}}), flush=True)\n"
    )
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"rules": ALLOW_ALL}))
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    done = subprocess.run(
        [sys.executable, "-m", "obsigno.mcp_proxy", "--ledger", str(tmp_path / "audit.jsonl"),
         "--private-key", str(tmp_path / "k.pem"), "--public-key", str(tmp_path / "p.pem"),
         "--policy", str(policy), *make_identity(tmp_path), "--", sys.executable, str(server)],
        input="".join(json.dumps(call(i)) + "\n" for i in (1, 2)),
        capture_output=True, text=True, env=env, timeout=20,
    )
    rows = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert [row["outcome"] for row in rows if row["action"] == "tool_result"] == ["success", "success"]
    assert [json.loads(line)["id"] for line in done.stdout.splitlines()] == [1, 2]


def test_client_is_told_when_the_server_cannot_be_reached():
    class Closed(io.StringIO):
        def write(self, text):
            raise BrokenPipeError("server gone")

    ledger = BrokenLedger(fail_from=99)
    proxy, _, client = in_process(ledger)
    proxy.handle_client_line(json.dumps(call(1)), Closed(), client)
    assert [e.get("outcome") for e in ledger.entries] == [None, "server_exit"]
    assert "not reachable" in tool_text(lines(client)[0])


def test_a_timed_out_id_is_freed_after_the_grace_period():
    from obsigno.mcp_proxy import LATE_RESULT_GRACE_SECONDS

    proxy, server, client = in_process(BrokenLedger(fail_from=99), call_timeout=5)
    proxy.handle_client_line(json.dumps(call(1)), server, client)
    start = time.monotonic()
    proxy.expire_overdue(client, now=start + 6)
    proxy.expire_overdue(client, now=start + 6 + LATE_RESULT_GRACE_SECONDS - 1)
    proxy.handle_client_line(json.dumps(call(1)), server, client)
    assert len(lines(server)) == 1  # Still reserved.
    proxy.expire_overdue(client, now=start + 6 + LATE_RESULT_GRACE_SECONDS + 1)
    proxy.handle_client_line(json.dumps(call(1)), server, client)
    assert len(lines(server)) == 2


def test_gateway_records_an_outcome_for_a_result_json_cannot_encode(tmp_path):
    import datetime

    gate, ledger = gateway(tmp_path)
    assert gate.call("agent://x", "read_bytes", lambda: b"\x00\x01") == b"\x00\x01"
    assert isinstance(gate.call("agent://x", "now", datetime.datetime.now), datetime.datetime)
    rows = ledger.read_all()
    assert [row["outcome"] for row in rows] == [None, "success", None, "success"]
    assert all(row["result_hash"] for row in rows if row["outcome"])


# --- 4. Verified identity --------------------------------------------------


def test_actor_comes_from_a_verified_token_and_is_bound_to_every_entry(tmp_path):
    run = run_proxy(tmp_path, [call(1), call(2, "x"), json.loads("[]")], rules=[
        {"id": "allow-add", "effect": "allow", "actor": ACTOR, "tool": "add"}
    ])

    assert run.returncode == 0, run.stderr
    token = (tmp_path / "identity.token").read_text().strip()
    import hashlib

    expected = "sha256:" + hashlib.sha256(token.encode()).hexdigest()
    assert len(run.entries) == 4
    assert {row["identity_ref"] for row in run.entries} == {expected}
    assert {row["actor"] for row in run.entries} == {ACTOR}
    assert verified(run)
    public_key = load_public_key(str(run.public_key_path))
    for field, value in (("identity_ref", "unverified"), ("actor", "agent://admin")):
        assert not verify_entries([{**run.entries[0], field: value}], public_key).ok


def refused_to_start(run, message):
    assert run.returncode != 0
    assert "configuration error" in run.stderr and message in run.stderr
    assert run.seen == [] and run.responses == []
    assert [row for row in run.entries if row["decision"] == "allow"] == []


def test_proxy_refuses_to_start_without_a_verified_identity(tmp_path):
    for args in ([], ["--actor", "agent://admin"]):
        refused_to_start(
            run_proxy(tmp_path, [call(1)], identity_args=args), "a verified identity is required"
        )


def test_proxy_refuses_bad_identity_tokens(tmp_path):
    good = make_identity(tmp_path)
    token_path, key_path = Path(good[1]), Path(good[3])
    good_token = token_path.read_text().strip()

    other = tmp_path / "other"
    other.mkdir()
    forged_token = Path(make_identity(other)[1]).read_text()

    prefix, payload, signature = good_token.split(".")
    import base64

    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["actor"] = "agent://admin"
    altered = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()

    cases = {
        "signed by another authority": (forged_token, "signature is not valid"),
        "actor changed after signing": (f"{prefix}.{altered}.{signature}", "signature is not valid"),
        "signature removed": (f"{prefix}.{payload}.", "malformed"),
        "not a token": ("agent://admin", "malformed"),
        "empty": ("", "malformed"),
    }
    for name, (token, message) in cases.items():
        token_path.write_text(token)
        refused_to_start(run_proxy(tmp_path, [call(1)], identity_args=good), message)

    make_identity(tmp_path, audience="another-server")
    refused_to_start(run_proxy(tmp_path, [call(1)], identity_args=good), "different audience")
    make_identity(tmp_path, ttl_seconds=60, now=time.time() - 3600)
    refused_to_start(run_proxy(tmp_path, [call(1)], identity_args=good), "expired")
    make_identity(tmp_path, now=time.time() + 3600)
    refused_to_start(run_proxy(tmp_path, [call(1)], identity_args=good), "not valid yet")

    make_identity(tmp_path)
    refused_to_start(
        run_proxy(tmp_path, [call(1)], identity_args=[*good, "--actor", "agent://admin"]),
        "--actor does not match the identity token",
    )
    refused_to_start(
        run_proxy(tmp_path, [call(1)], identity_args=[*good, "--insecure-unverified-actor"]),
        "cannot be combined",
    )
    refused_to_start(
        run_proxy(tmp_path, [call(1)], identity_args=good[:2]), "must be given together"
    )
    assert key_path.exists()
    assert run_proxy(tmp_path, [call(1)], identity_args=[*good, "--actor", ACTOR]).returncode == 0


def test_identity_key_must_not_be_the_ledger_signing_key(tmp_path):
    key = generate_keypair()
    save_keypair(key, str(tmp_path / "signing.pem"), str(tmp_path / "public.pem"))
    token = tmp_path / "identity.token"
    token.write_text(issue_token(key, ACTOR, "mcp-server", 600))
    args = ["--identity-token", str(token), "--identity-key", str(tmp_path / "public.pem")]
    refused_to_start(
        run_proxy(tmp_path, [call(1)], identity_args=args), "must not be the ledger signing key"
    )
    # Review finding: the check must use the real signing key, not the public key file.
    copy = tmp_path / "identity_copy.pem"
    copy.write_bytes((tmp_path / "public.pem").read_bytes())
    save_keypair(generate_keypair(), str(tmp_path / "unused.pem"), str(tmp_path / "public.pem"))
    args = ["--identity-token", str(token), "--identity-key", str(copy)]
    refused_to_start(
        run_proxy(tmp_path, [call(1)], identity_args=args), "must not be the ledger signing key"
    )


def test_unverified_actor_needs_an_explicit_flag_and_is_marked(tmp_path):
    args = ["--actor", "agent://legacy", "--insecure-unverified-actor"]
    run = run_proxy(tmp_path, [call(1)], identity_args=args)

    assert run.returncode == 0, run.stderr
    assert {row["identity_ref"] for row in run.entries} == {"unverified"}
    assert {row["actor"] for row in run.entries} == {"agent://legacy"}
    refused_to_start(
        run_proxy(tmp_path / "x", [call(1)], identity_args=["--insecure-unverified-actor"])
        if (tmp_path / "x").mkdir() is None
        else None,
        "needs --actor",
    )


def test_identity_that_expires_during_a_session_stops_working():
    key = generate_keypair()
    verifier = IdentityVerifier(key.public_key())
    start = time.time()
    identity = verifier.verify(issue_token(key, ACTOR, "mcp-server", 2, now=start), "mcp-server", now=start)
    ledger = BrokenLedger(fail_from=99)
    proxy = MCPProxy(ALLOW, ledger, ACTOR, identity=identity)
    server, client = io.StringIO(), io.StringIO()

    proxy.handle_client_line(json.dumps(call(1)), server, client)
    assert len(lines(server)) == 1
    time.sleep(2.1)
    proxy.handle_client_line(json.dumps(call(2)), server, client)

    assert len(lines(server)) == 1  # The second call was not forwarded.
    assert "identity token has expired" in tool_text(lines(client)[-1])
    assert (ledger.entries[-1]["decision"], ledger.entries[-1]["rule_id"]) == ("deny", "identity-error")
    with pytest.raises(ValueError):
        MCPProxy(ALLOW, ledger, "agent://someone-else", identity=identity)


def test_identity_token_rules():
    key = generate_keypair()
    verifier = IdentityVerifier(key.public_key())
    token = issue_token(key, ACTOR, "srv", 60, now=1000)
    identity = verifier.verify(token, "srv", now=1000)
    assert (identity.actor, identity.audience, identity.expires_at) == (ACTOR, "srv", 1060)
    assert identity.identity_ref.startswith("sha256:")
    assert verifier.verify(token + "\n", "srv", now=1059.9).identity_ref == identity.identity_ref
    assert issue_token(key, ACTOR, "srv", 60, now=1000) != token  # Each token has its own id.

    for now, audience, message in [(1060, "srv", "expired"), (900, "srv", "not valid yet"), (1000, "other", "audience")]:
        with pytest.raises(IdentityError, match=message):
            verifier.verify(token, audience, now=now)
    for bad in (None, 7, "a.b", "obsigno-id-v2." + token.split(".", 1)[1], token.replace(".", ".."), token + "!"):
        with pytest.raises(IdentityError):
            verifier.verify(bad, "srv", now=1000)
    for actor, audience, ttl in [("", "srv", 60), (ACTOR, " ", 60), (ACTOR, "srv", 0), (ACTOR, "srv", 1.5), ("a\nb", "srv", 60)]:
        with pytest.raises(IdentityError):
            issue_token(key, actor, audience, ttl)
    with pytest.raises(IdentityError):
        IdentityVerifier(key)  # A private key is not a verification key.

    # Review finding: one token must have one spelling, so identity_ref is stable.
    head, payload, signature = token.split(".")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    respelled = [f"{head}.{payload}.{signature[:-1]}{ch}" for ch in alphabet if ch != signature[-1]]
    accepted = []
    for other in respelled:
        try:
            accepted.append(verifier.verify(other, "srv", now=1000))
        except IdentityError:
            pass
    assert accepted == []


def test_identity_command_line(tmp_path):
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}

    def run(*args):
        return subprocess.run(
            [sys.executable, "-m", "obsigno.identity", *args], capture_output=True, text=True, env=env
        )

    private, public, token = tmp_path / "id.pem", tmp_path / "id.pub", tmp_path / "t" / "a.token"
    assert run("keygen", "--private-key", str(private), "--public-key", str(public)).returncode == 0
    assert private.stat().st_mode & 0o077 == 0
    assert run("keygen", "--private-key", str(private), "--public-key", str(public)).returncode != 0
    done = run("issue", "--private-key", str(private), "--actor", ACTOR, "--audience", "srv",
               "--ttl-seconds", "120", "--output", str(token))
    assert done.returncode == 0, done.stderr
    assert token.stat().st_mode & 0o077 == 0
    identity = IdentityVerifier.from_file(str(public)).verify(token.read_text(), "srv")
    assert identity.actor == ACTOR and identity.expires_at - identity.issued_at == 120
    assert run("issue", "--private-key", str(private), "--actor", "", "--audience", "srv",
               "--output", str(token)).returncode != 0


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_secret_files_are_never_created_readable_by_others(tmp_path, monkeypatch):
    # Review finding: the files were written with default permissions, then tightened.
    from obsigno import crypto
    from obsigno.mcp_proxy import open_ledger

    modes_at_first_write = []
    real_fdopen = os.fdopen

    def spying_fdopen(fd, *args, **kwargs):
        modes_at_first_write.append(os.fstat(fd).st_mode & 0o777)
        return real_fdopen(fd, *args, **kwargs)

    monkeypatch.setattr(crypto.os, "fdopen", spying_fdopen)
    previous = os.umask(0o022)
    try:
        crypto.save_keypair(generate_keypair(), str(tmp_path / "k.pem"), str(tmp_path / "k.pub"))
        crypto.write_secret(str(tmp_path / "a.token"), b"token")
        (tmp_path / "wide.token").write_text("old")
        (tmp_path / "wide.token").chmod(0o644)
        crypto.write_secret(str(tmp_path / "wide.token"), b"new")
        open_ledger(str(tmp_path / "l.jsonl"), str(tmp_path / "ledger.pem"), str(tmp_path / "ledger.pub"))
    finally:
        os.umask(previous)

    assert modes_at_first_write == [0o600] * 4
    for name in ("k.pem", "a.token", "wide.token", "ledger.pem"):
        assert (tmp_path / name).stat().st_mode & 0o777 == 0o600, name
    assert (tmp_path / "wide.token").read_bytes() == b"new"


def test_gateway_verifies_identity_when_configured(tmp_path):
    key = generate_keypair()
    gate, ledger = gateway(tmp_path, identity=IdentityVerifier(key.public_key()), audience="gw")
    good = issue_token(key, "agent://x", "gw", 60)
    ran = []

    assert gate.call("agent://x", "t", lambda: ran.append(1) or "ok", identity_token=good) == "ok"
    for actor, token in [
        ("agent://x", None),
        ("agent://admin", good),
        ("agent://x", issue_token(generate_keypair(), "agent://x", "gw", 60)),
        ("agent://x", issue_token(key, "agent://x", "elsewhere", 60)),
    ]:
        with pytest.raises(PolicyDenied):
            gate.call(actor, "t", lambda: ran.append(1), identity_token=token)
    assert ran == [1]
    rows = ledger.read_all()
    assert [row["decision"] for row in rows] == ["allow", "allow"] + ["deny"] * 4
    assert rows[0]["identity_ref"].startswith("sha256:")
    assert {row["rule_id"] for row in rows[2:]} == {"identity-error"}

    plain, plain_ledger = gateway(tmp_path / "plain")
    plain.call("agent://x", "t", lambda: None)
    assert {row["identity_ref"] for row in plain_ledger.read_all()} == {"unverified"}
    with pytest.raises(ValueError, match="allow_unverified_actor"):
        Gateway(ALLOW, plain_ledger)  # An unproven actor name needs an explicit opt-in.


# --- 5. No policy, no proxy -------------------------------------------------


def test_proxy_refuses_to_start_without_a_policy(tmp_path):
    run = run_proxy(tmp_path, [call(1)], policy=False)

    refused_to_start(run, "a policy is required")
    with pytest.raises(ValueError, match="a policy is required"):
        load_policy(None)
    assert run.entries == []


def test_missing_or_broken_policy_file_stops_the_proxy(tmp_path):
    with pytest.raises(OSError):
        load_policy(str(tmp_path / "no-such-policy.json"))
    (tmp_path / "server.py").write_text("")
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    missing = subprocess.run(
        [sys.executable, "-m", "obsigno.mcp_proxy", "--ledger", str(tmp_path / "a.jsonl"),
         "--private-key", str(tmp_path / "k.pem"), "--public-key", str(tmp_path / "p.pem"),
         "--policy", str(tmp_path / "no-such-policy.json"), *make_identity(tmp_path),
         "--", sys.executable, str(tmp_path / "server.py")],
        input=json.dumps(call(1)) + "\n", capture_output=True, text=True, env=env, timeout=20,
    )
    assert missing.returncode != 0 and "configuration error" in missing.stderr
    assert missing.stdout == ""

    for text in ("{not json", "[]", json.dumps({"rules": "allow"}), json.dumps({"rules": ["allow"]})):
        run = run_proxy(tmp_path, [call(1)], policy_text=text)
        assert run.returncode != 0 and "configuration error" in run.stderr, text
        assert run.seen == []


# --- 6. Scoping by arguments -------------------------------------------------


@pytest.mark.parametrize(
    "rule",
    [
        {"id": "r", "effect": "allow", "tool": "search_records", "arguments": {"department": "finance"}},
        {"id": "r", "effect": "allow", "tool": "search_records", "where": "department == 'finance'"},
        {"id": "r", "effect": "allow", "tools": "search_records"},
        {"id": "r", "effect": "allow", "tool": ["search_records"]},
        {"id": "r", "effect": "allow", "actor": None},
    ],
)
def test_builtin_rules_refuse_conditions_they_would_ignore(tmp_path, rule):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"rules": [rule]}))
    with pytest.raises(ValueError):
        load_policy(str(path))
    refused_to_start(run_proxy(tmp_path, [call(1)], rules=[rule]), "rule 'r'")


@pytest.mark.parametrize(
    "rule",
    [
        {"id": "r", "effect": "deny", "tool": "delete_*"},
        {"id": "r", "effect": "deny", "actor": "agent://admin-*"},
        {"id": "r", "effect": "allow", "tool": "**"},
    ],
)
def test_builtin_rules_refuse_partial_wildcards(tmp_path, rule):
    # Review finding: "delete_*" was matched literally, so the deny never applied.
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"rules": [rule, {"id": "rest", "effect": "allow", "tool": "*"}]}))
    with pytest.raises(ValueError, match="is not supported"):
        load_policy(str(path))


def test_policy_files_with_repeated_keys_are_refused(tmp_path):
    # Review finding: the last value won, turning a deny into an allow.
    as_json = tmp_path / "p.json"
    as_json.write_text('{"rules": [{"id": "block", "effect": "deny", "effect": "allow", "tool": "delete_database"}]}')
    as_yaml = tmp_path / "p.yaml"
    as_yaml.write_text("rules:\n  - id: block\n    effect: deny\n    effect: allow\n    tool: delete_database\n")
    top = tmp_path / "top.yaml"
    top.write_text("rules: []\nrules:\n  - {id: a, effect: allow}\n")
    for path in (as_json, as_yaml, top):
        with pytest.raises(ValueError):
            load_policy(str(path))


def test_cedar_evaluation_error_is_a_denial(tmp_path):
    # Review finding: a forbid that failed to evaluate was skipped, so a permit won.
    pytest.importorskip("cedarpy")
    path = tmp_path / "pay.cedar"
    path.write_text(
        '@id("allow-payments") permit(principal, action == Action::"pay", resource);\n'
        '@id("cap-at-1000") forbid(principal, action == Action::"pay", resource)\n'
        "when { context.arguments.amount > 1000 };\n"
    )
    policy = load_policy(str(path), backend="cedar")
    assert policy.evaluate("agent://x", "pay", {"amount": 500}).allow is True
    assert policy.evaluate("agent://x", "pay", {"amount": 5000}).allow is False
    for amount in (5000.0, 5e3, 1e9, "5000", None):
        decision = policy.evaluate("agent://x", "pay", {"amount": amount})
        assert decision.allow is False, amount
    assert policy.evaluate("agent://x", "pay", {}).allow is False


def test_builtin_policy_refuses_unknown_top_level_keys(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"rules": ALLOW_ALL, "default": "allow"}))
    with pytest.raises(ValueError, match="unknown keys"):
        load_policy(str(path))


DEPARTMENT_POLICY = ROOT / "policies" / "department-scope.example.cedar"


def test_cedar_scopes_a_tool_by_department():
    pytest.importorskip("cedarpy")
    policy = load_policy(str(DEPARTMENT_POLICY), backend="cedar")
    checker = "agent://analyst"

    def allowed(actor, tool, arguments):
        return policy.evaluate(actor, tool, arguments).allow

    for tool in ("read_report", "search_records"):
        assert allowed(checker, tool, {"department": "finance"}) is True
        assert allowed(checker, tool, {"department": "finance", "as_of": "2027-01-10"}) is True
        for arguments in (
            {"department": "legal"},
            {"department": "Finance"},
            {"department": "finance "},
            {"department": ["finance"]},
            {"department": None},
            {"dept": "finance"},
            {},
        ):
            assert allowed(checker, tool, arguments) is False, arguments
        assert allowed("agent://other", tool, {"department": "finance"}) is False
    assert allowed(checker, "send_email", {"department": "finance"}) is False
    denied = policy.evaluate(checker, "search_records", {"department": "legal"})
    assert "default deny" in denied.reason


def test_proxy_enforces_department_scope_end_to_end(tmp_path):
    pytest.importorskip("cedarpy")
    identity = make_identity(tmp_path, actor="agent://analyst")
    messages = [
        call(1, "search_records", {"department": "finance"}),
        call(2, "search_records", {"department": "legal"}),
        call(3, "search_records", {}),
    ]
    run = run_proxy(
        tmp_path,
        messages,
        policy_text=DEPARTMENT_POLICY.read_text(),
        policy_suffix=".cedar",
        proxy_args=["--policy-backend", "cedar"],
        identity_args=identity,
    )

    assert run.returncode == 0, run.stderr
    assert [message["id"] for message in run.seen] == [1]
    decisions = [(row["decision"]) for row in run.entries if row["action"] == "tool_call"]
    assert decisions == ["allow", "deny", "deny"]
    assert run.entries[0]["rule_id"] == "finance-read-memory"
    assert verified(run)

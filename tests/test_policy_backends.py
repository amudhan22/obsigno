import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ledgergate.mcp_proxy import load_policy
from ledgergate.policy_backends import CedarPolicyEngine, OPAPolicyEngine


def test_cedar_policy_evaluates_real_cedar_authorization(tmp_path):
    policy_path = tmp_path / "policy.cedar"
    policy_path.write_text(
        '''
        @id("allow-read")
        permit (
            principal,
            action == Action::"read_file",
            resource
        );
        @id("block-delete")
        forbid (
            principal,
            action == Action::"delete_database",
            resource
        );
        ''',
        encoding="utf-8",
    )
    policy = CedarPolicyEngine(str(policy_path))

    allowed = policy.evaluate("agent://analyst", "read_file", {"path": "/report"})
    denied = policy.evaluate("agent://analyst", "delete_database", {"name": "prod"})

    assert allowed.allow is True
    assert allowed.rule_id == "allow-read"
    assert allowed.policy_ref.startswith("sha256:")
    assert denied.allow is False
    assert denied.rule_id == "block-delete"
    assert denied.policy_ref == allowed.policy_ref


def test_opa_policy_posts_standard_input_to_real_http_endpoint():
    captured = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers["content-length"])
            captured.update(json.loads(self.rfile.read(length)))
            payload = json.dumps(
                {
                    "result": {
                        "allow": captured["input"]["tool"] == "read_file",
                        "reason": "rego allow-read",
                        "rule_id": "allow-read",
                        "policy_ref": "opa:test-bundle:abc123",
                    }
                }
            ).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        policy = OPAPolicyEngine(
            f"http://127.0.0.1:{server.server_port}/v1/data/ledgergate/decision"
        )
        decision = policy.evaluate("agent://analyst", "read_file", {"path": "/report"})
    finally:
        server.shutdown()
        thread.join()
        server.server_close()

    assert decision.allow is True
    assert decision.reason == "rego allow-read"
    assert decision.rule_id == "allow-read"
    assert decision.policy_ref == "opa:test-bundle:abc123"
    assert captured == {
        "input": {
            "actor": "agent://analyst",
            "tool": "read_file",
            "arguments": {"path": "/report"},
        }
    }


def test_opa_policy_rejects_non_boolean_allow_contract():
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers["content-length"])
            self.rfile.read(length)
            payload = json.dumps({"result": {"allow": "false"}}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        decision = OPAPolicyEngine(
            f"http://127.0.0.1:{server.server_port}/v1/data/ledgergate/decision"
        ).evaluate("agent://analyst", "read_file", {})
    finally:
        server.shutdown()
        thread.join()
        server.server_close()

    assert decision.allow is False
    assert decision.rule_id == "opa-error"
    assert "boolean" in decision.reason


def test_proxy_policy_loader_selects_cedar_backend(tmp_path):
    policy_path = tmp_path / "policy.cedar"
    policy_path.write_text(
        'permit(principal, action == Action::"read_file", resource);',
        encoding="utf-8",
    )

    policy = load_policy(str(policy_path), backend="cedar")

    assert policy.evaluate("agent://x", "read_file", {}).allow is True
    assert policy.evaluate("agent://x", "write_file", {}).allow is False

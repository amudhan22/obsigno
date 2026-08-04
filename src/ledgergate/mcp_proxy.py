"""Transparent stdio MCP proxy with policy enforcement and signed auditing."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from .crypto import load_private_key, save_keypair
from .ledger import AuditLedger
from .policy import PolicyEngine, Rule


@dataclass(frozen=True)
class PendingCall:
    actor: str
    tool: str
    arguments: dict
    reason: str
    rule_id: str | None
    policy_ref: str | None
    trace_id: str
    server_id: str


def load_policy(
    path: str | None,
    backend: str = "builtin",
    opa_url: str | None = None,
):
    """Load built-in JSON/YAML rules or a native Cedar/OPA backend."""
    if backend == "cedar":
        if path is None:
            raise ValueError("--policy is required for the Cedar backend")
        from .policy_backends import CedarPolicyEngine

        return CedarPolicyEngine(path)
    if backend == "opa":
        if not opa_url:
            raise ValueError("--opa-url is required for the OPA backend")
        from .policy_backends import OPAPolicyEngine

        return OPAPolicyEngine(opa_url)
    if backend != "builtin":
        raise ValueError(f"unknown policy backend: {backend}")
    if path is None:
        return PolicyEngine(
            rules=[
                Rule(
                    id="audit-only",
                    effect="allow",
                    tool="*",
                    reason="audit-only mode (no policy file configured)",
                )
            ],
            policy_ref="builtin:audit-only",
        )

    policy_path = Path(path)
    policy_bytes = policy_path.read_bytes()
    if policy_path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(policy_bytes) or {}
    else:
        data = json.loads(policy_bytes.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("policy document must be an object")
    policy_ref = "sha256:" + hashlib.sha256(policy_bytes).hexdigest()
    rules = []
    for raw in data.get("rules", []):
        effect = raw.get("effect")
        if effect not in {"allow", "deny"}:
            raise ValueError(f"rule {raw.get('id', '<unknown>')!r} has invalid effect {effect!r}")
        rules.append(
            Rule(
                id=raw["id"],
                effect=effect,
                actor=raw.get("actor", "*"),
                tool=raw.get("tool", "*"),
                reason=raw.get("reason", ""),
            )
        )
    return PolicyEngine(
        rules=rules,
        default_reason=data.get("default_reason", "no matching allow rule (default deny)"),
        policy_ref=policy_ref,
    )


def open_ledger(ledger_path: str, private_key_path: str, public_key_path: str) -> AuditLedger:
    private_path = Path(private_key_path)
    public_path = Path(public_key_path)
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)

    if private_path.exists():
        key = load_private_key(str(private_path))
        if not public_path.exists():
            save_keypair(key, str(private_path), str(public_path))
    else:
        from .crypto import generate_keypair

        key = generate_keypair()
        save_keypair(key, str(private_path), str(public_path))
    return AuditLedger(ledger_path, key)


class MCPProxy:
    def __init__(
        self,
        policy: PolicyEngine,
        ledger: AuditLedger,
        actor: str,
        server_id: str = "mcp-server",
    ):
        self.policy = policy
        self.ledger = ledger
        self.actor = actor
        self.server_id = server_id
        self._pending: dict[object, PendingCall] = {}
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()

    def _write_json(self, stream: TextIO, message: dict) -> None:
        with self._write_lock:
            stream.write(json.dumps(message, separators=(",", ":")) + "\n")
            stream.flush()

    def handle_client_line(self, line: str, server_stdin: TextIO, client_stdout: TextIO) -> None:
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            server_stdin.write(line)
            server_stdin.flush()
            return

        if not isinstance(message, dict) or message.get("method") != "tools/call":
            server_stdin.write(line)
            server_stdin.flush()
            return

        request_id = message.get("id")
        params = message.get("params") or {}
        message["params"] = params
        metadata = params.get("_meta")
        if not isinstance(metadata, dict):
            metadata = {}
            params["_meta"] = metadata
        trace_id = str(metadata.get("ledgergate/trace_id") or uuid.uuid4().hex)
        metadata["ledgergate/trace_id"] = trace_id
        metadata["ledgergate/server_id"] = self.server_id
        tool = params.get("name", "")
        arguments = params.get("arguments") or {}
        decision = self.policy.evaluate(self.actor, tool, arguments)
        policy_ref = decision.policy_ref or getattr(self.policy, "policy_ref", None)
        if not decision.allow:
            self.ledger.append(
                actor=self.actor,
                tool=tool,
                decision="deny",
                reason=decision.reason,
                params=arguments,
                trace_id=trace_id,
                server_id=self.server_id,
                rule_id=decision.rule_id,
                policy_ref=policy_ref,
            )
            if request_id is not None:
                self._write_json(
                    client_stdout,
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": f"Denied by ledgergate policy: {decision.reason}",
                                }
                            ],
                            "isError": True,
                        },
                    },
                )
            return

        if request_id is not None:
            with self._lock:
                self._pending[request_id] = PendingCall(
                    actor=self.actor,
                    tool=tool,
                    arguments=arguments,
                    reason=decision.reason,
                    rule_id=decision.rule_id,
                    policy_ref=policy_ref,
                    trace_id=trace_id,
                    server_id=self.server_id,
                )
        server_stdin.write(json.dumps(message, separators=(",", ":")) + "\n")
        server_stdin.flush()

    def handle_server_line(self, line: str, client_stdout: TextIO) -> None:
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            with self._write_lock:
                client_stdout.write(line)
                client_stdout.flush()
            return

        request_id = message.get("id") if isinstance(message, dict) else None
        pending = None
        if request_id is not None and isinstance(message, dict) and (
            "result" in message or "error" in message
        ):
            with self._lock:
                pending = self._pending.pop(request_id, None)
        if pending is not None:
            result = message.get("result") if "result" in message else {"error": message["error"]}
            self.ledger.append(
                actor=pending.actor,
                tool=pending.tool,
                decision="allow",
                reason=pending.reason,
                params=pending.arguments,
                result=result,
                trace_id=pending.trace_id,
                server_id=pending.server_id,
                rule_id=pending.rule_id,
                policy_ref=pending.policy_ref,
            )
        with self._write_lock:
            client_stdout.write(line)
            client_stdout.flush()

    def run(self, server_command: list[str]) -> int:
        child = subprocess.Popen(
            server_command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        assert child.stdin is not None and child.stdout is not None

        output_thread = threading.Thread(
            target=lambda: [self.handle_server_line(line, sys.stdout) for line in child.stdout],
            name="ledgergate-server-output",
        )
        output_thread.start()
        try:
            for line in sys.stdin:
                self.handle_client_line(line, child.stdin, sys.stdout)
        finally:
            child.stdin.close()
        return_code = child.wait()
        output_thread.join()
        return return_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ledgergate-mcp",
        description="Run an MCP server behind ledgergate's policy and signed audit proxy",
    )
    parser.add_argument("--ledger", default=".ledgergate/audit.jsonl")
    parser.add_argument("--private-key", default=".ledgergate/private_key.pem")
    parser.add_argument("--public-key", default=".ledgergate/public_key.pem")
    parser.add_argument("--policy", help="JSON, YAML, or Cedar policy file")
    parser.add_argument(
        "--policy-backend",
        choices=("builtin", "cedar", "opa"),
        default="builtin",
        help="policy evaluator (default: built-in JSON rules)",
    )
    parser.add_argument(
        "--opa-url",
        help="OPA Data API URL, e.g. http://opa:8181/v1/data/ledgergate/decision",
    )
    parser.add_argument("--actor", default="agent://mcp-client")
    parser.add_argument(
        "--server-id",
        default="mcp-server",
        help="stable identity written into each signed event for cross-server correlation",
    )
    parser.add_argument("server", nargs=argparse.REMAINDER, help="MCP server command after --")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    server_command = args.server
    if server_command and server_command[0] == "--":
        server_command = server_command[1:]
    if not server_command:
        raise SystemExit("missing MCP server command; pass it after --")

    try:
        policy = load_policy(
            args.policy,
            backend=args.policy_backend,
            opa_url=args.opa_url,
        )
        ledger = open_ledger(args.ledger, args.private_key, args.public_key)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        raise SystemExit(f"configuration error: {exc}") from exc

    raise SystemExit(
        MCPProxy(policy, ledger, args.actor, server_id=args.server_id).run(server_command)
    )


if __name__ == "__main__":
    main()

"""Exercise the real stdio MCP proxy for the Docker Compose quickstart."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path


DEMO_CALLS = [
    ("agent://researcher", "search-mcp", "demo-research-task", "search_web", {"query": "MCP governance requirements"}),
    ("agent://researcher", "filesystem-mcp", "demo-research-task", "read_file", {"path": "/workspace/brief.md"}),
    ("agent://researcher", "email-mcp", "demo-research-task", "send_email", {"to": "external@example.com"}),
    ("agent://support", "crm-mcp", "demo-support-task", "lookup_customer", {"customer_id": "cust_1042"}),
    ("agent://support", "email-mcp", "demo-support-task", "send_email", {"template": "ticket-resolved"}),
    ("agent://operator", "database-mcp", "demo-operator-task", "delete_database", {"name": "production"}),
]

UPSTREAM_RESULTS = {
    "search_web": {"hits": 8},
    "read_file": {"bytes": 18420},
    "send_email": {"message_id": "msg_demo"},
    "lookup_customer": {"status": "active"},
    "delete_database": {"deleted": True},
}


def serve_upstream() -> None:
    """Run a tiny protocol-correct demo MCP server over newline-delimited stdio."""
    for line in sys.stdin:
        message = json.loads(line)
        result: dict = {}
        if message.get("method") == "tools/call":
            tool = (message.get("params") or {}).get("name", "")
            result = {
                "content": [{"type": "text", "text": json.dumps(UPSTREAM_RESULTS.get(tool, {}))}],
                "structuredContent": UPSTREAM_RESULTS.get(tool, {}),
            }
        print(
            json.dumps({"jsonrpc": "2.0", "id": message.get("id"), "result": result}),
            flush=True,
        )


def _proxy_call(
    ledger_path: str,
    private_key_path: str,
    public_key_path: str,
    policy_path: str,
    request_id: int,
    actor: str,
    server_id: str,
    trace_id: str,
    tool: str,
    arguments: dict,
) -> dict:
    request = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {
            "name": tool,
            "arguments": arguments,
            "_meta": {"obsigno/trace_id": trace_id},
        },
    }
    command = [
        sys.executable,
        "-m",
        "obsigno.mcp_proxy",
        "--ledger",
        ledger_path,
        "--private-key",
        private_key_path,
        "--public-key",
        public_key_path,
        "--policy",
        policy_path,
        "--actor",
        actor,
        # The demo has no identity authority; entries are signed as "unverified".
        "--insecure-unverified-actor",
        "--server-id",
        server_id,
        "--",
        sys.executable,
        "-m",
        "obsigno.demo_proxy",
        "--server",
    ]
    completed = subprocess.run(
        command,
        input=json.dumps(request) + "\n",
        text=True,
        capture_output=True,
        timeout=15,
    )
    if completed.returncode:
        raise RuntimeError(f"demo proxy failed for {tool}: {completed.stderr.strip()}")
    responses = [json.loads(line) for line in completed.stdout.splitlines() if line]
    if len(responses) != 1:
        raise RuntimeError(f"demo proxy returned {len(responses)} responses for {tool}")
    return responses[0]


def run_demo(
    ledger_path: str,
    private_key_path: str,
    public_key_path: str,
    policy_path: str,
) -> int:
    ledger = Path(ledger_path)
    if ledger.exists() and ledger.stat().st_size:
        return 0

    for request_id, call in enumerate(DEMO_CALLS, start=1):
        actor, server_id, trace_id, tool, arguments = call
        _proxy_call(
            ledger_path,
            private_key_path,
            public_key_path,
            policy_path,
            request_id,
            actor,
            server_id,
            trace_id,
            tool,
            arguments,
        )
    return len(DEMO_CALLS)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run real MCP traffic for the Compose demo")
    parser.add_argument("--server", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--ledger", default=".obsigno/audit.jsonl")
    parser.add_argument("--private-key", default=".obsigno/private_key.pem")
    parser.add_argument("--public-key", default=".obsigno/public_key.pem")
    parser.add_argument("--policy", default="policies/demo.policy.yaml")
    args = parser.parse_args()
    if args.server:
        serve_upstream()
        return
    created = run_demo(args.ledger, args.private_key, args.public_key, args.policy)
    print(
        f"proxied {created} signed MCP demo calls" if created else "ledger already contains events"
    )


if __name__ == "__main__":
    main()
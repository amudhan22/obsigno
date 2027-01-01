"""Run the real stdio proxy in a subprocess against a small fake MCP server."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from obsigno.crypto import generate_keypair, save_keypair
from obsigno.identity import issue_token

ACTOR = "agent://pytest"

# Answers tools/call for "add"; other tools exercise failure paths. Every line
# it receives is appended to $SEEN so tests can prove what reached the server.
FAKE_SERVER = r'''
import json
import os
import sys
import time

seen = os.environ.get("SEEN")
ledger = os.environ.get("LEDGER")
for line in sys.stdin:
    if seen:
        with open(seen, "a") as handle:
            handle.write(line)
    message = json.loads(line)
    if message.get("method") == "tools/call":
        name = message["params"]["name"]
        args = message["params"].get("arguments", {})
        if name == "crash":
            sys.exit(3)
        if name == "slow":
            time.sleep(args.get("seconds", 1))
        if name == "rpc_error":
            print(json.dumps({"jsonrpc": "2.0", "id": message["id"],
                              "error": {"code": -32000, "message": "boom"}}), flush=True)
            continue
        if name == "ledger_rows":
            with open(ledger) as handle:
                rows = [json.loads(row) for row in handle if row.strip()]
            text = json.dumps([[row["action"], row["decision"], row["tool"]] for row in rows])
            result = {"content": [{"type": "text", "text": text}]}
        elif name == "tool_error":
            result = {"content": [{"type": "text", "text": "failed"}], "isError": True}
        else:
            total = args.get("a", 0) + args.get("b", 0)
            result = {"content": [{"type": "text", "text": str(total)}]}
        if message["params"].get("_meta", {}).get("test/echo_meta"):
            result["structuredContent"] = {"meta_seen": message["params"]["_meta"]}
    else:
        result = {}
    if "id" in message:
        print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)
'''

ALLOW_ALL = [{"id": "allow-all", "effect": "allow", "tool": "*", "reason": "test policy"}]


def call(request_id, tool="add", arguments=None, **params):
    arguments = {"a": 2, "b": 3} if arguments is None else arguments
    message = {
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments, **params},
    }
    if request_id is not None:
        message["id"] = request_id
    return message


class Run:
    def __init__(self, completed, tmp_path):
        self.completed = completed
        self.returncode = completed.returncode
        self.stderr = completed.stderr
        self.responses = [json.loads(line) for line in completed.stdout.splitlines() if line]
        self.ledger_path = tmp_path / "audit.jsonl"
        self.public_key_path = tmp_path / "public.pem"
        self.seen_path = tmp_path / "seen.jsonl"

    @property
    def entries(self):
        if not self.ledger_path.exists():
            return []
        return [json.loads(line) for line in self.ledger_path.read_text().splitlines() if line]

    @property
    def seen(self):
        """Every message that reached the MCP server."""
        if not self.seen_path.exists():
            return []
        return [json.loads(line) for line in self.seen_path.read_text().splitlines() if line]

    def rows(self, *fields):
        return [tuple(entry[field] for field in fields) for entry in self.entries]


def make_identity(tmp_path: Path, actor=ACTOR, audience="mcp-server", ttl_seconds=600, now=None):
    """Create an identity authority and a token file. Returns proxy arguments."""
    private, public = tmp_path / "identity_private.pem", tmp_path / "identity_public.pem"
    if not private.exists():
        save_keypair(generate_keypair(), str(private), str(public))
    from obsigno.crypto import load_private_key

    token = tmp_path / "identity.token"
    token.write_text(
        issue_token(load_private_key(str(private)), actor, audience, ttl_seconds, now=now) + "\n"
    )
    return ["--identity-token", str(token), "--identity-key", str(public)]


def run_proxy(
    tmp_path: Path,
    messages=(),
    rules=None,
    proxy_args=None,
    policy_text=None,
    policy_suffix=".json",
    identity_args=None,
    raw_stdin=None,
    policy=True,
    timeout=20,
):
    server = tmp_path / "fake_server.py"
    server.write_text(FAKE_SERVER, encoding="utf-8")
    command = [
        sys.executable, "-m", "obsigno.mcp_proxy",
        "--ledger", str(tmp_path / "audit.jsonl"),
        "--private-key", str(tmp_path / "signing.pem"),
        "--public-key", str(tmp_path / "public.pem"),
    ]
    if policy:
        policy_path = tmp_path / f"policy{policy_suffix}"
        policy_path.write_text(
            policy_text or json.dumps({"rules": ALLOW_ALL if rules is None else rules}),
            encoding="utf-8",
        )
        command += ["--policy", str(policy_path)]
    command += make_identity(tmp_path) if identity_args is None else identity_args
    command += [*(proxy_args or []), "--", sys.executable, str(server)]
    env = os.environ.copy()
    src = str(Path(__file__).parents[1] / "src")
    env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
    env["SEEN"] = str(tmp_path / "seen.jsonl")
    env["LEDGER"] = str(tmp_path / "audit.jsonl")
    stdin = raw_stdin if raw_stdin is not None else "".join(json.dumps(m) + "\n" for m in messages)
    completed = subprocess.run(
        command, input=stdin, text=True, capture_output=True, env=env, timeout=timeout
    )
    return Run(completed, tmp_path)

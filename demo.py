"""End-to-end demo of obsigno.

Run:  python demo.py

It simulates an AI agent making a sequence of MCP tool calls through the
gateway, shows policy allowing/denying them, then proves the audit trail is
tamper-evident by editing one past entry and re-verifying.
"""

import json
from pathlib import Path

from src.obsigno import (
    AuditLedger, Gateway, PolicyDenied, PolicyEngine, Rule,
    generate_keypair, verify_entries,
)

WORK = Path("demo_out")
WORK.mkdir(exist_ok=True)
LEDGER = WORK / "audit.jsonl"
LEDGER.unlink(missing_ok=True)


# --- fake MCP tools the agent can call ------------------------------------
def read_file(path):        return f"contents of {path}"
def send_email(to, body):   return f"sent {len(body)} chars to {to}"
def delete_database(name):  return f"DROPPED {name}"


# --- policy ----------------------------------------------------------------
policy = PolicyEngine(rules=[
    Rule(id="block-destructive", effect="deny", tool="delete_database",
         reason="destructive DB operations are never allowed for agents"),
    Rule(id="email-size-cap", effect="deny", tool="send_email",
         where=lambda p: len(p.get("body", "")) > 500,
         reason="email body exceeds 500-char safety cap"),
    Rule(id="allow-reads", effect="allow", tool="read_file",
         reason="read-only file access is permitted"),
    Rule(id="allow-small-email", effect="allow", tool="send_email",
         reason="small emails permitted"),
])

key = generate_keypair()
ledger = AuditLedger(str(LEDGER), key)
gw = Gateway(policy, ledger, allow_unverified_actor=True)  # demo: no identity authority
agent = "agent://support-bot/session-42"

print("=== agent runs its tool calls through the gateway ===")
for tool, handler, params in [
    ("read_file", read_file, {"path": "/etc/config.yaml"}),
    ("send_email", send_email, {"to": "user@acme.com", "body": "Ticket resolved."}),
    ("delete_database", delete_database, {"name": "prod_customers"}),   # should be blocked
    ("read_file", read_file, {"path": "/var/log/app.log"}),
]:
    try:
        out = gw.call(agent, tool, handler, params)
        print(f"  ALLOW  {tool:16} -> {out}")
    except PolicyDenied as e:
        print(f"  DENY   {tool:16} -> {e.decision.reason}")

print("\n=== independent verification (auditor uses public key only) ===")
entries = ledger.read_all()
print(" ", verify_entries(entries, key.public_key()))
print(f"  ledger has {len(entries)} signed, chained entries at {LEDGER}")

print("\n=== now an attacker edits history to hide the blocked deletion ===")
rows = [json.loads(l) for l in LEDGER.read_text().splitlines() if l.strip()]
denied = next(i for i, row in enumerate(rows) if row["decision"] == "deny")
rows[denied]["decision"] = "allow"     # flip the denied delete to 'allow'
rows[denied]["reason"] = "approved by admin"
LEDGER.write_text("\n".join(json.dumps(r, separators=(",", ":")) for r in rows) + "\n")
print(f"  tampered: flipped seq {denied} from deny -> allow")

print("\n=== re-verify: tampering is caught, with the exact entry ===")
print(" ", verify_entries(ledger.read_all(), key.public_key()))

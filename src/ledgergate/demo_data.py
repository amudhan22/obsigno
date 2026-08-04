"""Seed a small, verifiable agent trace for the Compose quickstart."""

from __future__ import annotations

import argparse

from .ledger import AuditLedger


def seed_demo(ledger: AuditLedger) -> int:
    if ledger.read_all():
        return 0

    events = [
        (
            "agent://researcher",
            "search_web",
            "allow",
            "research tools allowed",
            {"query": "MCP governance requirements"},
            {"hits": 8},
            "demo-research-task",
            "search-mcp",
        ),
        (
            "agent://researcher",
            "read_file",
            "allow",
            "workspace reads allowed",
            {"path": "/workspace/brief.md"},
            {"bytes": 18420},
            "demo-research-task",
            "filesystem-mcp",
        ),
        (
            "agent://researcher",
            "send_email",
            "deny",
            "external email requires human approval",
            {"to": "external@example.com"},
            None,
            "demo-research-task",
            "email-mcp",
        ),
        (
            "agent://support",
            "lookup_customer",
            "allow",
            "support lookup permitted",
            {"customer_id": "cust_1042"},
            {"status": "active"},
            "demo-support-task",
            "crm-mcp",
        ),
        (
            "agent://support",
            "send_email",
            "allow",
            "approved support template",
            {"template": "ticket-resolved"},
            {"message_id": "msg_demo"},
            "demo-support-task",
            "email-mcp",
        ),
        (
            "agent://operator",
            "delete_database",
            "deny",
            "destructive database operations are blocked",
            {"name": "production"},
            None,
            "demo-operator-task",
            "database-mcp",
        ),
    ]
    for actor, tool, decision, reason, params, result, trace_id, server_id in events:
        rule_id = {
            ("search_web", "allow"): "allow-read-research",
            ("read_file", "allow"): "allow-read-research",
            ("send_email", "deny"): "require-email-approval",
            ("lookup_customer", "allow"): "allow-support-lookup",
            ("send_email", "allow"): "allow-approved-template",
            ("delete_database", "deny"): "block-destructive",
        }[(tool, decision)]
        ledger.append(
            actor,
            tool,
            decision,
            reason,
            params,
            result,
            trace_id=trace_id,
            server_id=server_id,
            rule_id=rule_id,
            policy_ref="demo-policy:v1",
        )
    return len(events)


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed the ledgergate dashboard demo")
    parser.add_argument("--ledger", default=".ledgergate/audit.jsonl")
    parser.add_argument("--private-key", default=".ledgergate/private_key.pem")
    parser.add_argument("--public-key", default=".ledgergate/public_key.pem")
    args = parser.parse_args()

    from .mcp_proxy import open_ledger

    ledger = open_ledger(args.ledger, args.private_key, args.public_key)
    created = seed_demo(ledger)
    print(f"seeded {created} signed demo events" if created else "ledger already contains events")


if __name__ == "__main__":
    main()

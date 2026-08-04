import json

from ledgergate import load_public_key, verify_entries
from ledgergate.demo_proxy import run_demo


def test_demo_generates_dashboard_events_through_real_mcp_proxy(tmp_path):
    policy = tmp_path / "demo-policy.json"
    policy.write_text(
        json.dumps(
            {
                "rules": [
                    {
                        "id": "block-destructive",
                        "effect": "deny",
                        "tool": "delete_database",
                        "reason": "destructive database operations are blocked",
                    },
                    {
                        "id": "require-email-approval",
                        "effect": "deny",
                        "actor": "agent://researcher",
                        "tool": "send_email",
                        "reason": "external email requires human approval",
                    },
                    {"id": "allow-demo", "effect": "allow", "tool": "*"},
                ]
            }
        ),
        encoding="utf-8",
    )
    ledger = tmp_path / "audit.jsonl"
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"

    created = run_demo(
        str(ledger),
        str(private_key),
        str(public_key),
        str(policy),
    )

    entries = [json.loads(line) for line in ledger.read_text(encoding="utf-8").splitlines()]
    assert created == 6
    assert len(entries) == 6
    assert {entry["server_id"] for entry in entries} == {
        "search-mcp",
        "filesystem-mcp",
        "email-mcp",
        "crm-mcp",
        "database-mcp",
    }
    research = [entry for entry in entries if entry["trace_id"] == "demo-research-task"]
    assert len(research) == 3
    assert {entry["decision"] for entry in entries} == {"allow", "deny"}
    assert verify_entries(entries, load_public_key(str(public_key))).ok

    assert run_demo(str(ledger), str(private_key), str(public_key), str(policy)) == 0
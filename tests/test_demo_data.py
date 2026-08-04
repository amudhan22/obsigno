from ledgergate import AuditLedger, generate_keypair, verify_entries
from ledgergate.demo_data import seed_demo


def test_demo_seed_creates_verifiable_cross_server_agent_trace(tmp_path):
    key = generate_keypair()
    ledger = AuditLedger(str(tmp_path / "audit.jsonl"), key)

    created = seed_demo(ledger)

    assert created >= 5
    entries = ledger.read_all()
    assert verify_entries(entries, key.public_key()).ok
    research_trace = [row for row in entries if row["trace_id"] == "demo-research-task"]
    assert {row["server_id"] for row in research_trace} == {
        "search-mcp",
        "filesystem-mcp",
        "email-mcp",
    }
    assert any(row["decision"] == "deny" for row in entries)
    assert all(row["policy_ref"] == "demo-policy:v1" for row in entries)
    assert all(row["rule_id"] for row in entries)

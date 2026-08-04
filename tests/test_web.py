from fastapi.testclient import TestClient

from ledgergate import AuditLedger, generate_keypair, save_keypair
from ledgergate.evidence import verify_evidence_bundle
from ledgergate.web import create_app


def build_audit_fixture(tmp_path):
    key = generate_keypair()
    ledger_path = tmp_path / "audit.jsonl"
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    save_keypair(key, str(private_path), str(public_path))
    ledger = AuditLedger(str(ledger_path), key)
    ledger.append(
        "agent://researcher",
        "search",
        "allow",
        "research tools allowed",
        {"q": "MCP audit"},
        {"hits": 3},
        trace_id="trace-1",
        server_id="search-mcp",
    )
    ledger.append(
        "agent://researcher",
        "read_file",
        "allow",
        "read-only",
        {"path": "/report.md"},
        {"bytes": 420},
        trace_id="trace-1",
        server_id="filesystem-mcp",
    )
    ledger.append(
        "agent://operator",
        "delete_database",
        "deny",
        "destructive operation blocked",
        {"name": "prod"},
        trace_id="trace-2",
        server_id="database-mcp",
    )
    return ledger_path, public_path


def test_api_reports_integrity_and_filters_correlated_trace(tmp_path):
    ledger_path, public_path = build_audit_fixture(tmp_path)
    client = TestClient(create_app(str(ledger_path), str(public_path)))

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json() == {
        "status": "ok",
        "entries": 3,
        "integrity": "verified",
        "checked": 3,
    }

    events = client.get("/api/events", params={"trace_id": "trace-1"})
    assert events.status_code == 200
    assert [event["server_id"] for event in events.json()["events"]] == [
        "filesystem-mcp",
        "search-mcp",
    ]
    assert all(event["trace_id"] == "trace-1" for event in events.json()["events"])


def test_api_exports_offline_verifiable_trace_evidence(tmp_path):
    ledger_path, public_path = build_audit_fixture(tmp_path)
    client = TestClient(create_app(str(ledger_path), str(public_path)))

    response = client.get("/api/traces/trace-1/evidence")

    assert response.status_code == 200
    bundle = response.json()
    assert bundle["trace_event_seqs"] == [0, 1]
    assert verify_evidence_bundle(bundle).ok
    assert client.get("/api/traces/missing/evidence").status_code == 404


def test_dashboard_is_served_as_product_ui(tmp_path):
    ledger_path, public_path = build_audit_fixture(tmp_path)
    client = TestClient(create_app(str(ledger_path), str(public_path)))

    response = client.get("/")

    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "Agent activity" in response.text
    assert "/api/events" in response.text
    assert "export evidence" in response.text
    assert "/evidence" in response.text
    assert "Verify chain" in response.text
    assert "/api/verify" in response.text

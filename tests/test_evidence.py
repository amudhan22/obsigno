import base64
import hashlib
import json

from ledgergate.crypto import generate_keypair, save_keypair
from ledgergate.evidence import build_evidence_bundle, build_parser, verify_evidence_bundle
from ledgergate.ledger import AuditLedger


def test_trace_evidence_bundle_is_portable_and_detects_policy_tampering(tmp_path):
    private = generate_keypair()
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    save_keypair(private, str(private_path), str(public_path))
    ledger_path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(str(ledger_path), private)

    ledger.append(
        actor="agent://qa",
        tool="read_file",
        decision="allow",
        trace_id="trace-a",
        server_id="filesystem",
        rule_id="allow-read",
        policy_ref="sha256:" + "a" * 64,
    )
    ledger.append(
        actor="agent://other",
        tool="search",
        decision="allow",
        trace_id="trace-b",
        server_id="search",
        rule_id="allow-search",
        policy_ref="sha256:" + "b" * 64,
    )
    ledger.append(
        actor="agent://qa",
        tool="send_email",
        decision="deny",
        trace_id="trace-a",
        server_id="email",
        rule_id="block-send",
        policy_ref="sha256:" + "a" * 64,
    )

    bundle = build_evidence_bundle(ledger.read_all(), public_path.read_text(), "trace-a")

    assert bundle["format"] == "ledgergate-evidence/v1"
    assert bundle["trace_id"] == "trace-a"
    assert bundle["trace_event_seqs"] == [0, 2]
    # A linear hash chain needs the complete prefix through the last trace event.
    assert [row["seq"] for row in bundle["chain"]] == [0, 1, 2]
    assert verify_evidence_bundle(bundle).ok
    strict = verify_evidence_bundle(bundle, require_policy_snapshots=True)
    assert not strict.ok
    assert strict.error == "required policy snapshot is missing"

    round_tripped = json.loads(json.dumps(bundle))
    round_tripped["chain"][2]["policy_ref"] = "sha256:" + "0" * 64
    assert not verify_evidence_bundle(round_tripped).ok


def test_bundle_embeds_and_verifies_exact_local_policy_snapshot(tmp_path):
    private = generate_keypair()
    public_path = tmp_path / "public.pem"
    save_keypair(private, str(tmp_path / "private.pem"), str(public_path))
    policy_path = tmp_path / "policy.cedar"
    policy_bytes = b'permit(principal, action == Action::"read_file", resource);\n'
    policy_path.write_bytes(policy_bytes)
    policy_ref = "sha256:" + hashlib.sha256(policy_bytes).hexdigest()

    ledger = AuditLedger(str(tmp_path / "audit.jsonl"), private)
    ledger.append(
        actor="agent://qa",
        tool="read_file",
        decision="allow",
        trace_id="trace-policy",
        server_id="filesystem",
        rule_id="allow-read",
        policy_ref=policy_ref,
    )

    bundle = build_evidence_bundle(
        ledger.read_all(),
        public_path.read_text(),
        "trace-policy",
        policy_files=[policy_path],
    )

    assert bundle["manifest"]["policy_refs"] == [policy_ref]
    assert bundle["manifest"]["policy_snapshots_complete"] is True
    assert bundle["policy_snapshots"] == [
        {
            "name": "policy.cedar",
            "policy_ref": policy_ref,
            "content_b64": base64.b64encode(policy_bytes).decode("ascii"),
        }
    ]
    assert verify_evidence_bundle(bundle, require_policy_snapshots=True).ok

    bundle["policy_snapshots"][0]["content_b64"] = base64.b64encode(b"forged").decode("ascii")
    result = verify_evidence_bundle(bundle, require_policy_snapshots=True)
    assert not result.ok
    assert "policy snapshot digest mismatch" in result.error


def test_evidence_cli_accepts_policy_snapshots_and_strict_verification():
    export = build_parser().parse_args(
        [
            "export",
            "--ledger",
            "audit.jsonl",
            "--public-key",
            "public.pem",
            "--trace-id",
            "trace-a",
            "--output",
            "trace.lgeb.json",
            "--policy-file",
            "policy.cedar",
            "--policy-file",
            "policy.json",
        ]
    )
    assert export.policy_files == ["policy.cedar", "policy.json"]

    verify = build_parser().parse_args(
        ["verify", "trace.lgeb.json", "--require-policy-snapshots"]
    )
    assert verify.require_policy_snapshots is True

"""Portable, offline-verifiable evidence bundles for one governed trace."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .verify import VerifyResult, verify_entries

FORMAT = "ledgergate-evidence/v1"


def _load_bundle_key(public_key_pem: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("evidence bundle key is not Ed25519")
    return key


def public_key_fingerprint(public_key_pem: str) -> str:
    key = _load_bundle_key(public_key_pem)
    der = key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return "sha256:" + hashlib.sha256(der).hexdigest()


def build_evidence_bundle(
    entries: list[dict],
    public_key_pem: str,
    trace_id: str,
    policy_files: list[Path] | None = None,
) -> dict:
    """Build a trace bundle with the full hash-chain prefix needed for verification."""
    trace_rows = [row for row in entries if row.get("trace_id") == trace_id]
    if not trace_rows:
        raise ValueError(f"trace not found: {trace_id}")
    last_seq = max(int(row["seq"]) for row in trace_rows)
    chain = [row for row in entries if int(row.get("seq", -1)) <= last_seq]
    policy_refs = sorted({row["policy_ref"] for row in trace_rows if row.get("policy_ref")})
    snapshots = []
    for policy_path in policy_files or []:
        path = Path(policy_path)
        content = path.read_bytes()
        policy_ref = "sha256:" + hashlib.sha256(content).hexdigest()
        if policy_ref in policy_refs:
            snapshots.append(
                {
                    "name": path.name,
                    "policy_ref": policy_ref,
                    "content_b64": base64.b64encode(content).decode("ascii"),
                }
            )
    captured_refs = {snapshot["policy_ref"] for snapshot in snapshots}
    sha_refs = {ref for ref in policy_refs if ref.startswith("sha256:")}
    manifest = {
        "trace_id": trace_id,
        "trace_event_seqs": [int(row["seq"]) for row in trace_rows],
        "server_ids": sorted({row["server_id"] for row in trace_rows if row.get("server_id")}),
        "policy_refs": policy_refs,
        "policy_snapshots_complete": sha_refs <= captured_refs,
        "chain_entry_count": len(chain),
        "terminal_hash": chain[-1]["entry_hash"],
    }
    return {
        "format": FORMAT,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "trace_id": trace_id,
        "trace_event_seqs": [int(row["seq"]) for row in trace_rows],
        "public_key_pem": public_key_pem,
        "public_key_fingerprint": public_key_fingerprint(public_key_pem),
        "chain": chain,
        "manifest": manifest,
        "policy_snapshots": snapshots,
    }


def verify_evidence_bundle(
    bundle: dict,
    expected_key_fingerprint: str | None = None,
    require_policy_snapshots: bool = False,
) -> VerifyResult:
    """Verify bundle structure, key identity, complete chain prefix, and trace selection."""
    if bundle.get("format") != FORMAT:
        return VerifyResult(False, 0, "unsupported evidence bundle format", None)
    try:
        fingerprint = public_key_fingerprint(bundle["public_key_pem"])
    except (KeyError, TypeError, ValueError) as exc:
        return VerifyResult(False, 0, f"invalid evidence public key: {exc}", None)
    if fingerprint != bundle.get("public_key_fingerprint"):
        return VerifyResult(False, 0, "public key fingerprint mismatch", None)
    if expected_key_fingerprint and fingerprint != expected_key_fingerprint:
        return VerifyResult(False, 0, "public key does not match expected fingerprint", None)

    chain = bundle.get("chain")
    if not isinstance(chain, list):
        return VerifyResult(False, 0, "bundle chain must be a list", None)
    result = verify_entries(chain, _load_bundle_key(bundle["public_key_pem"]))
    if not result.ok:
        return result

    trace_id = bundle.get("trace_id")
    trace_rows = [row for row in chain if row.get("trace_id") == trace_id]
    actual_seqs = [row.get("seq") for row in trace_rows]
    if actual_seqs != bundle.get("trace_event_seqs") or not actual_seqs:
        return VerifyResult(False, result.checked, "trace selection mismatch", None)

    policy_refs = sorted({row["policy_ref"] for row in trace_rows if row.get("policy_ref")})
    captured_refs: set[str] = set()
    for snapshot in bundle.get("policy_snapshots", []):
        try:
            content = base64.b64decode(snapshot["content_b64"], validate=True)
            actual_ref = "sha256:" + hashlib.sha256(content).hexdigest()
            declared_ref = snapshot["policy_ref"]
        except (KeyError, TypeError, ValueError) as exc:
            return VerifyResult(False, result.checked, f"invalid policy snapshot: {exc}", None)
        if actual_ref != declared_ref:
            return VerifyResult(False, result.checked, "policy snapshot digest mismatch", None)
        if declared_ref not in policy_refs:
            return VerifyResult(False, result.checked, "policy snapshot is not used by trace", None)
        captured_refs.add(declared_ref)

    sha_refs = {ref for ref in policy_refs if ref.startswith("sha256:")}
    snapshots_complete = sha_refs <= captured_refs
    manifest = bundle.get("manifest")
    if manifest is not None:
        expected_manifest = {
            "trace_id": trace_id,
            "trace_event_seqs": actual_seqs,
            "server_ids": sorted({row["server_id"] for row in trace_rows if row.get("server_id")}),
            "policy_refs": policy_refs,
            "policy_snapshots_complete": snapshots_complete,
            "chain_entry_count": len(chain),
            "terminal_hash": chain[-1]["entry_hash"],
        }
        if manifest != expected_manifest:
            return VerifyResult(False, result.checked, "evidence manifest mismatch", None)
    if require_policy_snapshots and not snapshots_complete:
        return VerifyResult(False, result.checked, "required policy snapshot is missing", None)
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Export or independently verify a Ledgergate trace evidence bundle"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    export = sub.add_parser("export", help="export one trace with its verifiable chain prefix")
    export.add_argument("--ledger", required=True)
    export.add_argument("--public-key", required=True)
    export.add_argument("--trace-id", required=True)
    export.add_argument("--output", required=True)
    export.add_argument(
        "--policy-file",
        dest="policy_files",
        action="append",
        default=[],
        help="embed an exact local policy snapshot when its SHA-256 matches the trace",
    )

    verify = sub.add_parser("verify", help="verify an evidence bundle offline")
    verify.add_argument("bundle")
    verify.add_argument("--expected-key-fingerprint")
    verify.add_argument("--require-policy-snapshots", action="store_true")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    if args.command == "export":
        with Path(args.ledger).open(encoding="utf-8") as handle:
            entries = [json.loads(line) for line in handle if line.strip()]
        bundle = build_evidence_bundle(
            entries,
            Path(args.public_key).read_text(encoding="utf-8"),
            args.trace_id,
            policy_files=[Path(path) for path in args.policy_files],
        )
        Path(args.output).write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
        print(
            f"Exported trace {args.trace_id}: {len(bundle['trace_event_seqs'])} trace events, "
            f"{len(bundle['chain'])} chain entries\n"
            f"Key fingerprint: {bundle['public_key_fingerprint']}"
        )
        return

    bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
    result = verify_evidence_bundle(
        bundle,
        args.expected_key_fingerprint,
        require_policy_snapshots=args.require_policy_snapshots,
    )
    print(f"Key fingerprint: {bundle.get('public_key_fingerprint', 'missing')}")
    print(result)
    sys.exit(0 if result.ok else 1)


if __name__ == "__main__":
    main()

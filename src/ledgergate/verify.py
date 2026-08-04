"""Independent verifier for an audit ledger.

Given a ledger file and the public key, it re-derives every hash, checks the
chain linkage, and verifies every signature. It needs ONLY the public key, so
an auditor or regulator can verify integrity without any ability to write --
that separation (sign with private, verify with public) is what makes the
evidence trustworthy to a third party.
"""

from __future__ import annotations

import argparse
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .crypto import GENESIS_HASH, hash_record, load_public_key
from .ledger import AuditLedger, core_of


class VerifyResult:
    def __init__(self, ok: bool, checked: int, error: str = "", bad_seq=None):
        self.ok = ok
        self.checked = checked
        self.error = error
        self.bad_seq = bad_seq

    def __str__(self) -> str:
        if self.ok:
            return f"OK  {self.checked} entries verified, chain + signatures intact"
        return f"FAIL at seq {self.bad_seq}: {self.error} ({self.checked} entries checked)"


def verify_entries(entries: list[dict], public_key: Ed25519PublicKey) -> VerifyResult:
    prev_hash = GENESIS_HASH
    for i, entry in enumerate(entries):
        seq = entry.get("seq")

        # 1. sequence is contiguous
        if seq != i:
            return VerifyResult(False, i, f"expected seq {i}, found {seq}", seq)

        # 2. chain linkage
        if entry.get("prev_hash") != prev_hash:
            return VerifyResult(False, i, "prev_hash does not match previous entry", seq)

        # 3. content hash matches (detects any edited field)
        recomputed = hash_record(core_of(entry))
        if recomputed != entry.get("entry_hash"):
            return VerifyResult(False, i, "entry_hash mismatch: content was altered", seq)

        # 4. signature is valid over the hash
        try:
            public_key.verify(bytes.fromhex(entry["sig"]), bytes.fromhex(entry["entry_hash"]))
        except (InvalidSignature, ValueError, KeyError):
            return VerifyResult(False, i, "invalid signature", seq)

        prev_hash = entry["entry_hash"]

    return VerifyResult(True, len(entries))


def verify_file(ledger_path: str, public_key_path: str) -> VerifyResult:
    pub = load_public_key(public_key_path)
    entries = AuditLedger.__new__(AuditLedger)  # read without a signing key
    entries.path = __import__("pathlib").Path(ledger_path)
    return verify_entries(entries.read_all(), pub)


def _cli() -> None:
    p = argparse.ArgumentParser(description="Verify a ledgergate audit ledger")
    p.add_argument("ledger", help="path to ledger .jsonl")
    p.add_argument("pubkey", help="path to public key .pem")
    args = p.parse_args()
    result = verify_file(args.ledger, args.pubkey)
    print(result)
    sys.exit(0 if result.ok else 1)


if __name__ == "__main__":
    _cli()

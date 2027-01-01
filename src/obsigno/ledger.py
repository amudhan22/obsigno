"""Tamper-evident append-only audit ledger.

Each entry is chained to the previous one (prev_hash) and signed. Any edit,
deletion, or reordering of a past entry breaks either the hash chain or a
signature, and the verifier will point to the exact entry where it happened.

Storage is plain JSONL so it is grep-able, diff-able, and shippable to any
SIEM. In production you would place this file on WORM / object-lock storage;
the crypto makes edits *detectable*, WORM makes them *impossible*.
"""

from __future__ import annotations

import json
import os
import threading
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import portalocker

from .crypto import GENESIS_HASH, canonical_bytes, hash_record, sha256_hex

# Fields that make up the signed "core" of an entry, in a fixed set.
_CORE_FIELDS_V1 = (
    "seq",
    "ts",
    "actor",
    "action",
    "tool",
    "params_hash",
    "decision",
    "reason",
    "result_hash",
    "prev_hash",
)

_CORE_FIELDS_V2 = (
    "seq",
    "ts",
    "actor",
    "action",
    "tool",
    "trace_id",
    "server_id",
    "params_hash",
    "decision",
    "reason",
    "result_hash",
    "prev_hash",
)

_CORE_FIELDS_V3 = (
    "seq",
    "ts",
    "actor",
    "action",
    "tool",
    "trace_id",
    "server_id",
    "rule_id",
    "params_hash",
    "decision",
    "reason",
    "result_hash",
    "prev_hash",
)

_CORE_FIELDS_V4 = (
    "seq",
    "ts",
    "actor",
    "action",
    "tool",
    "trace_id",
    "server_id",
    "rule_id",
    "policy_ref",
    "params_hash",
    "decision",
    "reason",
    "result_hash",
    "prev_hash",
)

# v5 adds the fields that tie a decision to its outcome and to a verified caller.
_CORE_FIELDS = (
    "seq",
    "ts",
    "actor",
    "identity_ref",
    "action",
    "tool",
    "call_id",
    "trace_id",
    "server_id",
    "rule_id",
    "policy_ref",
    "params_hash",
    "decision",
    "outcome",
    "reason",
    "result_hash",
    "prev_hash",
)

# ``action`` values written by the proxy and the gateway.
ACTION_CALL = "tool_call"  # the decision, written before anything runs
ACTION_RESULT = "tool_result"  # what happened to an allowed call
ACTION_REJECTED = "rejected_message"  # a message refused before policy

# ``outcome`` values on ACTION_RESULT entries.
OUTCOME_SUCCESS = "success"
OUTCOME_ERROR = "error"
OUTCOME_TIMEOUT = "timeout"
OUTCOME_SERVER_EXIT = "server_exit"


_PATH_LOCKS: dict[str, threading.Lock] = {}
_PATH_LOCKS_GUARD = threading.Lock()


def _process_lock_for(path: Path) -> threading.Lock:
    key = str(path.resolve())
    with _PATH_LOCKS_GUARD:
        return _PATH_LOCKS.setdefault(key, threading.Lock())


class AuditLedger:
    def __init__(self, path: str, signing_key: Ed25519PrivateKey):
        self.path = Path(path)
        self._key = signing_key
        self._append_lock = threading.Lock()
        self._path_lock = _process_lock_for(self.path)
        self._lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)

    # -- internal ----------------------------------------------------------
    def _tail(self) -> Optional[dict]:
        last = None
        if self.path.stat().st_size:
            with self.path.open() as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        last = json.loads(line)
        return last

    # -- public API --------------------------------------------------------
    def append(
        self,
        actor: str,
        tool: str,
        decision: str,
        reason: str = "",
        params: Optional[dict] = None,
        result: Optional[object] = None,
        action: str = "tool_call",
        trace_id: Optional[str] = None,
        server_id: Optional[str] = None,
        rule_id: Optional[str] = None,
        policy_ref: Optional[str] = None,
        call_id: Optional[str] = None,
        outcome: Optional[str] = None,
        identity_ref: Optional[str] = None,
    ) -> dict:
        """Append one signed entry and return it once it is on disk.

        The entry is flushed and fsynced before this returns, so a caller may
        treat the return as "durably recorded". Any failure raises.
        """
        with self._append_lock, self._path_lock:
            with portalocker.Lock(str(self._lock_path), mode="a", timeout=10):
                return self._append_unlocked(
                    actor,
                    tool,
                    decision,
                    reason,
                    params,
                    result,
                    action,
                    trace_id,
                    server_id,
                    rule_id,
                    policy_ref,
                    call_id,
                    outcome,
                    identity_ref,
                )

    def _append_unlocked(
        self,
        actor: str,
        tool: str,
        decision: str,
        reason: str = "",
        params: Optional[dict] = None,
        result: Optional[object] = None,
        action: str = "tool_call",
        trace_id: Optional[str] = None,
        server_id: Optional[str] = None,
        rule_id: Optional[str] = None,
        policy_ref: Optional[str] = None,
        call_id: Optional[str] = None,
        outcome: Optional[str] = None,
        identity_ref: Optional[str] = None,
    ) -> dict:
        """Build and write an entry while ``_append_lock`` is held.

        params/result are hashed rather than stored verbatim so the ledger can
        prove *what happened* without leaking payloads (PII, secrets, prompts).
        Flip to storing them inline if your compliance regime requires content.
        """
        tail = self._tail()
        seq = (tail["seq"] + 1) if tail else 0
        prev_hash = tail["entry_hash"] if tail else GENESIS_HASH

        params_hash = sha256_hex(canonical_bytes(params or {}))
        result_hash = (
            sha256_hex(canonical_bytes({"r": result})) if result is not None else None
        )

        core = {
            "seq": seq,
            "ts": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "identity_ref": identity_ref,
            "action": action,
            "tool": tool,
            "call_id": call_id,
            "trace_id": trace_id,
            "server_id": server_id,
            "rule_id": rule_id,
            "policy_ref": policy_ref,
            "params_hash": params_hash,
            "decision": decision,
            "outcome": outcome,
            "reason": reason,
            "result_hash": result_hash,
            "prev_hash": prev_hash,
        }
        entry_hash = hash_record(core)
        signature = self._key.sign(bytes.fromhex(entry_hash)).hex()

        entry = {**core, "entry_hash": entry_hash, "sig": signature}
        with self.path.open("a") as fh:
            fh.write(json.dumps(entry, separators=(",", ":")) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return entry

    def signing_public_key(self):
        """The public half of the key this ledger signs with."""
        return self._key.public_key()

    def read_all(self) -> list[dict]:
        if not self.path.stat().st_size:
            return []
        with self.path.open() as fh:
            return [json.loads(l) for l in fh if l.strip()]


def core_of(entry: dict) -> dict:
    """Extract the signed core, retaining compatibility with earlier entries."""
    if "call_id" in entry:
        fields = _CORE_FIELDS
    elif "policy_ref" in entry:
        fields = _CORE_FIELDS_V4
    elif "rule_id" in entry:
        fields = _CORE_FIELDS_V3
    elif "trace_id" in entry or "server_id" in entry:
        fields = _CORE_FIELDS_V2
    else:
        fields = _CORE_FIELDS_V1
    return {k: entry.get(k) for k in fields}

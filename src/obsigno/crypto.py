"""Deterministic hashing and Ed25519 key handling.

The whole tamper-evidence guarantee rests on two things:
  1. A canonical (byte-for-byte reproducible) serialization of each record, so
     anyone can recompute the hash and get the same answer.
  2. Ed25519 signatures over those hashes, so an attacker who rewrites history
     cannot forge a valid signature without the private key.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

GENESIS_HASH = "0" * 64


def canonical_bytes(obj: dict) -> bytes:
    """Serialize a dict to canonical JSON bytes (sorted keys, no whitespace)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_record(core: dict) -> str:
    """Hash the *core* of a ledger entry (everything except sig + entry_hash)."""
    return sha256_hex(canonical_bytes(core))


# --- key management -------------------------------------------------------

def generate_keypair() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def write_secret(path: str, data: bytes) -> None:
    """Write a secret so that it is never readable by other users, even briefly."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)  # Also tightens a file that already existed.
        with os.fdopen(fd, "wb", closefd=False) as handle:
            handle.write(data)
    finally:
        os.close(fd)


def save_keypair(private_key: Ed25519PrivateKey, priv_path: str, pub_path: str) -> None:
    write_secret(
        priv_path,
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    Path(pub_path).write_bytes(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def load_private_key(path: str) -> Ed25519PrivateKey:
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def load_public_key(path: str) -> Ed25519PublicKey:
    return serialization.load_pem_public_key(Path(path).read_bytes())

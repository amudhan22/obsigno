"""Signed identity tokens, so an actor name is verified instead of claimed.

An identity authority holds an Ed25519 private key and issues a short-lived
token that names one actor for one audience (a proxy's ``--server-id``). The
proxy holds only the authority's public key. It takes the actor from a token
it has verified, never from a command-line value, and checks the token again
on every call, so an expired identity stops working mid-session.

This is a bearer token: whoever can read the token file can act as that actor
until it expires. Keep it readable only by the agent it names, keep lifetimes
short, and keep the authority's private key away from agents and from the
proxy. The identity key must not be the ledger signing key.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .crypto import generate_keypair, load_private_key, load_public_key, save_keypair

TOKEN_PREFIX = "obsigno-id-v1"
UNVERIFIED = "unverified"  # identity_ref written when no token was checked
MAX_CLOCK_SKEW_SECONDS = 60
_PAYLOAD_KEYS = {"actor", "aud", "iat", "exp", "jti"}


class IdentityError(Exception):
    """The token is missing, malformed, forged, expired or for someone else."""


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    if not text or any(ch not in _B64_ALPHABET for ch in text):
        raise IdentityError("identity token is malformed")
    try:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError as exc:
        raise IdentityError("identity token is malformed") from exc
    if _b64(data) != text:  # One token, one spelling, so identity_ref is stable.
        raise IdentityError("identity token is malformed")
    return data


_B64_ALPHABET = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)


def _signed_bytes(payload_b64: str) -> bytes:
    return f"{TOKEN_PREFIX}.{payload_b64}".encode("ascii")


def _require_name(label: str, value: object) -> None:
    if not isinstance(value, str) or not value.strip() or not value.isprintable():
        raise IdentityError(f"identity {label} must be non-empty printable text")


def issue_token(
    private_key: Ed25519PrivateKey,
    actor: str,
    audience: str,
    ttl_seconds: int,
    now: float | None = None,
) -> str:
    """Sign a token that lets ``actor`` use the proxy whose server id is ``audience``."""
    _require_name("actor", actor)
    _require_name("audience", audience)
    if type(ttl_seconds) is not int or ttl_seconds < 1:
        raise IdentityError("identity lifetime must be a positive number of seconds")
    issued = int(time.time() if now is None else now)
    payload = {
        "actor": actor,
        "aud": audience,
        "iat": issued,
        "exp": issued + ttl_seconds,
        "jti": uuid.uuid4().hex,
    }
    payload_b64 = _b64(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
    signature = private_key.sign(_signed_bytes(payload_b64))
    return f"{TOKEN_PREFIX}.{payload_b64}.{_b64(signature)}"


@dataclass(frozen=True)
class VerifiedIdentity:
    """An actor name taken from a token whose signature and audience were checked."""

    actor: str
    audience: str
    issued_at: int
    expires_at: int
    token_id: str
    identity_ref: str  # sha256 of the token, signed into every ledger entry

    def check(self, now: float | None = None) -> None:
        """Raise IdentityError once the token has expired."""
        if (time.time() if now is None else now) >= self.expires_at:
            raise IdentityError("identity token has expired")


class IdentityVerifier:
    def __init__(self, public_key: Ed25519PublicKey):
        if not isinstance(public_key, Ed25519PublicKey):
            raise IdentityError("identity key must be an Ed25519 public key")
        self._public_key = public_key

    @classmethod
    def from_file(cls, public_key_path: str) -> IdentityVerifier:
        return cls(load_public_key(public_key_path))

    def verify(self, token: object, audience: str, now: float | None = None) -> VerifiedIdentity:
        """Check signature, shape, audience and validity period. Raise IdentityError otherwise."""
        if not isinstance(token, str):
            raise IdentityError("identity token is missing")
        parts = token.strip().split(".")
        if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
            raise IdentityError("identity token is malformed")
        payload_bytes, signature = _unb64(parts[1]), _unb64(parts[2])
        try:
            self._public_key.verify(signature, _signed_bytes(parts[1]))
        except InvalidSignature as exc:
            raise IdentityError("identity token signature is not valid") from exc
        try:
            payload = json.loads(payload_bytes)
        except ValueError as exc:
            raise IdentityError("identity token is malformed") from exc
        if not isinstance(payload, dict) or set(payload) != _PAYLOAD_KEYS:
            raise IdentityError("identity token is malformed")
        _require_name("actor", payload["actor"])
        _require_name("audience", payload["aud"])
        _require_name("token id", payload["jti"])
        issued, expires = payload["iat"], payload["exp"]
        if type(issued) is not int or type(expires) is not int or expires <= issued:
            raise IdentityError("identity token is malformed")
        if payload["aud"] != audience:
            raise IdentityError("identity token is for a different audience")
        current = time.time() if now is None else now
        if issued > current + MAX_CLOCK_SKEW_SECONDS:
            raise IdentityError("identity token is not valid yet")
        identity = VerifiedIdentity(
            actor=payload["actor"],
            audience=payload["aud"],
            issued_at=issued,
            expires_at=expires,
            token_id=payload["jti"],
            identity_ref="sha256:" + hashlib.sha256(token.strip().encode("ascii")).hexdigest(),
        )
        identity.check(current)
        return identity


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="obsigno-identity",
        description="Create an identity authority key pair, or issue a signed actor token",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="create the identity authority's key pair")
    keygen.add_argument("--private-key", required=True)
    keygen.add_argument("--public-key", required=True)

    issue = sub.add_parser("issue", help="issue a token for one actor and one proxy")
    issue.add_argument("--private-key", required=True, help="identity authority private key")
    issue.add_argument("--actor", required=True)
    issue.add_argument("--audience", required=True, help="the proxy's --server-id")
    issue.add_argument("--ttl-seconds", type=int, default=3600)
    issue.add_argument("--output", required=True, help="token file to write")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    if args.command == "keygen":
        private_path, public_path = Path(args.private_key), Path(args.public_key)
        if private_path.exists() or public_path.exists():
            raise SystemExit("refusing to overwrite an existing key file")
        private_path.parent.mkdir(parents=True, exist_ok=True)
        public_path.parent.mkdir(parents=True, exist_ok=True)
        save_keypair(generate_keypair(), str(private_path), str(public_path))
        private_path.chmod(0o600)
        print(f"wrote identity key pair: {private_path} (keep secret), {public_path}")
        return
    try:
        token = issue_token(
            load_private_key(args.private_key), args.actor, args.audience, args.ttl_seconds
        )
    except (IdentityError, OSError, ValueError) as exc:
        raise SystemExit(f"could not issue identity token: {exc}") from exc
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(token + "\n", encoding="ascii")
    output.chmod(0o600)
    print(f"wrote identity token for {args.actor} (audience {args.audience}): {output}")


if __name__ == "__main__":
    main()

"""obsigno -- tamper-evident audit + policy gate for AI agent tool calls."""

from .crypto import generate_keypair, save_keypair, load_private_key, load_public_key
from .ledger import AuditLedger
from .policy import PolicyEngine, Rule, Decision
from .gateway import Gateway, PolicyDenied
from .identity import IdentityError, IdentityVerifier, VerifiedIdentity, issue_token
from .verify import verify_entries, verify_file, VerifyResult

__all__ = [
    "generate_keypair", "save_keypair", "load_private_key", "load_public_key",
    "AuditLedger", "PolicyEngine", "Rule", "Decision",
    "Gateway", "PolicyDenied",
    "IdentityError", "IdentityVerifier", "VerifiedIdentity", "issue_token",
    "verify_entries", "verify_file", "VerifyResult",
]
__version__ = "0.3.0"

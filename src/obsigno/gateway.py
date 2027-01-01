"""The gateway ties policy + ledger together around every tool call.

Flow for each call:
  1. If an identity verifier is configured, verify the caller's token. The
     actor name is taken from the token.
  2. Ask the PolicyEngine for a Decision.
  3. Write the decision to the tamper-evident ledger before anything runs
     (denies are logged too -- an attempted-but-blocked action is exactly what
     auditors want to see). If that write fails, the tool does not run.
  4. If denied, raise PolicyDenied and never touch the tool.
  5. If allowed, execute the tool handler, then write a second entry with the
     outcome: the result hash on success, or the error if the handler raised.
     If the outcome cannot be written, no result is returned.

An allowed call with no outcome entry therefore means the process stopped
while the tool was running.

This is a choke point for tool calls routed through it. Calls made through a
different process or network path remain outside this gateway's boundary. It
runs in the caller's process and cannot stop a handler that hangs.
"""

from __future__ import annotations

import json
import uuid
from typing import Callable, Optional

from .identity import UNVERIFIED, IdentityError, IdentityVerifier
from .ledger import (
    ACTION_CALL,
    ACTION_RESULT,
    OUTCOME_ERROR,
    OUTCOME_SUCCESS,
    AuditLedger,
)
from .policy import Decision, PolicyEngine


class PolicyDenied(Exception):
    def __init__(self, decision: Decision):
        self.decision = decision
        super().__init__(f"denied: {decision.reason}")


class Gateway:
    def __init__(
        self,
        policy: PolicyEngine,
        ledger: AuditLedger,
        identity: Optional[IdentityVerifier] = None,
        audience: str = "obsigno-gateway",
        allow_unverified_actor: bool = False,
    ):
        if identity is None and not allow_unverified_actor:
            raise ValueError(
                "a Gateway needs identity=IdentityVerifier(...), or "
                "allow_unverified_actor=True to accept actor names without proof"
            )
        self.policy = policy
        self.ledger = ledger
        self.identity = identity
        self.audience = audience

    def call(
        self,
        actor: str,
        tool: str,
        handler: Callable[..., object],
        params: Optional[dict] = None,
        *,
        identity_token: Optional[str] = None,
    ) -> object:
        params = params or {}
        call_id = uuid.uuid4().hex
        identity_ref = UNVERIFIED
        record = {"actor": actor, "tool": tool, "params": params, "call_id": call_id}

        def deny(decision: Decision) -> PolicyDenied:
            self.ledger.append(
                decision="deny", reason=decision.reason, action=ACTION_CALL,
                rule_id=decision.rule_id, policy_ref=decision.policy_ref,
                identity_ref=identity_ref, **record,
            )
            return PolicyDenied(decision)

        if self.identity is not None:
            try:
                verified = self.identity.verify(identity_token, self.audience)
                if verified.actor != actor:
                    raise IdentityError("identity token names a different actor")
            except IdentityError as exc:
                raise deny(Decision(False, f"identity not verified: {exc}", "identity-error"))
            identity_ref = verified.identity_ref

        try:
            decision = self.policy.evaluate(actor, tool, params)
        except Exception as exc:  # A policy that cannot answer is a denial.
            raise deny(
                Decision(False, f"policy evaluation failed closed: {type(exc).__name__}", "policy-error")
            ) from exc
        if decision.allow is not True:
            raise deny(decision)

        common = {
            "decision": "allow", "rule_id": decision.rule_id,
            "policy_ref": decision.policy_ref, "identity_ref": identity_ref, **record,
        }
        # Durable record first. If this raises, the handler never runs.
        self.ledger.append(reason=decision.reason, action=ACTION_CALL, **common)
        try:
            result = handler(**params)
        except BaseException as exc:
            self.ledger.append(
                reason=f"handler raised {type(exc).__name__}",
                action=ACTION_RESULT, outcome=OUTCOME_ERROR, **common,
            )
            raise
        self.ledger.append(
            reason="completed", action=ACTION_RESULT, outcome=OUTCOME_SUCCESS,
            result=_hashable(result), **common,
        )
        return result


def _hashable(result: object) -> object:
    """The result if the ledger can hash it as JSON, otherwise its repr."""
    try:
        json.dumps(result, sort_keys=True)
    except (TypeError, ValueError, RecursionError):
        return {"repr": repr(result)}
    return result

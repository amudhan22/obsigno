"""The gateway ties policy + ledger together around every tool call.

Flow for each call:
  1. Ask the PolicyEngine for a Decision.
  2. Write the decision to the tamper-evident ledger (denies are logged too --
     an attempted-but-blocked action is exactly what auditors want to see).
  3. If allowed, execute the tool handler, then log the result hash.
  4. If denied, raise PolicyDenied and never touch the tool.

This is a choke point for tool calls routed through it. Calls made through a
different process or network path remain outside this gateway's boundary.
"""

from __future__ import annotations

from typing import Callable, Optional

from .ledger import AuditLedger
from .policy import Decision, PolicyEngine


class PolicyDenied(Exception):
    def __init__(self, decision: Decision):
        self.decision = decision
        super().__init__(f"denied: {decision.reason}")


class Gateway:
    def __init__(self, policy: PolicyEngine, ledger: AuditLedger):
        self.policy = policy
        self.ledger = ledger

    def call(
        self,
        actor: str,
        tool: str,
        handler: Callable[..., object],
        params: Optional[dict] = None,
    ) -> object:
        params = params or {}
        decision = self.policy.evaluate(actor, tool, params)

        if not decision.allow:
            self.ledger.append(
                actor=actor, tool=tool, decision="deny",
                reason=decision.reason, params=params,
                rule_id=decision.rule_id, policy_ref=decision.policy_ref,
            )
            raise PolicyDenied(decision)

        result = handler(**params)
        self.ledger.append(
            actor=actor, tool=tool, decision="allow",
            reason=decision.reason, params=params, result=result,
            rule_id=decision.rule_id, policy_ref=decision.policy_ref,
        )
        return result

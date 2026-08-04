"""A small, readable policy engine for tool calls.

This is intentionally simple but shaped like the real thing (Cedar / OPA):
default-deny, ordered rules, each rule can match on actor, tool, and a
predicate over params, and every decision carries a human-readable reason.

For a real deployment you would swap this for Cedar or OPA/Rego and keep the
Decision interface. Keeping the interface stable is the point.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional


@dataclass
class Decision:
    allow: bool
    reason: str
    rule_id: Optional[str] = None
    policy_ref: Optional[str] = None

    @property
    def value(self) -> str:
        return "allow" if self.allow else "deny"


@dataclass
class Rule:
    id: str
    effect: str  # "allow" or "deny"
    actor: str = "*"  # exact actor id or "*"
    tool: str = "*"   # exact tool name or "*"
    where: Optional[Callable[[dict], bool]] = None  # predicate over params
    reason: str = ""

    def matches(self, actor: str, tool: str, params: dict) -> bool:
        if self.actor != "*" and self.actor != actor:
            return False
        if self.tool != "*" and self.tool != tool:
            return False
        if self.where is not None and not self.where(params or {}):
            return False
        return True


@dataclass
class PolicyEngine:
    rules: list[Rule] = field(default_factory=list)
    default_reason: str = "no matching allow rule (default deny)"
    policy_ref: Optional[str] = None

    def evaluate(self, actor: str, tool: str, params: Optional[dict] = None) -> Decision:
        params = params or {}
        for rule in self.rules:  # ordered, first match wins
            if rule.matches(actor, tool, params):
                return Decision(
                    allow=(rule.effect == "allow"),
                    reason=rule.reason or f"matched rule '{rule.id}'",
                    rule_id=rule.id,
                    policy_ref=self.policy_ref,
                )
        return Decision(
            allow=False,
            reason=self.default_reason,
            rule_id=None,
            policy_ref=self.policy_ref,
        )

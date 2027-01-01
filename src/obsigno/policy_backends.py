"""Native external policy backends for obsigno."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .policy import Decision


def _safe_context_value(value):
    """Convert JSON-like values to Cedar context values without losing intent."""
    if value is None:
        return "null"
    if isinstance(value, float):
        return str(value)
    if isinstance(value, list):
        return [_safe_context_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _safe_context_value(item) for key, item in value.items()}
    return value


class OPAPolicyEngine:
    """Evaluate policy through OPA's Data API and fail closed on errors."""

    def __init__(self, decision_url: str, timeout: float = 1.0):
        self.decision_url = decision_url
        self.timeout = timeout

    def evaluate(self, actor: str, tool: str, params: dict | None = None) -> Decision:
        body = json.dumps(
            {"input": {"actor": actor, "tool": tool, "arguments": params or {}}},
            separators=(",", ":"),
        ).encode("utf-8")
        request = Request(
            self.decision_url,
            data=body,
            headers={"content-type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                payload = json.loads(response.read())
            result = payload.get("result")
            if isinstance(result, bool):
                return Decision(result, "OPA decision", None)
            if not isinstance(result, dict) or "allow" not in result:
                return Decision(False, "OPA failed closed: decision result missing allow", "opa-error")
            if not isinstance(result["allow"], bool):
                return Decision(
                    False,
                    "OPA failed closed: decision allow must be boolean",
                    "opa-error",
                )
            return Decision(
                result["allow"],
                str(result.get("reason") or "OPA decision"),
                result.get("rule_id"),
                result.get("policy_ref"),
            )
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
            return Decision(False, f"OPA unavailable; failed closed: {exc}", "opa-unavailable")


class CedarPolicyEngine:
    """Evaluate authorization with the native Cedar Rust engine via cedarpy."""

    def __init__(self, policy_path: str):
        try:
            import cedarpy
        except ImportError as exc:  # pragma: no cover - depends on optional install
            raise RuntimeError("Cedar support requires: pip install 'obsigno[cedar]'") from exc

        self._cedar = cedarpy
        self.policy_path = Path(policy_path)
        policy_bytes = self.policy_path.read_bytes()
        self.policy_ref = "sha256:" + hashlib.sha256(policy_bytes).hexdigest()
        self._policies = policy_bytes.decode("utf-8")
        # Parse once at startup so malformed policies fail before proxy traffic starts.
        self._policy_set = cedarpy.PolicySet.from_str(self._policies)

    def evaluate(self, actor: str, tool: str, params: dict | None = None) -> Decision:
        request = {
            "principal": {"type": "Agent", "id": actor},
            "action": {"type": "Action", "id": tool},
            "resource": {"type": "MCPTool", "id": tool},
            "context": {
                "arguments": _safe_context_value(params or {}),
                "arguments_json": json.dumps(params or {}, sort_keys=True, separators=(",", ":")),
            },
        }
        try:
            result = self._cedar.is_authorized(request, self._policy_set, [])
        except Exception as exc:
            return Decision(
                False,
                f"Cedar evaluation failed closed: {exc}",
                "cedar-error",
                self.policy_ref,
            )

        errors = getattr(result.diagnostics, "errors", None)
        if errors:
            # Cedar skips a policy that fails to evaluate. If that policy is a
            # forbid, a permit would win, so any evaluation error is a denial.
            return Decision(
                False,
                "Cedar evaluation failed closed: a policy could not be evaluated",
                "cedar-error",
                self.policy_ref,
            )
        reasons = result.diagnostics.reasons
        annotations = result.diagnostics.id_annotations_by_reason
        reason_key = reasons[0] if reasons else None
        rule_id = annotations.get(reason_key, reason_key) if reason_key else None
        allowed = result.decision == self._cedar.Decision.Allow
        if allowed:
            return Decision(
                True,
                f"Cedar permit: {rule_id or 'matched policy'}",
                rule_id,
                self.policy_ref,
            )
        if rule_id:
            return Decision(False, f"Cedar deny: {rule_id}", rule_id, self.policy_ref)
        return Decision(
            False,
            "Cedar default deny: no permit policy matched",
            None,
            self.policy_ref,
        )

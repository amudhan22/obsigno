package ledgergate

# OPA Data API contract:
# POST /v1/data/ledgergate/decision
# {"input":{"actor":"...","tool":"...","arguments":{...}}}

default decision := {
  "allow": false,
  "reason": "no matching allow rule (default deny)",
  "rule_id": "default-deny",
  "policy_ref": "opa:ledgergate-example:v1",
}

decision := {
  "allow": false,
  "reason": "destructive database operations are blocked",
  "rule_id": "block-destructive",
  "policy_ref": "opa:ledgergate-example:v1",
} if {
  input.tool == "delete_database"
}

decision := {
  "allow": true,
  "reason": "read-only and research tools are allowed",
  "rule_id": "allow-read-research",
  "policy_ref": "opa:ledgergate-example:v1",
} if {
  input.tool in {"read_file", "search_web"}
}

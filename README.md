# Obsigno

**Open-source runtime governance for AI agents at the MCP tool-call layer.**

Obsigno is a transparent stdio proxy between an MCP client and server. It evaluates each `tools/call` **before execution**, writes the decision to an Ed25519-signed, hash-chained ledger **before** forwarding an allowed call, returns MCP-compatible tool errors for denied calls, and then records what happened to each allowed call.

It is the **policy gate + flight recorder** for tool-using agents:

- **Drop-in MCP enforcement** — replace the server command; do not change client or server code.
- **Native policy options** — built-in ordered JSON rules, OPA Data API, or Cedar via `cedarpy`.
- **Cross-server correlation** — sign a shared agent-task trace ID and stable MCP server identity at every hop.
- **Tamper-evident, policy-bound evidence** — hash arguments/results and exact local policy bytes, chain entries, and sign every record.
- **Portable trace evidence** — export a trace with a derived manifest, full chain prefix, optional exact policy snapshots, and public key for offline verification.
- **Independent verification** — detect edits, deletion, reordering, policy-reference changes, broken chains, or the wrong signer.
- **Live audit surface** — FastAPI endpoints and a self-hosted dashboard.
- **Verified callers** — the actor comes from a signed, short-lived identity token, not from a command-line name.
- **Fail closed** — no policy, no identity, an unreadable message or a failed audit write means the call does not run.
- **One-command demo** — Docker Compose launches verified cross-server agent traces from six tool calls.

> Cryptography makes historical modification detectable. Put production ledgers on append-only/WORM or object-lock storage to make modification operationally difficult or impossible.
>
> See [`COMPETITIVE.md`](COMPETITIVE.md) for the evidence-backed competitor matrix and why Obsigno is positioned as the **verifiable evidence layer for governed MCP actions**, not another general MCP gateway.

## Five-minute quickstart

Requires Docker with Compose.

```bash
docker compose up -d --build
```

Open **http://localhost:8787**. The quickstart runs six real `tools/call` requests through the stdio proxy and its demo upstream server, creates a persistent signing key, and records signed events across five server identities. Two calls are denied and four are allowed; each allowed call has a decision entry and an outcome entry, so the ledger holds ten entries. The demo has no identity authority, so it passes `--insecure-unverified-actor` and its entries are signed as identity `unverified`. The dashboard shows:

- chain verification status;
- allowed and denied agent actions;
- policy reasons;
- correlated task traces;
- MCP server identities and event hashes.

Check it without the UI:

```bash
curl http://localhost:8787/api/health
# {"status":"ok","entries":10,"integrity":"verified","checked":10}
```

Stop the services while preserving the ledger:

```bash
docker compose down
```

Remove the demo ledger and keys as well:

```bash
docker compose down -v
```

## Architecture

```text
AI agent / MCP client
          |
          | JSON-RPC over stdio
          v
+-------------------------------+
|            Obsigno            |
|  1. intercept tools/call      |
|  2. evaluate JSON/OPA/Cedar   |
|  3. deny or forward           |
|  4. sign policy evidence      |
+-------------------------------+
          |
          v
      MCP server

             +--------------------------+
             | signed JSONL ledger      |
             | FastAPI + live dashboard |
             | offline public verifier  |
             +--------------------------+
```

Non-`tools/call` traffic—including initialization, discovery, resources, prompts, notifications, and unrelated responses—passes through transparently. Protocol stdout remains reserved for MCP JSON-RPC; diagnostics stay on stderr.

## Install from source

Requires Python 3.10+.

```bash
python -m venv .venv

# Windows
.venv\Scripts\pip install -e ".[web,cedar,dev]"
.venv\Scripts\pytest -q

# macOS/Linux
.venv/bin/pip install -e ".[web,cedar,dev]"
.venv/bin/pytest -q
```

With `uv`:

```bash
uv venv
uv pip install -e ".[web,cedar,dev]"
uv run pytest -q
```

Available commands:

| Command | Purpose |
|---|---|
| `obsigno-mcp` | Transparent stdio MCP policy/audit proxy |
| `obsigno-identity` | Create an identity authority key pair and issue actor tokens |
| `obsigno-verify` | Offline full-ledger chain and signature verifier |
| `obsigno-evidence` | Export or verify a portable trace evidence bundle |
| `obsigno-dashboard` | FastAPI audit API and live dashboard |
| `obsigno-demo-proxy` | Exercise the real proxy and demo upstream for Compose |

## Put any stdio MCP server behind Obsigno

Everything after `--` is the original MCP server command.

### A policy and an identity are required

The proxy refuses to start without a policy. There is no audit-only mode: to allow every tool, write a policy that says so.

It also refuses to start unless it knows who is calling. Create an identity authority once, on a machine the agent cannot reach, and issue a short-lived token for each agent and proxy:

```bash
obsigno-identity keygen \
  --private-key /secure/identity_private.pem \
  --public-key  .obsigno/identity_public.pem

obsigno-identity issue \
  --private-key /secure/identity_private.pem \
  --actor agent://analyst \
  --audience filesystem-mcp \
  --ttl-seconds 3600 \
  --output .obsigno/analyst.token
```

`--audience` must equal the proxy's `--server-id`. Then start the proxy with the token and the authority's public key:

```bash
obsigno-mcp \
  --policy policies/demo.policy.yaml \
  --identity-token .obsigno/analyst.token \
  --identity-key .obsigno/identity_public.pem \
  --server-id filesystem-mcp \
  -- npx -y @modelcontextprotocol/server-filesystem /safe/root
```

The actor is read from the verified token. The token is checked again on every call, so an expired identity is denied mid-session, and the SHA-256 of the token is signed into every ledger entry as `identity_ref`. The identity key must not be the ledger signing key.

The token is a bearer token: anyone who can read the file can act as that actor until it expires. Keep it readable only by the agent it names and keep lifetimes short.

To accept a name without proof, for a demo or a migration, pass `--actor agent://name --insecure-unverified-actor`. Every entry is then signed with `identity_ref` set to `unverified`.

On first run Obsigno creates:

```text
.obsigno/audit.jsonl
.obsigno/audit.jsonl.lock
.obsigno/private_key.pem
.obsigno/public_key.pem
```

### Built-in ordered YAML or JSON policy

Pass the rule file with `--policy`, as in the command above. Use `.yaml`/`.yml` for YAML or `.json` for JSON. The first matching rule wins, and anything no rule matches is denied. For example, the equivalent JSON shape is:

```json
{
  "default_reason": "no matching allow rule (default deny)",
  "rules": [
    {
      "id": "block-destructive",
      "effect": "deny",
      "tool": "delete_database",
      "reason": "destructive database operations are blocked"
    },
    {
      "id": "allow-reads",
      "effect": "allow",
      "tool": "read_file",
      "reason": "read-only file access is permitted"
    }
  ]
}
```

Rules may include an exact `actor`; `"*"` alone matches every actor or tool. Partial patterns such as `delete_*` are not supported and are rejected at startup, as is a rule file that repeats a key.

Built-in rules match the actor and the tool only. They cannot look at arguments, and a rule file with any other key, such as `arguments` or `where`, is rejected at startup so that a condition is never silently ignored. To limit a call by its arguments, for example by the department whose data it asks for, use Cedar or OPA. [`policies/department-scope.example.cedar`](policies/department-scope.example.cedar) is a tested example.

### What the proxy refuses before policy

These never reach the MCP server. Each is recorded as a signed `rejected_message` entry and answered with a JSON-RPC error:

- a JSON-RPC batch (an array of messages);
- a line that is not valid UTF-8 or not valid JSON, including one with duplicate object keys, `NaN`, or a number too large to represent;
- a `tools/call` without a request ID, or any request with an ID that is not a string or a whole number (`1` and `1.0` are the same ID);
- any request whose ID belongs to another request that is still in flight, whether a tool call or not;
- a `tools/call` whose `params`, tool name, `arguments` or `_meta` has the wrong shape.

Messages that pass are re-serialized before forwarding, so the server parses exactly what the proxy checked.

### What is recorded for an allowed call

1. A `tool_call` entry with the decision, written and synced to disk **before** the call is forwarded. If it cannot be written, the call is not forwarded.
2. A `tool_result` entry with the same `call_id` and an `outcome`: `success`, `error` (the tool or the server reported an error), `timeout` (no result within `--call-timeout` seconds, default 120) or `server_exit` (the MCP server went away first). If it cannot be written, the result is withheld from the client.

A `tool_call` entry with no matching `tool_result` normally means the proxy itself stopped while the call was in flight. After a timeout the proxy stops waiting and drops a late result; it cannot stop the tool, which may still complete on the server. The request ID of a timed-out call stays reserved for an hour.

A line from the MCP server that is not valid JSON is dropped, not passed on, because it could be a result the proxy cannot record; a call waiting on it ends as a `timeout`. If the client stops reading answers, the proxy stops the MCP server and runs nothing more.

### Native Cedar policy

Install the `cedar` extra, then use the included policy:

```bash
obsigno-mcp \
  --policy-backend cedar \
  --policy policies/policy.example.cedar \
  --identity-token .obsigno/analyst.token \
  --identity-key .obsigno/identity_public.pem \
  --server-id filesystem-mcp \
  -- npx -y @modelcontextprotocol/server-filesystem /safe/root
```

Obsigno maps the request to Cedar as:

```text
principal = Agent::<actor>
action    = Action::<tool name>
resource  = MCPTool::<tool name>
context.arguments = tool arguments
```

Cedar evaluation is local. Forbid policy IDs, permit policy IDs, and reasons are included in the signed decision record. The optional dependency is pinned to `cedarpy==4.8.7` for deterministic engine semantics; `cedarpy` is Rust-backed but community-maintained and is not an official AWS/Cedar Team binding.

### Native OPA policy

Obsigno calls OPA's Data API and expects either a boolean result or this object:

```json
{
  "result": {
    "allow": true,
    "reason": "read-only and research tools are allowed",
    "rule_id": "allow-read-research",
    "policy_ref": "opa:obsigno-example:v1"
  }
}
```

Start the pinned OPA 1.19.0 sidecar with the included Rego policy:

```bash
docker compose --profile opa up -d opa
curl http://127.0.0.1:8181/health
```

The development profile binds OPA only to loopback because its server also exposes policy-management APIs. Then point the proxy at the decision endpoint:

```bash
obsigno-mcp \
  --policy-backend opa \
  --opa-url http://127.0.0.1:8181/v1/data/obsigno/decision \
  --identity-token .obsigno/analyst.token \
  --identity-key .obsigno/identity_public.pem \
  --server-id filesystem-mcp \
  -- npx -y @modelcontextprotocol/server-filesystem /safe/root
```

OPA receives:

```json
{
  "input": {
    "actor": "agent://researcher",
    "tool": "read_file",
    "arguments": {"path": "/safe/root/report.csv"}
  }
}
```

OPA network failures, malformed responses, responses without a boolean `allow`, and other backend errors **fail closed**. OPA can return `policy_ref` as a bundle revision, Git commit, or other deployment identifier; Obsigno signs that reference into the event. Built-in JSON and Cedar policies automatically use `sha256:<digest>` of the exact local policy bytes.

## Correlate one agent task across MCP servers

Supply the same trace ID in MCP's extensible `_meta` object to every tool call in a task:

```json
{
  "jsonrpc": "2.0",
  "id": 42,
  "method": "tools/call",
  "params": {
    "name": "read_file",
    "arguments": {"path": "/workspace/brief.md"},
    "_meta": {
      "obsigno/trace_id": "task-research-2026-08-03"
    }
  }
}
```

Obsigno preserves that trace ID, adds `obsigno/server_id`, forwards the metadata, and signs both fields into the ledger. Configure each proxy with a distinct stable `--server-id`.

If the client does not provide a trace ID, Obsigno creates a UUID for that individual call. Task-level correlation therefore requires the client/orchestrator to propagate the same ID across calls. The dashboard groups signed records by trace ID and displays every server touched by that task.

The ledger serializes appends with both in-process and OS-level file locks, so separate proxy processes can safely extend one local chain. For distributed hosts, use a single append service or a storage backend that provides equivalent atomic ordering.

## Dashboard and audit API

Run against local files:

```bash
obsigno-dashboard \
  --host 127.0.0.1 \
  --port 8787 \
  --ledger .obsigno/audit.jsonl \
  --private-key .obsigno/private_key.pem \
  --public-key .obsigno/public_key.pem
```

The CLI initializes missing keys and an empty ledger. API endpoints:

| Endpoint | Description |
|---|---|
| `GET /api/health` | Service status, entry count, and live integrity result |
| `GET /api/events` | Newest signed events; supports `trace_id`, `decision`, `server_id`, and `limit` |
| `GET /api/traces` | Correlated trace summaries with servers and deny counts |
| `GET /api/traces/{trace_id}/evidence` | Portable offline-verifiable trace bundle |
| `GET /api/verify` | Full chain/signature verification details |
| `GET /` | Auto-refreshing self-hosted dashboard |

Example:

```bash
curl "http://localhost:8787/api/events?decision=deny&limit=20"
curl "http://localhost:8787/api/traces?limit=20"
```

## Drop-in Claude Desktop-style configuration on Windows

Replace the original server command with `obsigno-mcp.exe`, then append the original command after `--`:

```json
{
  "mcpServers": {
    "governed-filesystem": {
      "command": "C:\\path\\to\\obsigno\\.venv\\Scripts\\obsigno-mcp.exe",
      "args": [
        "--policy-backend",
        "cedar",
        "--policy",
        "C:\\path\\to\\obsigno\\policies\\policy.example.cedar",
        "--identity-token",
        "C:\\path\\to\\obsigno\\.obsigno\\agent.token",
        "--identity-key",
        "C:\\path\\to\\obsigno\\.obsigno\\identity_public.pem",
        "--server-id",
        "filesystem-mcp",
        "--ledger",
        "C:\\path\\to\\obsigno\\.obsigno\\audit.jsonl",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "C:\\safe\\root"
      ]
    }
  }
}
```

## Verify the evidence offline

```bash
obsigno-verify .obsigno/audit.jsonl .obsigno/public_key.pem
# OK  10 entries verified, chain + signatures intact
```

Export one trace as a portable evidence bundle and verify it without Obsigno running:

```bash
obsigno-evidence export \
  --ledger .obsigno/audit.jsonl \
  --public-key .obsigno/public_key.pem \
  --trace-id task-research-2026-08-03 \
  --policy-file policies/policy.example.cedar \
  --output task-research.evidence.json

obsigno-evidence verify task-research.evidence.json \
  --require-policy-snapshots
```

Repeat `--policy-file` when a trace used multiple local policies. Obsigno embeds only snapshots whose SHA-256 matches a signed `policy_ref`; strict verification fails if a required local snapshot is missing or changed. OPA references such as bundle revisions remain externally identified unless the exact policy bundle is supplied through a future attestation integration.

A linear hash chain needs every predecessor through the final selected event, so a trace bundle contains the complete ledger prefix up to that point plus `trace_event_seqs`. It does not contain raw arguments or results, but it can expose metadata for unrelated events in that prefix. Review that trade-off before sharing a bundle externally. Pin and compare the reported public-key fingerprint when the verifier receives the key through an untrusted channel.

Each signed record includes:

- actor, identity reference, action, tool, timestamp, and sequence;
- call ID, trace ID and MCP server identity;
- allow/deny decision, outcome, reason, matched rule ID, and policy version/hash reference;
- SHA-256 hashes of arguments and results;
- previous-entry hash, record hash, and Ed25519 signature.

Raw tool arguments and results are not written to the ledger. This reduces accidental retention of prompts, PII, secrets, and customer payloads while still proving whether supplied evidence matches the original event.

## Python API

```python
from obsigno import AuditLedger, Gateway, PolicyEngine, Rule, generate_keypair

policy = PolicyEngine([
    Rule(id="reads", effect="allow", tool="read_file", reason="reads allowed"),
])
ledger = AuditLedger("audit.jsonl", generate_keypair())
gateway = Gateway(policy, ledger, allow_unverified_actor=True)  # or identity=IdentityVerifier(...)
result = gateway.call("agent://bot", "read_file", read_file, {"path": "/a.txt"})
```

The gateway writes the decision before it runs the handler and a second entry with the outcome afterwards, including when the handler raises. Pass `identity=IdentityVerifier(public_key)` to require a signed token on every call (`gateway.call(..., identity_token=token)`). Without a verifier the gateway must be created with `allow_unverified_actor=True`, and its entries are signed as identity `unverified`. The gateway runs in the caller's process, so it cannot stop a handler that hangs.

Run `python demo.py` for a local allow/deny and tamper-detection demonstration.

## Upgrading from 0.3.0

Version 0.4.0 closes gaps in how calls are checked and recorded, and it is not a drop-in upgrade.

| In 0.3.0 | In 0.4.0 |
|---|---|
| `obsigno-mcp` without `--policy` allowed every tool | It refuses to start. Pass `--policy`, or use the Cedar or OPA backend. |
| `--actor NAME` was accepted as given | Pass `--identity-token` and `--identity-key` (see `obsigno-identity`), or add `--insecure-unverified-actor` to keep the old behaviour explicitly. |
| `Gateway(policy, ledger)` | Pass `identity=IdentityVerifier(...)`, or `allow_unverified_actor=True` to keep the old behaviour explicitly. |
| One ledger entry per allowed call, written after the result | Two entries: the decision before the call runs, and the outcome after. Count calls by `action == "tool_call"`. |
| Entries had no `call_id`, `outcome` or `identity_ref` | All new entries carry them, signed. Ledgers written by 0.3.0 still verify, and a ledger may contain both kinds. |
| Batches, unparseable lines and calls without a request ID were forwarded | They are refused and recorded. |
| A built-in rule file could hold unknown keys, repeated keys or patterns such as `delete_*`, which were ignored or never matched | The file is rejected at startup. Use an exact name, or `"*"` alone. |
| A Cedar policy that failed to evaluate was skipped | Any Cedar evaluation error denies the call. |

## Security boundary

Obsigno is unbypassable only when the MCP client can reach the target server exclusively through the proxy and cannot launch or connect to it separately.

For production:

1. Keep the ledger signing key and the identity authority's private key outside the agent's permissions, and keep them different.
2. Restrict direct network/process access to governed MCP servers.
3. Export signed ledgers to append-only/WORM or object-lock storage.
4. Pin dependencies and container images.
5. Authenticate and authorize access to the dashboard/API; the Stage-0 dashboard intentionally has no built-in identity layer.
6. Monitor OPA availability; OPA decisions fail closed by design.

This repository provides tamper evidence, not absolute prevention of deletion. Loss of the only ledger copy is still loss of evidence.

## Compliance positioning

Obsigno can supply technical logging evidence for governance programs such as EU AI Act Article 12 record-keeping, SOC 2 controls, and ISO/IEC 42001 processes. It does **not** make a system compliant by itself and is not legal advice.

Article 12 requires high-risk AI systems to technically allow automatic event recording over the system lifetime. The Act does not specifically mandate MCP logging, and “tamper-evident” is a defensible engineering practice rather than verbatim Article 12 language. Applicability, retention, and required fields depend on the organization's role and system classification.

## Development

```bash
pytest -q
uv build
docker compose config
docker compose up -d --build
```

Repository layout:

```text
src/obsigno/mcp_proxy.py       transparent MCP enforcement proxy
src/obsigno/demo_proxy.py      real proxied Compose demo and upstream
src/obsigno/policy_backends.py native Cedar and OPA adapters
src/obsigno/identity.py        signed identity tokens
src/obsigno/ledger.py          signed append-only ledger
src/obsigno/verify.py          offline full-ledger verifier
src/obsigno/evidence.py        portable trace evidence export/verifier
src/obsigno/web.py             FastAPI audit and evidence API
src/obsigno/static/            live dashboard
policies/                         Cedar and Rego examples
landing/                          product landing page
tests/                            unit and end-to-end tests
```

## License

Apache-2.0 intended. The proxy, policy gate, ledger, verifier, API, and dashboard are designed to remain genuinely useful when self-hosted.

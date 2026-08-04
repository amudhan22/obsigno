# Ledgergate competitive gap

**Research snapshot:** 2026-08-03  
**Decision:** Do not compete as another general MCP gateway. Own the narrower **policy-attested evidence plane for governed MCP actions**.

## Method and claim discipline

This comparison uses current official repositories, documentation, and source files. “Not documented in reviewed sources” means exactly that; it is not proof that a vendor has no private or newly released capability. GitHub activity and feature sets are time-sensitive.

The decisive questions were:

1. Is the product in the MCP runtime path before a tool executes?
2. What policy engine does it enforce?
3. Does it correlate calls across servers or workflows?
4. Does it bind the decision to the exact policy version/hash?
5. Is the record cryptographically tamper-evident?
6. Can a third party export and verify the evidence offline?

## Closest competitors

| Product | What official sources show | Policy / runtime control | Audit and correlation | Cryptographic, portable evidence | Product implication |
|---|---|---|---|---|---|
| **IBM ContextForge** | Apache-2.0 MCP gateway/registry with a unified policy decision point, plugins, federation, and OTel | Pre-invocation `tool_pre_invoke` enforcement; native OPA and Cedar plugins | W3C/OTel tracing with MCP client and server spans | Its published security roadmap still describes immutable audit trails as work under evaluation; no runtime audit-chain verifier or per-decision policy-digest binding was found | **Closest direct policy competitor.** Ledgergate cannot claim that combining MCP, OPA, Cedar, and tracing is unique |
| **ToolHive / Stacklok** | Apache-2.0 MCP platform for running and managing servers; container isolation, identity, authorization, audit logging, OTel, Kubernetes, virtual MCP | Runtime authorization and policy gates; current source includes a native Cedar authorizer | Structured audit events, audit IDs, delegation chains, file/stdout audit output, OTel traces | The reviewed audit event/config sources document ordinary append-file or stdout logging; they do not document per-event signatures, a hash chain, or an offline runtime-evidence verifier. Its offline signature verification applies to skill artifacts, not runtime audit | **Closest Cedar-native operational platform.** Ledgergate cannot claim Cedar, self-hosting, audit, or MCP governance as unique |
| **agentgateway** | Apache-2.0 Rust proxy for MCP, A2A, and AI traffic; tool federation, multiple transports, OAuth/auth, RBAC, rate limits, logs/metrics/tracing | MCP-aware pre-request guardrails can deny or mutate `tools/call`; native CEL plus generic external authorization/guardrail callouts, but no verified native OPA/Rego or Cedar adapter | OpenTelemetry logs, metrics, traces, and request stores; broad gateway routing and identity scope | Reviewed source does not document signed hash-chained events, a policy digest on each decision, or portable offline evidence verification | Do not compete on gateway breadth, protocol breadth, throughput, or Kubernetes integration |
| **Docker MCP Gateway** | MIT MCP CLI/gateway integrated with Docker’s MCP catalog and isolated containers | Current source includes policy evaluation and policy audit paths | Audit records include `policy_id`, `policy_version`, `policy_source`, and `trace_id` | Reviewed audit structure does not document event signatures, hash-chain linkage, public-key verification, or portable trace bundles | Policy-version logging alone is no longer a gap. Ledgergate must bind policy provenance cryptographically and make it independently verifiable |
| **Kong Gateway** | Apache-2.0 generic API/AI gateway core with mature routing, auth, plugins, and OTel | Generic plugins can reject HTTP traffic, but a current open-source MCP-aware JSON-RPC `tools/call` policy enforcement point was not verified | Mature generic W3C/OTel propagation; cross-MCP-server lineage was not established in reviewed OSS source | Generic logging is not evidence of cryptographically chained MCP decisions; no equivalent offline verifier was documented | Treat as an adjacent enterprise gateway, not a verified feature-equivalent MCP enforcement product |
| **Portkey Gateway** | MIT AI Gateway data plane plus an MCP product/control plane whose complete open-source scope was not established | Workspace/server claim checks are live; current official docs mark tool-level authorization, authorization webhooks, and MCP guardrails as future/coming soon | Centralized observability and identity context; one propagated trace across multiple upstream MCP servers was not established | Reviewed MCP materials do not document a signed hash-chained ledger or offline evidence verifier | Avoid generic “central control plane” positioning and do not credit unreleased tool-level controls as shipped |
| **Snyk Agent Scan** (formerly Invariant Labs lineage) | Apache-2.0 scanner for agents, MCP servers, and skills; detects prompt injection, tool poisoning, shadowing, toxic flows, and other risks | Primarily discovery and scanning, not the transparent per-call enforcement boundary described by Ledgergate | Produces security scan results rather than a runtime action ledger | Signed release checksums protect the scanner artifact, not runtime MCP audit events | Complementary: scan components before deployment; Ledgergate governs routed calls at runtime |
| **Langfuse / Phoenix / OpenLLMetry** | Open-source AI observability, evaluation, and OpenTelemetry tracing; Phoenix and OpenLLMetry explicitly support MCP-related tracing/integration | Primarily instrumentation and post-hoc observability, not a transparent pre-execution MCP policy gate | Strong traces, spans, evaluations, dashboards, and OTel interoperability | Reviewed project materials do not document per-event Ed25519 signatures, a ledger hash chain, or portable public-key trace verification | Export to these tools later; do not describe Ledgergate as merely observability |

## Commercial and identity-adjacent competitors

| Product | Verified overlap | Boundary versus Ledgergate |
|---|---|---|
| **Zenity MCP Security** | Real-time MCP gateway can observe and allow, modify, or block tool calls; user/agent-linked step records | No public OSS/self-hosted runtime or documented signed audit chain/offline verifier was found |
| **Noma Runtime Protection** | Examines commands, parameters, and context before execution; detect, mask, block, or require approval | Public materials document searchable logs, not cryptographically verifiable evidence |
| **Lasso MCP Gateway** | MIT local/Docker gateway plus commercial threat controls; inspects tool calls and exports audit/SIEM data | Advanced controls require a hosted API key; Xetrack/SQLite/DuckDB logs are not documented as signed runtime evidence |
| **SGNL MCP Gateway** | Context-aware default-deny decisions between MCP clients and servers with user/agent/device context | No public OSS gateway or cryptographic runtime-evidence format was found |
| **Astrix** | Strong agent/NHI identity, JIT credentials, signed access tokens, and owner-attributed audit trails | Signed identity tokens authenticate requests; they are not documented as signatures over runtime audit history |
| **Oasis Agentic Access Management** | Ephemeral agent/session identities, pre-action policy, approval, and semantic “chain of custody” | “Chain of custody” is not documented as a cryptographic hash chain or offline-verifiable evidence bundle |
| **Descope Agentic Identity Hub** | OAuth, consent, scoped credentials, contextual policy, and exportable agent audit trails | Identity control plane rather than an OSS transparent MCP evidence proxy; no signed runtime ledger documented |
| **Palo Alto Prisma AIRS MCP Server** | Security-profile allow/block verdicts and detailed threat logs | Documented workflow asks the agent to invoke a scanning tool; universal transparent MCP interception and offline evidence were not established |

Across these products, **runtime blocking itself is occupied**. The whitespace remains cryptographic custody of the policy decision and resulting evidence.

## What is already occupied

The following messages are not defensible category wedges:

- “Open-source MCP gateway” — ContextForge, ToolHive, agentgateway, Docker, and others already occupy it.
- “OPA and Cedar enforcement” — IBM ContextForge ships both at a pre-invocation policy point.
- “Cedar policy for MCP” — ToolHive also has native Cedar authorization.
- “Policy version in MCP audit logs” — Docker’s audit structure already includes policy ID/version/source and trace ID.
- “Cross-server MCP traces” — gateway and OTel products already provide federation and/or tracing.
- “MCP security scanner” — Snyk Agent Scan is established in that category.
- “AI observability” — Langfuse, Phoenix, OpenLLMetry, and commercial platforms are much broader and more mature.

## Strongest underserved wedge

### Policy-attested, offline-verifiable evidence for governed MCP actions

Ledgergate should lead with this complete chain of custody:

1. A tool call is evaluated **before forwarding**.
2. The signed event includes actor, tool, server, trace, allow/deny result, rule ID, and **policy version/hash reference**.
3. Each event is Ed25519-signed and linked to the previous event hash.
4. For local policies, the exact policy snapshot can be embedded and checked against the signed SHA-256 policy reference.
5. One governed trace can be exported with a derived manifest, chain prefix, policy snapshots, and public key.
6. A third party can verify it offline without access to Ledgergate, its database, or its signing key.

No equivalent end-to-end workflow was documented in the official materials reviewed for the direct competitors above. This is narrower than “MCP security,” but it is concrete, demonstrable, and difficult to reproduce with ordinary logs or OTel spans alone.

Recommended category line:

> **The verifiable evidence layer for governed MCP actions.**

Recommended one-sentence value proposition:

> Ledgergate enforces policy before MCP tool calls execute, then exports policy-attested, cryptographically verifiable evidence of the governed agent path.

## Gap filled in Ledgergate v0.3

The implementation now closes the missing policy-provenance and evidence-portability gap:

- Local built-in and Cedar policy files receive a `sha256:<digest>` of their exact bytes.
- OPA structured decisions can return an operator-controlled `policy_ref` such as a bundle revision or Git commit.
- `policy_ref` is part of the signed ledger core; modifying it breaks verification.
- Existing v0.1/v0.2 ledger schemas remain independently verifiable.
- `ledgergate-evidence export` creates a portable trace bundle with a derived manifest, participating server IDs, policy references, terminal hash, and complete chain prefix.
- Repeated `--policy-file` options embed exact local policy snapshots when their SHA-256 references match the trace.
- `ledgergate-evidence verify --require-policy-snapshots` validates the public-key fingerprint, chain, event signatures, trace selection, manifest, and policy-snapshot digests offline.
- `GET /api/traces/{trace_id}/evidence` exposes the same bundle through the self-hosted API.
- The dashboard offers **export evidence** for each correlated trace.

## Honest limitations and next moat

The new bundle proves integrity under the supplied public key, but key provenance still matters. A malicious party that can replace both the ledger and an unpinned public key can create a different valid history. The verifier therefore exposes a SHA-256 public-key fingerprint and supports `--expected-key-fingerprint`.

Highest-value next steps:

1. **Signed checkpoints or Merkle inclusion proofs** — avoid disclosing a full linear-chain prefix and make externally witnessed truncation easier to detect.
2. **KMS/HSM signing and key rotation records** — bind evidence to managed organizational keys.
3. **OPA bundle attestation** — automatically record a trusted bundle revision/digest rather than relying only on policy output configuration.
4. **OTel/SIEM export** — send operational telemetry to existing platforms while retaining Ledgergate as the evidence authority.
5. **Remote MCP transports** — add Streamable HTTP/SSE after the stdio wedge has real adoption.
6. **Authenticated API/RBAC** — required before exposing the dashboard outside a trusted local environment.

## Sources

### MCP gateways and runtime policy

- IBM ContextForge: https://github.com/IBM/mcp-context-forge
- ContextForge unified PDP: https://github.com/IBM/mcp-context-forge/tree/main/plugins/unified_pdp
- ContextForge immutable-audit roadmap: https://github.com/IBM/mcp-context-forge/blob/main/docs/docs/architecture/security-features.md
- ToolHive repository and feature overview: https://github.com/stacklok/toolhive
- ToolHive audit event structure: https://github.com/stacklok/toolhive/blob/main/pkg/audit/event.go
- ToolHive audit output configuration: https://github.com/stacklok/toolhive/blob/main/pkg/audit/config.go
- ToolHive Cedar authorizer: https://github.com/stacklok/toolhive/blob/main/pkg/authz/authorizers/cedar/core.go
- agentgateway repository and feature overview: https://github.com/agentgateway/agentgateway
- agentgateway CEL architecture: https://github.com/agentgateway/agentgateway/blob/main/architecture/cel.md
- Docker MCP Gateway: https://github.com/docker/mcp-gateway
- Docker policy audit event structure: https://github.com/docker/mcp-gateway/blob/main/pkg/policy/audit.go
- Kong Gateway: https://github.com/Kong/kong
- Portkey Gateway: https://github.com/Portkey-AI/gateway
- Portkey MCP Gateway documentation: https://portkey.ai/docs/product/mcp-gateway

### Commercial runtime and identity controls

- Zenity MCP Security: https://zenity.io/platform/mcp-security
- Noma Runtime Protection: https://noma.security/platform/runtime-protection/
- Lasso MCP Gateway: https://github.com/lasso-security/mcp-gateway
- SGNL MCP Gateway: https://sgnl.ai/2025/06/press-release-sgnl-launches-mcp-gateway-to-enable-secure-ai-adoption-for-enterprise-workforces/
- Astrix Agent Control Plane: https://astrix.security/learn/blog/astrixs-agent-control-plane-acp-secure-ai-agents-from-day-one/
- Oasis Agentic Access Management: https://www.oasis.security/agentic-access-management
- Descope agent auditing: https://www.descope.com/blog/post/auditing-ai-agents
- Palo Alto Prisma AIRS MCP Server: https://docs.paloaltonetworks.com/ai-runtime-security/activation-and-onboarding/prisma-airs-mcp-server-for-centralized-ai-agent-security/understanding-the-prisma-airs-mcp-server

### Scanning and observability

- Snyk Agent Scan: https://github.com/snyk/agent-scan
- Langfuse: https://github.com/langfuse/langfuse
- Arize Phoenix: https://github.com/Arize-ai/phoenix
- OpenLLMetry: https://github.com/traceloop/openllmetry
- OpenTelemetry MCP semantic conventions: https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/mcp.md
- Pydantic Logfire MCP tracing: https://logfire.pydantic.dev/docs/integrations/llms/mcp/
- Langfuse MCP tracing: https://langfuse.com/docs/observability/features/mcp-tracing

## Repository activity snapshot

GitHub API values observed on 2026-08-03, included only as a directional distribution signal:

| Repository | Stars at snapshot |
|---|---:|
| `Kong/kong` | 43,909 |
| `langfuse/langfuse` | 32,430 |
| `Portkey-AI/gateway` | 12,634 |
| `Arize-ai/phoenix` | 10,871 |
| `traceloop/openllmetry` | 7,352 |
| `IBM/mcp-context-forge` | 4,199 |
| `agentgateway/agentgateway` | 4,194 |
| `snyk/agent-scan` | 2,853 |
| `stacklok/toolhive` | 1,987 |
| `docker/mcp-gateway` | 1,517 |
| `lasso-security/mcp-gateway` | 384 |

Stars are not customer adoption, revenue, security quality, or proof of product-market fit.

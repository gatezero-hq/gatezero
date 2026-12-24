# How GateZero Compares to Other MCP Security Approaches

GateZero is not a container runtime, a multi-cluster service mesh, or an LLM-based content moderator. It is a **deterministic, fail-closed execution firewall and cryptographic receipt layer** for MCP tool calls and A2A tasks.

This page compares architectural approaches—and explains when to use another tool or compose them together.

## Architectural Matrix

| Capability | Raw MCP | Container / Sandbox Gateways (e.g., Docker MCP Gateway) | Federation / Routing Gateways (e.g., ContextForge, agentgateway) | LLM Guardrail Proxies | **GateZero Core** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Primary focus** | Direct tool execution | OS / container / network isolation | Central registry, auth, routing & telemetry | Semantic prompt / output classification | Deterministic authorization, IFC taint, spend caps & signed proof |
| **Hot-path policy engine** | None | Container policy / tool allowlists | RBAC / route & rate policies | Probabilistic LLM / classifier call | **Pure code (`~0.006 ms` p50 eval, zero LLM)** |
| **Fail-closed on internal error** | No | Depends on runtime config | Depends on gateway config | Often fail-open or high latency | **Yes (always denies)** |
| **Session taint tracking (IFC)** | No | No | Rare / custom middleware | Heuristic | **Built-in (`untrusted_source` → `requires_trusted_context`)** |
| **Credential isolation & scrubbing** | Env vars exposed to server/output | Secret injection into containers | Auth brokering / token exchange | Regex / classifier PII filters | **Vault (`AES-256-GCM`) / broker + plaintext & base64 output scrubbing** |
| **Tool schema & A2A card pinning** | No | Image digest pinning | Catalog versioning | No | **Exact `sha256` tool schema & A2A card pins** |
| **Human approvals bound to exact args** | Client UI prompt only | No | Workflow-dependent | No | **Yes (SHA-256 of exact arguments)** |
| **Integer-cent spend caps & rollback** | No | No | Rate/token quotas | No | **Yes (pre-call reservation + idempotent compensating rollback)** |
| **Offline-verifiable execution proof** | None | Container logs | Central audit logs / OTel | Classifier logs | **Ed25519-signed `ActionReceipt` v1 + hash-chained audit log** |
| **Offline OWASP MCP config scanner** | No | No | No | No | **Yes (`npx gatezero-core scan --format owasp`, non-destructive `--fix`)** |

## When to Use Another Tool (and How They Compose)

GateZero is intentionally narrow. Use it **alongside** complementary layers rather than expecting one tool to solve every threat:

- **Need OS / filesystem / network sandboxing?** Run untrusted MCP servers inside containers or microVMs (e.g., Docker MCP Gateway, gVisor, Firecracker). GateZero enforces *which* tool calls may execute and *with what arguments/taint/budget*; a sandbox limits blast radius if a downstream server binary itself is malicious or compromised.
- **Need an org-wide MCP catalog, virtual server federation, or multi-cluster ingress?** Put a routing/federation gateway in front of your fleet and run GateZero as the deterministic policy + receipt boundary for high-impact tool servers (payments, repo writes, prod infra, email).
- **Need semantic intent or toxicity detection on free-form text?** Pair an LLM classifier for soft content moderation with GateZero as the hard deterministic floor. A prompt injection can fool a model; it cannot bypass an integer budget cap, a `TAINT_VIOLATION` rule, or an Ed25519 signature check.

## What GateZero Does *Not* Claim

- **Static `scan` coverage is explicit:** `gatezero scan --format owasp` checks `MCP01`, `MCP02`, `MCP04`, and `MCP06` offline (plus `MCP03` tool poisoning with `--probe`). Unchecked categories are explicitly reported as `not checked` rather than passing silently.
- **Receipt validity ≠ business correctness:** An `ActionReceipt` v1 proves *which* gateway key authorized *which* tool call with *which* argument hash under *which* policy hash—offline, without trusting the agent or LLM. It does not prove the downstream third-party API behaved honestly after receiving the call.

## Reproducible Verification

Every latency and attack-prevention claim in this repo can be verified locally without network access:

```bash
npm run benchmark   # 6/6 attack scenarios (raw MCP vs GateZero) + policy eval latency
npm run demo        # Live prompt injection defense + tamper-evident audit chain
npx gatezero-core@0.3.3 scan --format owasp
```

See also: [Security Model](security-model.md) · [ActionReceipt v1 Spec](action-receipt-spec.md) · [MCP Attack Report](mcp-attack-report.md)

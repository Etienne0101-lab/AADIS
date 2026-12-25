# AADIS Threat Model v0.1.0

Assets: trust baselines, audit chain, component tokens, desired state,
memory (trusted facts), mutation lineage, recovery artifacts, model keys.

| Threat | Mitigation in v0.1.0 | Residual |
|---|---|---|
| Prompt injection via telemetry/artifacts | fencing, pattern detection, incident, agents treat content as data, candidate-only writes | pattern list is finite; model-side robustness unproven |
| Telemetry/memory poisoning | observation != trusted; 3 corroborations; hypotheses never auto-trusted; expiry | corroboration sources not yet identity-bound |
| Generator self-approval | VERITAS enforces approver != generator, tested | approver identity is name-based in core API |
| Credential misuse | hashed tokens, RBAC, revocation, rate limit, audit | no mTLS yet (mesh integration point); token transport needs TLS proxy |
| Config tamper / drift | sha256 baselines, drift classification, critical=compromise, incident | restore execution is operator-gated intent |
| False-positive termination | critical-allowlist; anomaly alone never terminates critical infra; safe-mode | rule quality on real workloads unmeasured |
| Supply-chain compromise | zero core dependencies; SBOM; ORIGIN license gate; static secret scan | scale-out images not pinned/scanned in CI yet |
| Mutation harm | isolated candidates, equivalence harness, verification gate, rollback, suspend switch | equivalence checks are contract-level, not formal proof |
| Audit tampering | hash chain, verification endpoint, lab tamper test | chain head not externally anchored yet |
| Unauthorized reproduction | repair allowlist + bounded retries + circuit breaker; Argo prune off | cluster-level reproduction untested |
| Model manipulation / outage | router fallback + labeled local-deterministic mode; core independent of models | no model output evaluation harness yet |
| DoS on API | rate limiter, body cap, timeouts | single-node only |

Out of scope: offensive operations, third-party systems, live-memory/binary
rewriting. All lab simulations run in-process against AADIS's own core.

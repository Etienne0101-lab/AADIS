# AADIS Implementation Ledger / Roadmap

## Shipped v0.1.0 (tested — see VERIFICATION.md)
Core, innate, adaptive (9 agents + router), GENOME, autopoiesis, memory,
VERITAS, ORIGIN/EVOLVE, adversarial lab (9 sims), REST+SSE API, 13-section
control center, CLI, Rust edge source, Docker/compose, K8s, Helm, OpenTofu,
Argo CD, monitoring fragments, CI content, backup/restore scripts, docs.

## Next (in order)
1. Phase B storage: Postgres backend behind Store interface; versioned
   migrations; multi-replica control plane; NATS JetStream event backbone.
2. Enforcement plane: Tetragon/Falco/Cilium policy adapters executing
   recorded intents; Kyverno admission gates; mTLS service identity (SPIFFE).
3. VERITAS depth: Semgrep/Trivy/Syft/Cosign in CI, fuzz harness (AFL++),
   Z3 property proofs for policy invariants, signed releases + SBOM publish.
4. Adaptive depth: model evaluation harness, agent task queue with resource
   budgets, Qdrant semantic memory, knowledge-graph service boundary.
5. GENOME depth: container-image diversification, differential testing
   against live probes, mutation fitness/evolution loop (EVOLVE).
6. Edge: compile+test Rust agent in CI, signed binaries, offline queue.
7. Observability: OpenTelemetry export, Prometheus exporter, Grafana live.
8. HA/air-gapped profiles proven on a real cluster; DR restore drill.

## Standing rules
Never claim a component operational without a test. Generated artifacts pass
VERITAS or do not ship. No Gemma models anywhere. Human approval for
trust-anchor/security-boundary/admin/recovery changes.

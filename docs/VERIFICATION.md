# AADIS v0.1.0 Verification Report

**Not production-ready.** Master-directive §21 criteria are not fully met;
this report states exactly what is proven and what is not. Measured
2026-12-25 in the build environment (Python 3.12.3, Linux).

## Measured results
- Unit/integration tests: **40 run, 40 passed, 0 failed** (`python3 -m unittest discover -s tests`, 1.69s).
- Adversarial lab: **9/9 simulations passed** (prompt-injection, telemetry-poisoning, config-tamper, credential-misuse, privilege-escalation, mutation-integrity, recovery-failure, self-approval, secret-in-artifact).
- Server smoke: `/health` 200 (health_score 1.0, audit_chain_ok true); authed `/api/status` 200; unauthed 401; UI served with all 13 sections; adaptive run returned `source=local-deterministic` with indicators extracted.
- CLI demos: mutate+promote (verification passed, digest recorded), rollback to base, VERITAS low-risk `approved-auto`, `/proc` scan executed, ORIGIN gap analysis + report generated.
- ORIGIN catalog: 30 seeded entries; legal-review flags: Redis, Wazuh, Neo4j, Grafana.

## Completed (implemented + tested)
Immune Core (registry/identity/RBAC/baselines/events/correlation/policy/
health/incidents/hash-chained audit); Innate rules + real /proc scan +
policy-gated responses + breaker/limiter/critical-allowlist; Adaptive 9
agents + router (Gemma hard-excluded, tested) + labeled local fallback +
artifact generation into VERITAS + injection guard; GENOME diversification/
registry/equivalence/promote/rollback/decoys; Autopoiesis desired-state/
drift classification/bounded repair/recovery export; Memory 3 domains + KG +
poison guard; VERITAS gates/tiers/SBOM/self-approval ban; ORIGIN catalog/
SPDX engine/scoring/discovery connectors/matrices; lab; REST+SSE API;
13-section control center on real data; CLI; deploy manifests; docs.

## Incomplete / integration points only (NOT running)
- eBPF enforcement (Cilium/Tetragon/Falco), Kyverno admission: catalogued + manifest-level only. Innate isolate/quarantine/terminate are recorded policy-gated intents for an enforcement plane; only revoke/restore execute locally.
- Postgres/Valkey/NATS/Qdrant/Neo4j: compose profiles provisioned; core still sqlite single-writer. No multi-node/HA proof.
- Model inference: router implemented; no live model endpoint was configured in the build environment, so model-path output is unproven. Local-deterministic path is proven and labeled.
- Rust edge agent: source complete (std-only) but **uncompiled** — no rustc/cargo in build environment. Needs CI compile + test.
- Docker/K8s/Helm/OpenTofu/Argo: manifests written, **not applied** (no docker/kubectl/helm/tofu in build environment).
- CI: content at `ci/aadis-ci.yml`, not yet enabled in `.github/workflows/`.
- Formal verification (Z3/KLEE), fuzzing (AFL++), symbolic execution: roadmap, not implemented. VERITAS property checks are contract-level.
- mTLS, Sigstore signing, OpenTelemetry export, Prometheus exporter: roadmap/integration points.
- Frontend: functional real-data UI; no browser-rendered visual QA performed in build environment (API + HTML content tested).

## Failed tests / unresolved vulnerabilities
- Failed tests: none in the shipped suite.
- Unresolved: token transport requires TLS proxy (no built-in TLS); audit chain head not externally anchored; corroboration sources not identity-bound; injection pattern list finite; rule false-positive rate on production workloads unmeasured.

## Deployment requirements
Python 3.11+ (core), or Docker; TLS reverse proxy for non-local exposure;
optional OpenAI-compatible model endpoint; Kubernetes only for manifest path.

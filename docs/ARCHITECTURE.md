# AADIS Architecture v0.1.0

## Design decision: zero-dependency core
The single-node core is Python 3.11+ stdlib only (`http.server`, `sqlite3`,
`hashlib`/`hmac`). Rationale: it runs and tests anywhere including air-gapped
environments, has no supply-chain surface of its own, and every subsystem is
real code with tests rather than a manifest claiming a service exists.
Scale-out (NATS JetStream event backbone, Postgres, Qdrant vector memory,
Neo4j-class graph, Cilium/Tetragon/Falco eBPF enforcement, Kyverno admission,
vLLM serving) ships as deploy manifests + ORIGIN catalog integration points.
Those are **integration points, not running components** in v0.1.0.

## Subsystems
| Subsystem | Module | Real in v0.1.0 |
|---|---|---|
| Immune Core | `aadis/core.py` | registry, identity+RBAC tokens, sha256 trust baselines, persisted event bus, windowed correlation, policy engine, health, incidents, hash-chained audit |
| Innate | `aadis/innate.py` | 8 deterministic rules, real `/proc` scan, policy-gated responses (isolate/quarantine/revoke/restore/replace/terminate), circuit breaker, rate limiter, critical-allowlist |
| Adaptive | `aadis/adaptive.py` | 9 agents w/ permissions+limits, OpenAI-compatible router (Nemotron default, MiniMax fallback, Gemma hard-excluded), labeled local-deterministic fallback, YARA/detection/firewall/NetworkPolicy generation into VERITAS, injection guard |
| GENOME | `aadis/genome.py` | seeded config/topology diversification, decoys, registry+lineage+digest, equivalence harness, promote/rollback |
| Autopoiesis | `aadis/autopoiesis.py` | desired state, probes, drift classes (expected/authorized/unauthorized/failure/compromise), bounded allowlisted repair, recovery artifact export |
| Memory | `aadis/memory.py` | innate/adaptive/evolutionary domains, KG nodes/edges, provenance/confidence/expiry, verified/observation/hypothesis, 3-corroboration poison guard |
| VERITAS | `aadis/veritas.py` | static secret/danger scan, property checks, digest, CycloneDX SBOM, approval tiers, self-approval ban |
| EVOLVE/ORIGIN | `aadis/origin.py` | 30-entry catalog mapped to subsystems, SPDX classifier+compatibility, scoring, GitHub/arXiv discovery, comparison matrix, gap analysis |
| Lab | `aadis/lab.py` | 9 in-process adversarial simulations vs own core |
| API/UI | `aadis/api.py`, `aadis/static/index.html` | REST+SSE, RBAC, rate limit, 13-section control center on real data, emergency controls |
| Edge | `edge/agent/` | Rust std-only /proc monitor + HTTP report (uncompiled in build env — see VERIFICATION) |

## Phase-consolidation mapping (Stephen authorized consolidation)
| Master-directive phase | Shipped in v0.1.0 |
|---|---|
| 1 Research & architecture | ORIGIN catalog + this doc + THREAT_MODEL |
| 2 Foundation | repo, auth/RBAC, API, event bus, sqlite, registry, health, compose |
| 3 Immune Core | core.py complete (above) |
| 4 Innate immunity | rules + /proc + gated responses; eBPF = integration point |
| 5 Adaptive immunity | 9 agents + router + generation into VERITAS |
| 6 Autopoiesis | reconciler + drift + bounded repair + recovery export |
| 7 GENOME | diversification + registry + equivalence + rollback |
| 8 VERITAS | gates + tiers + SBOM + self-approval ban |
| 9 EVOLVE | ORIGIN catalog/license/scoring/discovery/gaps |
| 10 Integration | API wiring all subsystems, lab, e2e API tests |
| 11 Production hardening | PARTIAL: manifests, CI content, backup/restore scripts; no live cluster proof |
| 12 Release | v0.1.0 tag-ready; NOT production-ready per §21 (VERIFICATION.md) |
| ORIGIN directive | catalog, license engine, classification, mapping, discovery connectors, matrices |

## Trust boundaries
Reasoning plane (agents) is separated from enforcement plane (innate/
autopoiesis policy-gated actions). Agents hold candidate-write permissions
only. VERITAS is independent of generators. Admin emergency controls require
the admin role and are audit-logged.

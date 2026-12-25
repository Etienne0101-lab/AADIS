# AADIS — Autopoietic Autonomous Defense and Intelligence System

An artificial software immune system: recognition of self/non-self, innate
and adaptive response, immunological memory, cellular regeneration
(autopoiesis), genetic diversification (GENOME), evolutionary optimization
(EVOLVE/ORIGIN), and independent verification (VERITAS) — as verifiable
software primitives, not metaphor.

**v0.1.0 honest scope:** a zero-dependency Python 3.11+ stdlib single-node
core that actually runs and is tested anywhere (including air-gapped, no
`pip install`), plus deploy manifests and documented integration points for
scale-out (Kubernetes/Helm/OpenTofu/Argo CD, Postgres/Valkey/NATS/Qdrant
profiles, Cilium/Tetragon/Falco/Kyverno). Scale-out components are **not**
claimed as running. AADIS is **not production-ready** yet — see
[docs/VERIFICATION.md](docs/VERIFICATION.md) for completed / incomplete /
limitations / measured results.

## Quickstart
```sh
python3 -m aadis serve            # http://127.0.0.1:8787, prints bootstrap admin token once
# open the control center, paste the token, Connect
python3 -m aadis lab              # adversarial simulations vs own core
python3 -m aadis scan             # real /proc process scan + innate rules
python3 -m aadis mutate --seed demo --promote
python3 -m aadis mutate --rollback
python3 -m aadis origin --gaps    # ORIGIN catalog gap analysis
python3 -m aadis report
python3 -m unittest discover -s tests -v   # 40 tests, stdlib only
docker compose up -d aadis        # containerized single node
```

## Architecture (one paragraph)
Immune Core (registry, identity/RBAC, trust baselines, event bus, correlation,
policy, hash-chained audit) coordinates: Innate (deterministic rules, /proc
scan, policy-gated responses, critical-allowlist protection), Adaptive (9
named agents, model router — default `nvidia/nemotron-3.5-lightning`,
fallback `minimax-m3.1-flash`, **Gemma hard-excluded** — with a labeled
local-deterministic fallback), GENOME (seeded diversification, lineage,
rollback), Autopoiesis (desired-state reconciliation, drift classification,
bounded repair, recovery artifacts), Memory (3 domains, knowledge graph,
poison guard), VERITAS (independent gates; generator cannot self-approve),
EVOLVE/ORIGIN (30-entry seeded research catalog, SPDX license engine,
GitHub/arXiv discovery). Full detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## CI
Workflow content is at `ci/aadis-ci.yml`. Copy it to
`.github/workflows/aadis-ci.yml` to enable GitHub Actions (the API connector
used to push this repo cannot write workflow files).

## Safety boundaries
Defensive only, own/authorized infrastructure only. Anomaly score alone never
terminates critical infrastructure. Generated artifacts never auto-promote
past VERITAS. No live-memory modification or production binary rewriting.
No AI agent holds unrestricted infrastructure admin. See
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [SECURITY.md](SECURITY.md).

License: Apache-2.0.

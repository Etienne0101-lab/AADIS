# AADIS Deployment

## Local development
`python3 -m aadis serve` (127.0.0.1:8787). Bootstrap admin token prints once;
store it in a password manager. DB defaults to `aadis.db` (`--db`, `AADIS_DB`).

## Single-node container
`docker compose up -d aadis`. Read-only rootfs, all caps dropped, non-root,
healthcheck on `/health`. Put a TLS reverse proxy in front for any
non-localhost exposure; tokens are bearer credentials.

## Kubernetes / Helm / OpenTofu / Argo CD
- `kubectl apply -f infrastructure/kubernetes/aadis.yaml`
- `helm install aadis infrastructure/helm/aadis`
- OpenTofu: `infrastructure/terraform/main.tf` (kubernetes provider)
- Argo CD: `infrastructure/argocd/application.yaml` (selfHeal on, prune off)
v0.1.0 core is single-writer (sqlite PVC, replicas=1). HA requires the
Postgres backend (roadmap Phase B) — do not scale replicas before that.

## Optional scale-out services
`docker compose --profile scale up -d` starts Postgres, Valkey, NATS
JetStream, Qdrant as integration points. The v0.1.0 core does not yet use
them; they are provisioned for Phase B wiring and evaluation.

## Air-gapped
Core has zero dependencies: copy the repo, run with stock Python 3.11+.
Model router stays unconfigured => labeled local-deterministic analysis.
ORIGIN discovery degrades gracefully offline; seeded catalog works offline.

## Model configuration
`AADIS_MODEL_BASE_URL` (OpenAI-compatible, e.g. vLLM/Ollama),
`AADIS_MODEL_API_KEY`, `AADIS_MODEL` (default nvidia/nemotron-3.5-lightning),
`AADIS_MODEL_FALLBACK` (default minimax-m3.1-flash). Gemma is hard-excluded
by the router and will raise at startup if configured.

## Backup / restore / DR
`scripts/backup.sh` (db copy + report + sha256), `scripts/restore.sh`
(checksum-verified). Also export the recovery artifact
(`GET /api/autopoiesis/recovery`) and store it offline with the audit head.
Upgrade: back up, pull new version, run tests + lab, restart; schema creation
is idempotent in v0.1.x. Rollback: restore previous db + previous image/tag.

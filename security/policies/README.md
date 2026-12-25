# Security policies
Default policy set lives in `aadis/core.py` (Policy.DEFAULTS) and is enforced
in-process: safe-mode, mutation suspension, enforcement enablement, approval
tiers, critical-allowlist false-positive protection. Kubernetes admission
(Kyverno) and runtime (Tetragon/Falco/Cilium) policies are integration
points documented in docs/ARCHITECTURE.md — not claimed as running in v0.1.0.

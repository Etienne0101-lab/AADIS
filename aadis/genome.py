"""GENOME: mutagenic software engine — seeded config/topology diversification,
decoy generation, mutation registry with lineage, functional-equivalence
harness, first-class rollback. No live-memory modification, no production
binary rewriting: mutations are isolated candidates until VERITAS + policy."""
import copy, json, random, time
from .core import uid, now, sha256_text

BASE_CONFIG = {"service": "aadis-core", "replicas": 1, "port": 8787,
               "routes": ["/health", "/api/status", "/api/events"],
               "timeouts_ms": {"read": 5000, "write": 5000}, "features": {"sse": True}}

def diversify(base, seed):
    """Deterministic seeded diversification of approved configuration surface:
    port offset, route aliases, timeout jitter, replica count, header name.
    Functional contract (routes' canonical paths) is preserved."""
    rng = random.Random(seed)
    cfg = copy.deepcopy(base)
    cfg["port"] = base.get("port", 8787) + rng.randrange(0, 200)
    cfg["replicas"] = max(1, base.get("replicas", 1) + rng.choice([0, 0, 1]))
    cfg["timeouts_ms"] = {k: int(v * rng.uniform(0.8, 1.25)) for k, v in base.get("timeouts_ms", {}).items()}
    cfg["instance_header"] = rng.choice(["X-AADIS-Instance", "X-Node-Ref", "X-Cell-Id"])
    cfg["route_aliases"] = {r: r + rng.choice(["", "/v1", "-alt"]) for r in base.get("routes", [])}
    cfg["seed"] = seed
    return cfg

def decoy_config(seed):
    rng = random.Random(f"decoy:{seed}")
    return {"kind": "honeypot-decoy", "service": rng.choice(["legacy-admin", "backup-api", "metrics-old"]),
            "port": rng.randrange(8000, 9000), "banner": "deprecated service",
            "log_all_interactions": True, "seed": seed,
            "note": "decoy only; holds no credentials or production data"}

def functional_equivalence(base, mutated, probe=None):
    """Contract checks: canonical routes preserved, service identity same,
    timeouts within sane bounds, port valid. Optional probe fn(cfg)->dict
    compared between base and mutated for differential testing."""
    checks = [
        {"check": "service identity preserved", "ok": base.get("service") == mutated.get("service")},
        {"check": "canonical routes preserved",
         "ok": set(base.get("routes", [])) <= set(mutated.get("routes", [])) | set(mutated.get("route_aliases", {}))},
        {"check": "port valid", "ok": 1 <= mutated.get("port", 0) <= 65535},
        {"check": "timeouts sane", "ok": all(100 <= v <= 60000 for v in mutated.get("timeouts_ms", {}).values())},
    ]
    if probe is not None:
        checks.append({"check": "differential probe equal", "ok": probe(base) == probe(mutated)})
    return {"ok": all(c["ok"] for c in checks), "checks": checks}

class Genome:
    def __init__(self, core): self.core, self.s = core, core.store
    def mutate(self, base=None, seed=None, description="config diversification", parent=None):
        if not self.core.policy.get("mutation.enabled"):
            raise PermissionError("mutation suspended by policy")
        if self.core.policy.get("safe_mode"):
            raise PermissionError("safe-mode: mutation suspended")
        base = base or BASE_CONFIG
        seed = seed if seed is not None else uid("seed-")
        t0 = time.perf_counter()
        cfg = diversify(base, seed)
        equiv = functional_equivalence(base, cfg)
        perf = {"diversify_ms": round((time.perf_counter() - t0) * 1000, 3)}
        mid = uid("mut_")
        digest = sha256_text(json.dumps(cfg, sort_keys=True))
        build_info = {"seed": seed, "method": "seeded-config-diversification",
                      "reproducible": True, "base_digest": sha256_text(json.dumps(base, sort_keys=True))}
        self.s.ex("INSERT INTO mutations(id,parent,description,build_info,digest,tests,perf,"
                  "verification,history,rollback_ref,config,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (mid, parent, description, json.dumps(build_info), digest,
                   json.dumps(equiv), json.dumps(perf),
                   "passed" if equiv["ok"] else "failed",
                   json.dumps([{"ts": now(), "event": "created"}]),
                   parent or "base", json.dumps(cfg),
                   "candidate" if equiv["ok"] else "rejected", now()))
        self.s.audit("genome", "mutation.create", {"id": mid, "seed": seed, "equiv_ok": equiv["ok"]})
        return self.get(mid)
    def get(self, mid):
        r = self.s.one("SELECT * FROM mutations WHERE id=?", (mid,))
        if not r: return None
        d = dict(r)
        for k in ("build_info", "tests", "perf", "history", "config"): d[k] = json.loads(d[k])
        return d
    def list(self, limit=100):
        return [self.get(r["id"]) for r in
                self.s.all("SELECT id FROM mutations ORDER BY created_at DESC LIMIT ?", (limit,))]
    def promote(self, mid, actor="operator"):
        m = self.get(mid)
        if not m: raise KeyError(mid)
        if m["verification"] != "passed": raise PermissionError("unverified mutation cannot be promoted")
        prev = self.s.kv_get("genome:active")
        self.s.kv_set("genome:active", mid)
        hist = m["history"] + [{"ts": now(), "event": "promoted", "actor": actor, "previous": prev}]
        self.s.ex("UPDATE mutations SET status='active',history=?,rollback_ref=? WHERE id=?",
                  (json.dumps(hist), prev or "base", mid))
        self.s.audit(actor, "mutation.promote", {"id": mid, "previous": prev})
        return self.get(mid)
    def rollback(self, mid=None, actor="operator"):
        """First-class rollback: reactivate the rollback reference (or base)."""
        active = mid or self.s.kv_get("genome:active")
        if not active: return {"rolled_back": False, "reason": "no active mutation"}
        m = self.get(active)
        target = m["rollback_ref"] if m else "base"
        self.s.ex("UPDATE mutations SET status='rolled-back' WHERE id=?", (active,))
        self.s.kv_set("genome:active", None if target == "base" else target)
        if target != "base":
            self.s.ex("UPDATE mutations SET status='active' WHERE id=?", (target,))
        self.s.audit(actor, "mutation.rollback", {"from": active, "to": target})
        return {"rolled_back": True, "from": active, "to": target,
                "active_config": BASE_CONFIG if target == "base" else self.get(target)["config"]}
    def lineage(self, mid):
        chain, seen, cur = [], set(), mid
        while cur and cur != "base" and cur not in seen:
            seen.add(cur); m = self.get(cur)
            if not m: break
            chain.append({"id": m["id"], "parent": m["parent"], "status": m["status"],
                          "digest": m["digest"][:12]})
            cur = m["parent"] or m["rollback_ref"]
        return chain
    def decoy(self, seed=None):
        d = decoy_config(seed or uid("seed-"))
        self.s.audit("genome", "decoy.generate", {"service": d["service"], "port": d["port"]})
        return d

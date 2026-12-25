"""Autopoiesis Engine: desired-state reconciliation, drift classification
(expected / authorized / unauthorized / failure / compromise), bounded
self-repair with allowlisted commands only, circuit breakers, rollback,
immutable recovery-artifact export."""
import json, subprocess, urllib.request
from .core import now, sha256_text
from .innate import CircuitBreaker

# Only these restart commands may ever be executed by self-repair.
ALLOWED_RESTART = {"aadis-core": ["python3", "-m", "aadis", "serve", "--help"]}

class Autopoiesis:
    def __init__(self, core):
        self.core, self.s = core, core.store
        self.breakers = {}
        self.attempts = {}
    def set_desired(self, name, spec, actor="operator"):
        """spec: {endpoint, critical, config_content, authorized_change: bool}"""
        self.s.ex("INSERT INTO desired VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET spec=excluded.spec,updated_at=excluded.updated_at",
                  (name, json.dumps(spec), now()))
        if spec.get("config_content") is not None:
            self.core.trust.set_baseline(name, spec["config_content"], "desired-state baseline")
        self.core.registry.register(name, endpoint=spec.get("endpoint", ""),
                                    critical=bool(spec.get("critical")))
        self.s.audit(actor, "autopoiesis.desired.set", {"name": name})
        return {"name": name, "spec": spec}
    def desired(self):
        return {r["name"]: json.loads(r["spec"]) for r in self.s.all("SELECT * FROM desired")}
    def probe(self, name, spec, timeout=2):
        ep = spec.get("endpoint") or ""
        if ep.startswith("http"):
            try:
                with urllib.request.urlopen(ep, timeout=timeout) as r:
                    return {"name": name, "reachable": r.status < 500, "status_code": r.status}
            except Exception as e:
                return {"name": name, "reachable": False, "error": str(e)[:200]}
        svc = self.core.registry.get(name)
        return {"name": name, "reachable": bool(svc), "status": svc["status"] if svc else "unregistered"}
    def classify_drift(self, name, observed_config=None, probe_result=None):
        spec = self.desired().get(name, {})
        if probe_result is not None and not probe_result.get("reachable"):
            return "failure"
        if observed_config is not None and spec.get("config_content") is not None:
            if sha256_text(observed_config) == sha256_text(spec["config_content"]):
                return "expected"
            if spec.get("authorized_change"): return "authorized"
            # Unauthorized config change on a critical service = potential compromise.
            return "compromise" if spec.get("critical") else "unauthorized"
        return "expected"
    def reconcile(self, observed=None, execute_repairs=False):
        """One reconciliation pass. Repairs are bounded (max 3 attempts per
        service, circuit breaker) and only allowlisted commands execute."""
        observed = observed or {}
        report = []
        for name, spec in self.desired().items():
            pr = self.probe(name, spec)
            drift = self.classify_drift(name, observed.get(name), pr)
            entry = {"name": name, "probe": pr, "drift": drift, "action": "none"}
            if drift == "failure":
                entry["action"] = self._repair(name, execute_repairs)
            elif drift in ("unauthorized", "compromise"):
                self.core.bus.publish("autopoiesis", "drift.detected",
                                      "critical" if drift == "compromise" else "high",
                                      {"service": name, "drift": drift})
                self.core.incidents.open(f"Config drift ({drift}): {name}",
                                         "critical" if drift == "compromise" else "high",
                                         {"source": name})
                entry["action"] = "incident-opened; restore from baseline pending operator approval"
            report.append(entry)
        self.core.correlation.evaluate()
        self.s.audit("autopoiesis", "reconcile", {"services": len(report)})
        return report
    def _repair(self, name, execute):
        attempts = self.attempts.get(name, 0)
        if attempts >= 3: return "repair budget exhausted (bounded retries); escalate to operator"
        breaker = self.breakers.setdefault(name, CircuitBreaker(failure_threshold=3, reset_after=300))
        if breaker.state == "open": return "circuit breaker open; repair suspended"
        cmd = ALLOWED_RESTART.get(name)
        if not execute:
            return f"repair planned (dry-run): {' '.join(cmd) if cmd else 'no allowlisted command'}"
        if not cmd: return "no allowlisted restart command; operator action required"
        self.attempts[name] = attempts + 1
        try:
            breaker.call(subprocess.run, cmd, capture_output=True, timeout=10, check=True)
            return f"restart executed (attempt {attempts + 1}/3)"
        except Exception as e:
            return f"restart failed: {str(e)[:160]}"
    def recovery_artifact(self):
        """Immutable recovery export: desired state + baselines + audit head,
        content-addressed by sha256. Store offline / in object storage."""
        body = {"version": "0.1.0", "exported_at": now(), "desired": self.desired(),
                "baselines": self.core.trust.list(),
                "services": self.core.registry.list(),
                "audit_head": (self.s.one("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1") or {"hash": "GENESIS"})["hash"]}
        body["digest"] = sha256_text(json.dumps(body, sort_keys=True, default=str))
        self.s.audit("autopoiesis", "recovery.export", {"digest": body["digest"]})
        return body
    def diagnostics(self):
        h = self.core.health.check()
        return {"health": h, "desired_services": list(self.desired()),
                "repair_attempts": dict(self.attempts),
                "breakers": {k: v.state for k, v in self.breakers.items()},
                "audit_chain_ok": self.s.audit_verify()[0]}

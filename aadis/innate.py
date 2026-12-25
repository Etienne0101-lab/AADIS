"""Innate Immunity: deterministic rules over telemetry, real /proc scan,
policy-gated responses, circuit breaker, rate limiter, critical-allowlist
false-positive protection. eBPF (Cilium/Tetragon/Falco) is a documented
integration point (docs/ARCHITECTURE.md), not claimed as running here."""
import json, os, re, time
from .core import uid, now

class CircuitBreaker:
    def __init__(self, failure_threshold=5, reset_after=60):
        self.threshold, self.reset_after = failure_threshold, reset_after
        self.failures, self.opened_at = 0, None
    @property
    def state(self):
        if self.opened_at is None: return "closed"
        return "half-open" if now() - self.opened_at > self.reset_after else "open"
    def call(self, fn, *a, **kw):
        if self.state == "open": raise RuntimeError("circuit breaker open")
        try:
            r = fn(*a, **kw); self.failures = 0; self.opened_at = None; return r
        except Exception:
            self.failures += 1
            if self.failures >= self.threshold: self.opened_at = now()
            raise

class RateLimiter:
    def __init__(self, limit=120, window=60):
        self.limit, self.window, self.hits = limit, window, {}
    def allow(self, key):
        t = now(); bucket = [x for x in self.hits.get(key, []) if t - x < self.window]
        if len(bucket) >= self.limit:
            self.hits[key] = bucket; return False
        bucket.append(t); self.hits[key] = bucket; return True

# Deterministic rules: (id, field, regex, severity, suggested response)
RULES = [
    ("INN-001", "cmdline", r"\b(curl|wget)\b.*\|\s*(sh|bash)\b", "critical", "quarantine"),
    ("INN-002", "cmdline", r"\b(chmod\s+777|nc\s+-[el]|/dev/tcp/)\b", "high", "isolate"),
    ("INN-003", "cmdline", r"\b(minerd|xmrig|cryptonight)\b", "high", "terminate"),
    ("INN-004", "path", r"^/(etc/(passwd|shadow)|root/\.ssh)/?", "high", "isolate"),
    ("INN-005", "event", r"privilege_escalation|setuid|cap_setuid", "critical", "isolate"),
    ("INN-006", "event", r"config_tamper|baseline_mismatch", "high", "restore"),
    ("INN-007", "remote", r"^(?!10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.).*:4444$", "high", "isolate"),
    ("INN-008", "cmdline", r"\b(base64\s+-d|python3?\s+-c\s+.*socket)\b", "medium", "quarantine"),
]
RESPONSES = {"isolate", "quarantine", "revoke", "restore", "replace", "terminate"}
# Only these local actions are ever executed in-process; the rest are recorded
# as policy-gated intents for the enforcement plane (K8s/eBPF) to execute.
EXECUTABLE_LOCAL = {"revoke", "restore"}

class Innate:
    def __init__(self, core):
        self.core, self.s = core, core.store
        self.breaker = CircuitBreaker()
        self.limiter = RateLimiter()
    def scan_processes(self, proc="/proc"):
        """Real Linux process scan via /proc. Returns [] where /proc absent."""
        out = []
        if not os.path.isdir(proc): return out
        for pid in os.listdir(proc):
            if not pid.isdigit(): continue
            try:
                with open(f"{proc}/{pid}/cmdline", "rb") as f:
                    cmd = f.read().replace(b"\0", b" ").decode(errors="replace").strip()
                with open(f"{proc}/{pid}/status") as f:
                    status = f.read()
                uid_m = re.search(r"^Uid:\s+(\d+)", status, re.M)
                out.append({"pid": int(pid), "cmdline": cmd,
                            "uid": int(uid_m.group(1)) if uid_m else None})
            except (OSError, PermissionError):
                continue
        return out
    def evaluate(self, telemetry):
        """telemetry: dict with any of cmdline/path/event/remote/service/anomaly_score."""
        findings = []
        for rid, field, pattern, sev, response in RULES:
            val = str(telemetry.get(field, ""))
            if val and re.search(pattern, val, re.I):
                findings.append({"rule": rid, "field": field, "severity": sev,
                                 "response": response, "evidence": val[:200]})
        return findings
    def ingest(self, telemetry, source="innate"):
        if not self.limiter.allow(source):
            return {"accepted": False, "reason": "rate-limited", "findings": []}
        findings = self.evaluate(telemetry)
        target = telemetry.get("service") or telemetry.get("target") or "unknown"
        for f in findings:
            self.core.bus.publish(source, "innate.violation", f["severity"],
                                  {**f, "target": target})
        actions = [self.respond(f["response"], target, telemetry) for f in findings]
        self.core.correlation.evaluate()
        return {"accepted": True, "findings": findings, "actions": actions}
    def respond(self, kind, target, telemetry=None):
        if kind not in RESPONSES: raise ValueError(f"unknown response {kind}")
        telemetry = telemetry or {}
        critical = self.core.registry.is_critical(target)
        allowed, reason = self.core.policy.enforcement_allowed(
            kind, target, critical=critical, anomaly_score=telemetry.get("anomaly_score"))
        # Deterministic rule hit on critical infra: isolate/quarantine allowed,
        # terminate is not (false-positive protection).
        if critical and kind == "terminate":
            allowed, reason = False, "critical-allowlist: terminate blocked, isolate instead"
        status = "recorded-intent"
        if not allowed:
            status = "blocked-by-policy"
        elif kind in EXECUTABLE_LOCAL:
            status = self._execute_local(kind, target, telemetry)
        aid = uid("act_")
        self.s.ex("INSERT INTO actions VALUES(?,?,?,?,?,?)",
                  (aid, now(), kind, target, status,
                   json.dumps({"reason": reason, "critical": critical})))
        self.s.audit("innate", f"response.{kind}", {"target": target, "status": status, "reason": reason})
        return {"id": aid, "kind": kind, "target": target, "status": status, "reason": reason}
    def _execute_local(self, kind, target, telemetry):
        if kind == "revoke":
            comp = telemetry.get("component_id")
            if comp: self.core.identity.revoke(comp); return "executed"
            return "recorded-intent"
        if kind == "restore":
            # Restore = re-assert baseline known-good marker; content restore is
            # performed by autopoiesis reconciliation from recovery artifacts.
            self.core.bus.publish("innate", "restore.requested", "info", {"target": target})
            return "executed"
        return "recorded-intent"
    def actions(self, limit=100):
        return [{**dict(r), "detail": json.loads(r["detail"])}
                for r in self.s.all("SELECT * FROM actions ORDER BY ts DESC LIMIT ?", (limit,))]

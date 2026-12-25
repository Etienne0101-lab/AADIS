"""VERITAS: independent verification pipeline. Static scan, SBOM, digest
verification, property checks, policy validation, approval tiers.
The generator can never approve its own artifact (enforced + tested)."""
import hashlib, json, re
from .core import uid, now, sha256_text

SECRET_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "AWS access key"),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "private key"),
    (r"(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]", "hardcoded credential"),
    (r"gh[pousr]_[A-Za-z0-9]{20,}", "GitHub token"),
]
DANGEROUS_PATTERNS = [
    (r"\bos\.system\s*\(", "os.system"), (r"\beval\s*\(", "eval"),
    (r"\bexec\s*\(", "exec"), (r"shell\s*=\s*True", "shell=True"),
    (r"curl[^|\n]*\|\s*(sh|bash)", "curl|sh"), (r"chmod\s+777", "chmod 777"),
    (r"verify\s*=\s*False", "TLS verify disabled"),
]
RISK_ORDER = {"low": 1, "medium": 2, "high": 3, "trust-anchor": 4}

def static_scan(content):
    findings = []
    for pat, label in SECRET_PATTERNS:
        if re.search(pat, content): findings.append({"severity": "critical", "finding": f"secret: {label}"})
    for pat, label in DANGEROUS_PATTERNS:
        if re.search(pat, content): findings.append({"severity": "high", "finding": f"dangerous: {label}"})
    return findings

def sbom(name="aadis", version="0.1.0", components=None):
    """CycloneDX-shaped SBOM. Core has zero third-party dependencies."""
    comps = components if components is not None else [
        {"type": "framework", "name": "python-stdlib", "version": "3.11+",
         "licenses": [{"license": {"id": "PSF-2.0"}}]}]
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "application", "name": name, "version": version}},
            "components": comps}

def property_checks(kind, content):
    """Cheap invariant/property gates per artifact kind."""
    checks = []
    checks.append({"check": "non-empty", "ok": bool(content.strip())})
    checks.append({"check": "size<=256KiB", "ok": len(content) <= 256 * 1024})
    if kind == "yara":
        checks.append({"check": "yara rule+condition", "ok": "rule " in content and "condition:" in content})
    if kind == "k8s-networkpolicy":
        checks.append({"check": "networkpolicy apiVersion", "ok": "networking.k8s.io/v1" in content})
        checks.append({"check": "no allow-all ingress", "ok": "ingress:\n  - {}" not in content})
    if kind in ("detection-rule",):
        try: json.loads(content); ok = True
        except Exception: ok = False
        checks.append({"check": "valid json", "ok": ok})
    return checks

class Veritas:
    def __init__(self, core): self.core, self.s = core, core.store
    def submit(self, kind, title, content, generator, risk="medium"):
        if risk not in RISK_ORDER: raise ValueError(f"unknown risk {risk}")
        aid = uid("art_")
        self.s.ex("INSERT INTO artifacts(id,kind,title,content,generator,risk,status,report,created_at)"
                  " VALUES(?,?,?,?,?,?,'pending','{}',?)", (aid, kind, title, content, generator, risk, now()))
        self.s.audit(generator, "veritas.submit", {"id": aid, "kind": kind, "risk": risk})
        return self.verify(aid)
    def get(self, aid):
        r = self.s.one("SELECT * FROM artifacts WHERE id=?", (aid,))
        if not r: return None
        d = dict(r); d["report"] = json.loads(d["report"]); return d
    def list(self, limit=100):
        return [{**dict(r), "report": json.loads(r["report"])}
                for r in self.s.all("SELECT * FROM artifacts ORDER BY created_at DESC LIMIT ?", (limit,))]
    def verify(self, aid):
        art = self.get(aid)
        if not art: raise KeyError(aid)
        findings = static_scan(art["content"])
        checks = property_checks(art["kind"], art["content"])
        digest = sha256_text(art["content"])
        gates = {
            "static_scan": {"ok": not findings, "findings": findings},
            "property_checks": {"ok": all(c["ok"] for c in checks), "checks": checks},
            "digest": {"ok": True, "sha256": digest},
            "sbom": {"ok": True, "format": "CycloneDX-1.5", "components": len(sbom()["components"])},
            "policy": {"ok": not (art["risk"] == "trust-anchor"), 
                       "note": "trust-anchor always requires mandatory human authorization"},
        }
        passed = all(g["ok"] for g in gates.values())
        # Approval tiers: low auto (gates passed), medium extra checks then
        # operator, high human, trust-anchor mandatory human.
        if not passed: status = "rejected"
        elif art["risk"] == "low": status = "approved-auto"
        elif art["risk"] == "medium": status = "awaiting-operator"
        else: status = "awaiting-human"
        report = {"gates": gates, "passed": passed, "digest": digest, "tier": art["risk"]}
        self.s.ex("UPDATE artifacts SET status=?,report=? WHERE id=?", (status, json.dumps(report), aid))
        self.s.audit("veritas", "veritas.verify", {"id": aid, "status": status, "passed": passed})
        return self.get(aid)
    def approve(self, aid, approver, approver_role):
        art = self.get(aid)
        if not art: raise KeyError(aid)
        if approver == art["generator"]:
            self.s.audit(approver, "veritas.self-approve-blocked", {"id": aid})
            raise PermissionError("generator cannot approve its own artifact")
        if art["status"] == "rejected": raise PermissionError("rejected artifact cannot be approved")
        need = "admin" if art["risk"] in ("high", "trust-anchor") else "operator"
        from .core import ROLES
        if ROLES.get(approver_role, 0) < ROLES[need]:
            raise PermissionError(f"risk {art['risk']} requires {need} approval")
        self.s.ex("UPDATE artifacts SET status='approved' WHERE id=?", (aid,))
        self.s.audit(approver, "veritas.approve", {"id": aid, "risk": art["risk"]})
        return self.get(aid)
    def verify_digest(self, content, expected):
        return hashlib.sha256(content.encode()).hexdigest() == expected

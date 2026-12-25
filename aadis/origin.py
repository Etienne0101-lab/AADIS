"""ORIGIN + EVOLVE: research catalog, SPDX license classifier, scoring,
GitHub/arXiv discovery (urllib, rate-limit aware, offline-safe), comparison
matrix, gap analysis. Nothing auto-integrates into production."""
import json, re, urllib.request, urllib.parse

GH = "https://github.com/"
SEED_CATALOG = [
    ("Cilium", GH+"cilium/cilium", "Apache-2.0", "innate", "ADOPT", "eBPF networking/security enforcement"),
    ("Tetragon", GH+"cilium/tetragon", "Apache-2.0", "innate", "ADOPT", "eBPF runtime observability/enforcement"),
    ("Falco", GH+"falcosecurity/falco", "Apache-2.0", "innate", "ADAPT", "syscall runtime security rules"),
    ("Kyverno", GH+"kyverno/kyverno", "Apache-2.0", "veritas", "ADOPT", "K8s policy validation gates"),
    ("Sigstore Cosign", GH+"sigstore/cosign", "Apache-2.0", "veritas", "ADOPT", "artifact signing/verification"),
    ("Trivy", GH+"aquasecurity/trivy", "Apache-2.0", "veritas", "ADOPT", "container/dependency scanning"),
    ("Syft", GH+"anchore/syft", "Apache-2.0", "veritas", "ADOPT", "SBOM generation"),
    ("Grype", GH+"anchore/grype", "Apache-2.0", "veritas", "ADOPT", "vuln scanning vs SBOM"),
    ("Semgrep", GH+"semgrep/semgrep", "LGPL-2.1", "veritas", "ADAPT", "static analysis; LGPL boundary review"),
    ("Z3", GH+"Z3Prover/z3", "MIT", "veritas", "ADOPT", "SMT solver for formal checks"),
    ("AFL++", GH+"AFLplusplus/AFLplusplus", "Apache-2.0", "veritas", "ADAPT", "coverage-guided fuzzing, isolated lab"),
    ("KLEE", GH+"klee/klee", "NCSA", "veritas", "RESEARCH", "symbolic execution research track"),
    ("NATS JetStream", GH+"nats-io/nats-server", "Apache-2.0", "core", "ADOPT", "event backbone at scale"),
    ("Qdrant", GH+"qdrant/qdrant", "Apache-2.0", "memory", "ADOPT", "vector memory / semantic search"),
    ("Neo4j", GH+"neo4j/neo4j", "GPL-3.0", "memory", "ADAPT", "knowledge graph; GPL network boundary only"),
    ("PostgreSQL", GH+"postgres/postgres", "PostgreSQL", "core", "ADOPT", "production relational store"),
    ("Redis", GH+"redis/redis", "RSALv2", "core", "ADAPT", "source-available; evaluate Valkey alternative"),
    ("Valkey", GH+"valkey-io/valkey", "BSD-3-Clause", "core", "ADOPT", "permissive Redis-compatible cache"),
    ("vLLM", GH+"vllm-project/vllm", "Apache-2.0", "adaptive", "ADOPT", "local model serving, OpenAI-compatible"),
    ("Ollama", GH+"ollama/ollama", "MIT", "adaptive", "ADOPT", "local model runtime"),
    ("Argo CD", GH+"argoproj/argo-cd", "Apache-2.0", "autopoiesis", "ADOPT", "GitOps desired-state reconciliation"),
    ("OpenTofu", GH+"opentofu/opentofu", "MPL-2.0", "autopoiesis", "ADOPT", "infrastructure as code"),
    ("Prometheus", GH+"prometheus/prometheus", "Apache-2.0", "observability", "ADOPT", "metrics"),
    ("Grafana", GH+"grafana/grafana", "AGPL-3.0", "observability", "ADAPT", "dashboards; AGPL separate service only"),
    ("OpenTelemetry", GH+"open-telemetry/opentelemetry-collector", "Apache-2.0", "observability", "ADOPT", "telemetry pipeline"),
    ("YARA", GH+"VirusTotal/yara", "BSD-3-Clause", "adaptive", "ADOPT", "generated-signature matching"),
    ("Wazuh", GH+"wazuh/wazuh", "GPL-2.0", "innate", "RESEARCH", "HIDS reference; GPL boundary"),
    ("DEAP", GH+"DEAP/deap", "LGPL-3.0", "evolve", "RESEARCH", "evolutionary computation"),
    ("AADIS Genome", GH+"Etienne0101-lab/AADIS", "Apache-2.0", "genome", "BUILD", "verified diversification: original"),
    ("AADIS Memory", GH+"Etienne0101-lab/AADIS", "Apache-2.0", "memory", "BUILD", "immunological memory w/ poison guard: original"),
]
LICENSE_CLASS = {
    "MIT": "permissive", "Apache-2.0": "permissive", "BSD-2-Clause": "permissive",
    "BSD-3-Clause": "permissive", "PostgreSQL": "permissive", "NCSA": "permissive",
    "MPL-2.0": "weak-copyleft", "LGPL-2.1": "weak-copyleft", "LGPL-3.0": "weak-copyleft",
    "GPL-2.0": "strong-copyleft", "GPL-3.0": "strong-copyleft",
    "AGPL-3.0": "network-copyleft", "RSALv2": "source-available", "SSPL-1.0": "source-available",
}
SUBSYSTEMS = ["core", "innate", "adaptive", "genome", "autopoiesis", "memory",
              "veritas", "evolve", "origin", "edge", "observability", "admin"]

def classify_license(spdx):
    parts = re.split(r"\s+(?:AND|OR|WITH)\s+|\(|\)", spdx or "")
    classes = [LICENSE_CLASS.get(p.strip(), "unknown") for p in parts if p.strip()]
    if not classes: return "unknown"
    for rank in ("network-copyleft", "strong-copyleft", "source-available",
                 "weak-copyleft", "unknown", "permissive"):
        if rank in classes: return rank
    return classes[0]

def license_compatible(spdx, target="Apache-2.0"):
    cls = classify_license(spdx)
    if cls == "permissive":
        return {"compatible": True, "class": cls, "action": "adopt with attribution"}
    if cls == "weak-copyleft":
        return {"compatible": True, "class": cls, "action": "separate component; preserve license files"}
    if cls in ("strong-copyleft", "network-copyleft"):
        return {"compatible": False, "class": cls, "action": "do not embed; network-service boundary, legal review"}
    if cls == "source-available":
        return {"compatible": False, "class": cls, "action": "source-available restrictions; prefer permissive alternative"}
    return {"compatible": False, "class": cls, "action": "unknown license: human legal review"}

def score_repo(meta):
    s = 0.0
    if meta.get("license") and classify_license(meta["license"]) == "permissive": s += 0.25
    if meta.get("security_policy"): s += 0.20
    if meta.get("recent_commits"): s += 0.20
    if meta.get("releases"): s += 0.15
    if meta.get("docs"): s += 0.10
    s += min(0.10, (meta.get("stars", 0) or 0) / 100000)
    return round(min(1.0, s), 3)

class Origin:
    def __init__(self, core): self.core, self.s = core, core.store
    def seed(self):
        for name, url, lic, sub, cls, why in SEED_CATALOG:
            meta = {"license": lic, "security_policy": True, "recent_commits": True,
                    "releases": True, "docs": True}
            self.s.ex("INSERT INTO catalog VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
                      "url=excluded.url,license=excluded.license,subsystem=excluded.subsystem,"
                      "classification=excluded.classification,rationale=excluded.rationale,score=excluded.score",
                      (name, url, lic, sub, cls, why, score_repo(meta), json.dumps(meta)))
        self.s.audit("origin", "catalog.seed", {"entries": len(SEED_CATALOG)})
        return len(SEED_CATALOG)
    def catalog(self, subsystem=None, classification=None):
        sql, args = "SELECT * FROM catalog WHERE 1=1", []
        if subsystem: sql += " AND subsystem=?"; args.append(subsystem)
        if classification: sql += " AND classification=?"; args.append(classification)
        return [{**dict(r), "license_class": classify_license(r["license"]),
                 "compatibility": license_compatible(r["license"])}
                for r in self.s.all(sql + " ORDER BY subsystem,score DESC", args)]
    def license_matrix(self):
        return [{"name": c["name"], "spdx": c["license"], "class": c["license_class"],
                 **c["compatibility"]} for c in self.catalog()]
    def comparison_matrix(self):
        out = {}
        for c in self.catalog():
            out.setdefault(c["subsystem"], []).append(
                {"name": c["name"], "classification": c["classification"],
                 "license": c["license"], "score": c["score"]})
        return out
    def gap_analysis(self):
        covered = {c["subsystem"] for c in self.catalog()
                   if c["classification"] in ("ADOPT", "ADAPT", "BUILD")}
        return {"covered": sorted(covered),
                "gaps": [s for s in SUBSYSTEMS if s not in covered],
                "build_required": [c["name"] for c in self.catalog(classification="BUILD")],
                "legal_review": [c["name"] for c in self.catalog()
                                 if not c["compatibility"]["compatible"]]}
    def discover_github(self, query, limit=10, timeout=10):
        url = "https://api.github.com/search/repositories?" + urllib.parse.urlencode(
            {"q": query, "per_page": min(limit, 30), "sort": "stars"})
        req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                                   "User-Agent": "AADIS-ORIGIN/0.1"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                remaining = r.headers.get("X-RateLimit-Remaining")
                data = json.loads(r.read())
            return {"source": "github", "rate_limit_remaining": remaining,
                    "results": [{"name": i["full_name"], "url": i["html_url"],
                                 "license": (i.get("license") or {}).get("spdx_id"),
                                 "stars": i.get("stargazers_count"),
                                 "language": i.get("language")} for i in data.get("items", [])]}
        except Exception as e:
            return {"source": "github", "offline": True, "error": str(e)[:200], "results": []}
    def discover_arxiv(self, query, limit=5, timeout=10):
        url = "https://export.arxiv.org/api/query?" + urllib.parse.urlencode(
            {"search_query": "all:" + query, "max_results": limit})
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:
                xml = r.read().decode(errors="replace")
            titles = re.findall(r"<entry>.*?<title>(.*?)</title>", xml, re.S)
            return {"source": "arxiv", "results": [{"title": " ".join(t.split())} for t in titles]}
        except Exception as e:
            return {"source": "arxiv", "offline": True, "error": str(e)[:200], "results": []}
    def propose_integration(self, name):
        rows = [c for c in self.catalog() if c["name"].lower() == name.lower()]
        if not rows: raise KeyError(name)
        c = rows[0]
        return {"name": c["name"], "subsystem": c["subsystem"], "classification": c["classification"],
                "license": c["compatibility"], "rationale": c["rationale"],
                "gates_required": ["license review", "VERITAS security scan",
                                   "compatibility test", "human approval before production"],
                "auto_integrate": False}

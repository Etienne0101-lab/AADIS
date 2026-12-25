"""Immunological Memory: innate/adaptive/evolutionary domains, knowledge
graph, provenance/confidence/expiry, verified-vs-observation-vs-hypothesis
separation, poison guard (corroboration required before trust)."""
import json
from .core import uid, now

DOMAINS = {"innate", "adaptive", "evolutionary"}
EPISTEMIC = {"verified", "observation", "hypothesis"}
CORROBORATION_REQUIRED = 3

class Memory:
    def __init__(self, core): self.core, self.s = core, core.store
    def store(self, domain, kind, title, body="", epistemic="observation",
              confidence=0.5, provenance="unknown", ttl_seconds=None):
        if domain not in DOMAINS: raise ValueError(f"unknown domain {domain}")
        if epistemic not in EPISTEMIC: raise ValueError(f"unknown epistemic {epistemic}")
        if not 0.0 <= confidence <= 1.0: raise ValueError("confidence must be 0..1")
        # Poison guard: only verified facts with high confidence start trusted.
        trusted = 1 if (epistemic == "verified" and confidence >= 0.9) else 0
        mid = uid("mem_")
        self.s.ex("INSERT INTO memory_items VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                  (mid, domain, kind, title, body, epistemic, confidence, provenance,
                   0, trusted, now(), now() + ttl_seconds if ttl_seconds else None))
        self.kg_add(mid, domain, title)
        return self.get(mid)
    def get(self, mid):
        r = self.s.one("SELECT * FROM memory_items WHERE id=?", (mid,))
        return dict(r) if r else None
    def corroborate(self, mid, source):
        """Independent corroboration; trust granted only at threshold, and
        never for hypotheses (they must first be re-classified by evidence)."""
        item = self.get(mid)
        if not item: raise KeyError(mid)
        n = item["corroborations"] + 1
        trusted = 1 if (n >= CORROBORATION_REQUIRED and item["epistemic"] != "hypothesis") else item["trusted"]
        self.s.ex("UPDATE memory_items SET corroborations=?,trusted=? WHERE id=?", (n, trusted, mid))
        self.s.audit("memory", "memory.corroborate", {"id": mid, "source": source, "n": n, "trusted": bool(trusted)})
        return self.get(mid)
    def promote_to_verified(self, mid, evidence, actor="operator"):
        self.s.ex("UPDATE memory_items SET epistemic='verified' WHERE id=?", (mid,))
        self.s.audit(actor, "memory.promote", {"id": mid, "evidence": evidence})
        return self.get(mid)
    def query(self, domain=None, trusted_only=False, include_expired=False, limit=100):
        sql, args = "SELECT * FROM memory_items WHERE 1=1", []
        if domain: sql += " AND domain=?"; args.append(domain)
        if trusted_only: sql += " AND trusted=1"
        if not include_expired: sql += " AND (expires_at IS NULL OR expires_at>?)"; args.append(now())
        sql += " ORDER BY created_at DESC LIMIT ?"; args.append(limit)
        return [dict(r) for r in self.s.all(sql, args)]
    def expire(self):
        cur = self.s.ex("DELETE FROM memory_items WHERE expires_at IS NOT NULL AND expires_at<?", (now(),))
        return cur.rowcount
    # --- knowledge graph ---
    def kg_add(self, node_id, kind, label, meta=None):
        self.s.ex("INSERT INTO kg_nodes VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET label=excluded.label",
                  (node_id, kind, label, json.dumps(meta or {})))
    def kg_link(self, src, dst, rel):
        self.s.ex("INSERT OR IGNORE INTO kg_edges VALUES(?,?,?)", (src, dst, rel))
    def kg_neighbors(self, node_id):
        rows = self.s.all("""SELECT e.rel,n.* FROM kg_edges e JOIN kg_nodes n ON n.id=e.dst WHERE e.src=?
                             UNION SELECT e.rel,n.* FROM kg_edges e JOIN kg_nodes n ON n.id=e.src WHERE e.dst=?""",
                          (node_id, node_id))
        return [dict(r) for r in rows]
    def kg_export(self):
        return {"nodes": [dict(r) for r in self.s.all("SELECT * FROM kg_nodes")],
                "edges": [dict(r) for r in self.s.all("SELECT * FROM kg_edges")]}
    def stats(self):
        out = {}
        for d in DOMAINS:
            r = self.s.one("SELECT COUNT(*) c, SUM(trusted) t FROM memory_items WHERE domain=?", (d,))
            out[d] = {"total": r["c"], "trusted": r["t"] or 0}
        return out

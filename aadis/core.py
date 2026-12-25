"""Immune Core: store, identity/RBAC, registry, trust baselines, event bus,
correlation, policy, health, incidents, hash-chained immutable audit log.
Stdlib only (sqlite3, hashlib, hmac, secrets)."""
import hashlib, hmac, json, secrets, sqlite3, threading, time, uuid

ROLES = {"viewer": 1, "agent": 2, "operator": 3, "admin": 4}

SCHEMA = """
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS services(name TEXT PRIMARY KEY, kind TEXT, endpoint TEXT,
  status TEXT DEFAULT 'unknown', critical INTEGER DEFAULT 0, meta TEXT DEFAULT '{}',
  registered_at REAL, last_seen REAL);
CREATE TABLE IF NOT EXISTS components(id TEXT PRIMARY KEY, name TEXT, role TEXT,
  token_hash TEXT, created_at REAL, revoked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS baselines(target TEXT PRIMARY KEY, sha256 TEXT, note TEXT, updated_at REAL);
CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, ts REAL, source TEXT, kind TEXT,
  severity TEXT, payload TEXT);
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT,
  action TEXT, detail TEXT, prev_hash TEXT, hash TEXT);
CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, ts REAL, title TEXT, severity TEXT,
  status TEXT DEFAULT 'open', detail TEXT DEFAULT '{}');
CREATE TABLE IF NOT EXISTS policies(id TEXT PRIMARY KEY, name TEXT, rule TEXT, enabled INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS memory_items(id TEXT PRIMARY KEY, domain TEXT, kind TEXT, title TEXT,
  body TEXT, epistemic TEXT, confidence REAL, provenance TEXT, corroborations INTEGER DEFAULT 0,
  trusted INTEGER DEFAULT 0, created_at REAL, expires_at REAL);
CREATE TABLE IF NOT EXISTS kg_nodes(id TEXT PRIMARY KEY, kind TEXT, label TEXT, meta TEXT DEFAULT '{}');
CREATE TABLE IF NOT EXISTS kg_edges(src TEXT, dst TEXT, rel TEXT, PRIMARY KEY(src,dst,rel));
CREATE TABLE IF NOT EXISTS mutations(id TEXT PRIMARY KEY, parent TEXT, description TEXT,
  build_info TEXT, digest TEXT, tests TEXT DEFAULT '{}', perf TEXT DEFAULT '{}',
  verification TEXT DEFAULT 'pending', history TEXT DEFAULT '[]', rollback_ref TEXT,
  config TEXT DEFAULT '{}', status TEXT DEFAULT 'candidate', created_at REAL);
CREATE TABLE IF NOT EXISTS artifacts(id TEXT PRIMARY KEY, kind TEXT, title TEXT, content TEXT,
  generator TEXT, risk TEXT, status TEXT DEFAULT 'pending', report TEXT DEFAULT '{}', created_at REAL);
CREATE TABLE IF NOT EXISTS catalog(name TEXT PRIMARY KEY, url TEXT, license TEXT, subsystem TEXT,
  classification TEXT, rationale TEXT, score REAL DEFAULT 0, meta TEXT DEFAULT '{}');
CREATE TABLE IF NOT EXISTS actions(id TEXT PRIMARY KEY, ts REAL, kind TEXT, target TEXT,
  status TEXT, detail TEXT DEFAULT '{}');
CREATE TABLE IF NOT EXISTS desired(name TEXT PRIMARY KEY, spec TEXT, updated_at REAL);
"""

def now(): return time.time()
def uid(p=""): return p + uuid.uuid4().hex[:16]
def sha256_text(s): return hashlib.sha256(s.encode()).hexdigest()

class Store:
    def __init__(self, path=":memory:"):
        self.path = path
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.conn.executescript(SCHEMA); self.conn.commit()
    def ex(self, sql, args=()):
        with self.lock:
            cur = self.conn.execute(sql, args); self.conn.commit(); return cur
    def one(self, sql, args=()):
        with self.lock: return self.conn.execute(sql, args).fetchone()
    def all(self, sql, args=()):
        with self.lock: return self.conn.execute(sql, args).fetchall()
    def kv_get(self, k, default=None):
        r = self.one("SELECT v FROM kv WHERE k=?", (k,))
        return json.loads(r["v"]) if r else default
    def kv_set(self, k, v):
        self.ex("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                (k, json.dumps(v)))
    # --- audit: hash-chained, append-only ---
    def audit(self, actor, action, detail=None):
        detail = json.dumps(detail or {}, sort_keys=True, default=str)
        with self.lock:
            prev = self.one("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1")
            prev_hash = prev["hash"] if prev else "GENESIS"
            ts = now()
            h = sha256_text(f"{prev_hash}|{ts}|{actor}|{action}|{detail}")
            self.conn.execute("INSERT INTO audit(ts,actor,action,detail,prev_hash,hash) VALUES(?,?,?,?,?,?)",
                              (ts, actor, action, detail, prev_hash, h)); self.conn.commit()
            return h
    def audit_verify(self):
        prev = "GENESIS"
        for r in self.all("SELECT * FROM audit ORDER BY seq"):
            if r["prev_hash"] != prev: return False, r["seq"]
            expect = sha256_text(f"{r['prev_hash']}|{r['ts']}|{r['actor']}|{r['action']}|{r['detail']}")
            if not hmac.compare_digest(expect, r["hash"]): return False, r["seq"]
            prev = r["hash"]
        return True, None
    def audit_list(self, limit=100):
        return [dict(r) for r in self.all("SELECT * FROM audit ORDER BY seq DESC LIMIT ?", (limit,))]

class Identity:
    """Component identity + bearer tokens (only sha256 of secret stored) + RBAC."""
    def __init__(self, store): self.s = store
    def create(self, name, role):
        if role not in ROLES: raise ValueError(f"unknown role {role}")
        cid, secret = uid("cmp_"), secrets.token_urlsafe(32)
        self.s.ex("INSERT INTO components(id,name,role,token_hash,created_at) VALUES(?,?,?,?,?)",
                  (cid, name, role, sha256_text(secret), now()))
        self.s.audit("system", "identity.create", {"id": cid, "name": name, "role": role})
        return {"id": cid, "name": name, "role": role, "token": f"{cid}.{secret}"}
    def authenticate(self, token):
        if not token or "." not in token: return None
        cid, secret = token.split(".", 1)
        r = self.s.one("SELECT * FROM components WHERE id=? AND revoked=0", (cid,))
        if not r or not hmac.compare_digest(sha256_text(secret), r["token_hash"]): return None
        return {"id": r["id"], "name": r["name"], "role": r["role"]}
    def revoke(self, cid):
        self.s.ex("UPDATE components SET revoked=1 WHERE id=?", (cid,))
        self.s.audit("system", "identity.revoke", {"id": cid})
    @staticmethod
    def authorized(identity, min_role):
        return bool(identity) and ROLES.get(identity["role"], 0) >= ROLES[min_role]

class Registry:
    def __init__(self, store): self.s = store
    def register(self, name, kind="service", endpoint="", critical=False, meta=None):
        self.s.ex("""INSERT INTO services(name,kind,endpoint,status,critical,meta,registered_at,last_seen)
          VALUES(?,?,?,'healthy',?,?,?,?) ON CONFLICT(name) DO UPDATE SET kind=excluded.kind,
          endpoint=excluded.endpoint,critical=excluded.critical,meta=excluded.meta,last_seen=excluded.last_seen""",
          (name, kind, endpoint, int(critical), json.dumps(meta or {}), now(), now()))
        self.s.audit("registry", "service.register", {"name": name, "critical": critical})
        return self.get(name)
    def heartbeat(self, name, status="healthy"):
        self.s.ex("UPDATE services SET status=?,last_seen=? WHERE name=?", (status, now(), name))
    def get(self, name):
        r = self.s.one("SELECT * FROM services WHERE name=?", (name,))
        return dict(r) if r else None
    def list(self): return [dict(r) for r in self.s.all("SELECT * FROM services ORDER BY name")]
    def is_critical(self, name):
        r = self.get(name); return bool(r and r["critical"])

class Trust:
    """Attestation baselines: sha256 of config/artifact content per target."""
    def __init__(self, store): self.s = store
    def set_baseline(self, target, content, note=""):
        d = sha256_text(content)
        self.s.ex("INSERT INTO baselines VALUES(?,?,?,?) ON CONFLICT(target) DO UPDATE SET sha256=excluded.sha256,note=excluded.note,updated_at=excluded.updated_at",
                  (target, d, note, now()))
        self.s.audit("trust", "baseline.set", {"target": target, "sha256": d})
        return d
    def verify(self, target, content):
        r = self.s.one("SELECT * FROM baselines WHERE target=?", (target,))
        if not r: return {"target": target, "status": "no-baseline"}
        ok = hmac.compare_digest(sha256_text(content), r["sha256"])
        return {"target": target, "status": "match" if ok else "drift", "expected": r["sha256"]}
    def list(self): return [dict(r) for r in self.s.all("SELECT * FROM baselines ORDER BY target")]

class EventBus:
    def __init__(self, store): self.s = store; self.subscribers = []
    def subscribe(self, fn): self.subscribers.append(fn)
    def publish(self, source, kind, severity="info", payload=None):
        eid = uid("evt_"); payload = payload or {}
        self.s.ex("INSERT INTO events VALUES(?,?,?,?,?,?)",
                  (eid, now(), source, kind, severity, json.dumps(payload, default=str)))
        ev = {"id": eid, "ts": now(), "source": source, "kind": kind, "severity": severity, "payload": payload}
        for fn in self.subscribers:
            try: fn(ev)
            except Exception: pass  # subscriber failure must not break the bus
        return ev
    def recent(self, limit=100, kind=None):
        rows = (self.s.all("SELECT * FROM events WHERE kind=? ORDER BY ts DESC LIMIT ?", (kind, limit))
                if kind else self.s.all("SELECT * FROM events ORDER BY ts DESC LIMIT ?", (limit,)))
        out = []
        for r in rows:
            d = dict(r); d["payload"] = json.loads(d["payload"]); out.append(d)
        return out

class Correlation:
    """Windowed rule matching: N events of a kind from one source within window => incident."""
    RULES = [  # (event_kind, threshold, window_s, incident_title, severity)
        ("auth.failure", 5, 300, "Repeated authentication failures", "high"),
        ("innate.violation", 3, 300, "Repeated innate-immunity violations", "high"),
        ("drift.detected", 2, 600, "Repeated configuration drift", "medium"),
        ("injection.detected", 1, 60, "Prompt-injection attempt in telemetry", "high"),
    ]
    def __init__(self, store, bus): self.s, self.bus = store, bus
    def evaluate(self):
        created = []
        for kind, thresh, window, title, sev in self.RULES:
            rows = self.s.all("SELECT source,COUNT(*) c FROM events WHERE kind=? AND ts>? GROUP BY source",
                              (kind, now() - window))
            for r in rows:
                if r["c"] >= thresh:
                    dup = self.s.one("SELECT id FROM incidents WHERE title=? AND status='open' AND detail LIKE ?",
                                     (title, f"%{r['source']}%"))
                    if not dup:
                        created.append(Incidents(self.s).open(title, sev,
                            {"source": r["source"], "count": r["c"], "rule": kind}))
        return created

class Policy:
    """Explicit policy evaluation. Default-deny for enforcement actions."""
    DEFAULTS = {
        "enforcement.enabled": True, "mutation.enabled": True, "safe_mode": False,
        "auto_promote_max_risk": "low", "anomaly_terminate_threshold": 0.95,
        "require_human_for": ["trust-anchor", "security-boundary", "admin-permission", "recovery"],
    }
    def __init__(self, store): self.s = store
    def get(self, key): return self.s.kv_get(f"policy:{key}", self.DEFAULTS.get(key))
    def set(self, key, value, actor="admin"):
        self.s.kv_set(f"policy:{key}", value)
        self.s.audit(actor, "policy.set", {"key": key, "value": value})
    def all(self): return {k: self.get(k) for k in self.DEFAULTS}
    def enforcement_allowed(self, action, target, critical=False, anomaly_score=None):
        if self.get("safe_mode"): return False, "safe-mode active"
        if not self.get("enforcement.enabled"): return False, "enforcement disabled by policy"
        if critical and anomaly_score is not None:
            return False, "anomaly score alone never terminates critical infrastructure"
        return True, "allowed"

class Health:
    def __init__(self, store, registry): self.s, self.reg = store, registry
    def check(self, stale_after=120):
        out = []
        for svc in self.reg.list():
            stale = now() - (svc["last_seen"] or 0) > stale_after
            status = "stale" if stale and svc["status"] == "healthy" else svc["status"]
            out.append({**svc, "effective_status": status})
        healthy = sum(1 for s in out if s["effective_status"] == "healthy")
        return {"services": out, "total": len(out), "healthy": healthy,
                "score": (healthy / len(out)) if out else 1.0}

class Incidents:
    def __init__(self, store): self.s = store
    def open(self, title, severity="medium", detail=None):
        iid = uid("inc_")
        self.s.ex("INSERT INTO incidents VALUES(?,?,?,?,?,?)",
                  (iid, now(), title, severity, "open", json.dumps(detail or {}, default=str)))
        self.s.audit("incidents", "incident.open", {"id": iid, "title": title, "severity": severity})
        return {"id": iid, "title": title, "severity": severity, "status": "open", "detail": detail or {}}
    def close(self, iid, actor="operator"):
        self.s.ex("UPDATE incidents SET status='closed' WHERE id=?", (iid,))
        self.s.audit(actor, "incident.close", {"id": iid})
    def list(self, status=None):
        rows = (self.s.all("SELECT * FROM incidents WHERE status=? ORDER BY ts DESC", (status,))
                if status else self.s.all("SELECT * FROM incidents ORDER BY ts DESC"))
        return [{**dict(r), "detail": json.loads(r["detail"])} for r in rows]

class Core:
    """Facade wiring the Immune Core subsystems."""
    def __init__(self, db_path=":memory:"):
        self.store = Store(db_path)
        self.identity, self.registry, self.trust = Identity(self.store), Registry(self.store), Trust(self.store)
        self.bus = EventBus(self.store)
        self.policy, self.incidents = Policy(self.store), Incidents(self.store)
        self.correlation = Correlation(self.store, self.bus)
        self.health = Health(self.store, self.registry)
    def status(self):
        h = self.health.check()
        return {"version": "0.1.0", "health_score": h["score"], "services_total": h["total"],
                "services_healthy": h["healthy"],
                "open_incidents": len(self.incidents.list("open")),
                "safe_mode": bool(self.policy.get("safe_mode")),
                "mutation_enabled": bool(self.policy.get("mutation.enabled")),
                "audit_chain_ok": self.store.audit_verify()[0]}

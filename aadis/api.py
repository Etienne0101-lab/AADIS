"""REST API + SSE + static control center. http.server stdlib only.
Auth: Bearer token (see core.Identity). Rate limited. RBAC per route."""
import json, os, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from .core import Core, ROLES
from .innate import Innate, RateLimiter
from .adaptive import Adaptive
from .genome import Genome
from .autopoiesis import Autopoiesis
from .memory import Memory
from .veritas import Veritas, sbom
from .origin import Origin
from .lab import run_lab

STATIC = os.path.join(os.path.dirname(__file__), "static", "index.html")

class App:
    def __init__(self, db_path=":memory:"):
        self.core = Core(db_path)
        self.innate = Innate(self.core)
        self.adaptive = Adaptive(self.core)
        self.genome = Genome(self.core)
        self.autopoiesis = Autopoiesis(self.core)
        self.memory = Memory(self.core)
        self.veritas = Veritas(self.core)
        self.origin = Origin(self.core)
        self.limiter = RateLimiter(limit=600, window=60)
    def seed(self):
        self.core.registry.register("aadis-core", kind="core", critical=True)
        self.core.registry.register("aadis-api", kind="api", critical=True)
        self.origin.seed()
        self.autopoiesis.set_desired("aadis-core", {"critical": True,
            "config_content": "service=aadis-core\ntls=on\nmutation=gated"})
        if not self.memory.query(domain="innate"):
            self.memory.store("innate", "baseline", "Trusted baseline: aadis-core config",
                              epistemic="verified", confidence=0.95, provenance="seed")
        return {"seeded": True, "catalog_entries": len(self.origin.catalog())}

def make_handler(app):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *a): pass
        def _send(self, code, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers(); self.wfile.write(data)
        def _auth(self, min_role="viewer"):
            tok = self.headers.get("Authorization", "")
            ident = app.core.identity.authenticate(tok[7:] if tok.startswith("Bearer ") else tok)
            if not ident: self._send(401, {"error": "unauthorized"}); return None
            if ROLES[ident["role"]] < ROLES[min_role]:
                self._send(403, {"error": f"requires {min_role}"}); return None
            return ident
        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > 1_000_000: raise ValueError("body too large")
            raw = self.rfile.read(n) if n else b"{}"
            return json.loads(raw or b"{}")
        def do_GET(self): self._route("GET")
        def do_POST(self): self._route("POST")
        def _route(self, method):
            u = urlparse(self.path); path, q = u.path.rstrip("/") or "/", parse_qs(u.query)
            if not app.limiter.allow(self.client_address[0]):
                return self._send(429, {"error": "rate-limited"})
            try:
                if path in ("/", "/index.html") and method == "GET":
                    with open(STATIC, "rb") as f: return self._send(200, f.read(), "text/html; charset=utf-8")
                if path == "/health":
                    return self._send(200, {"status": "ok", **app.core.status()})
                if path == "/api/events/stream" and method == "GET":
                    if not self._auth("viewer"): return
                    return self._sse()
                ident = self._auth("viewer" if method == "GET" else "operator")
                if not ident: return
                body = self._body() if method == "POST" else {}
                return self._dispatch(method, path, q, body, ident)
            except (ValueError, KeyError) as e:
                return self._send(400, {"error": str(e)})
            except PermissionError as e:
                return self._send(403, {"error": str(e)})
            except Exception as e:
                return self._send(500, {"error": str(e)[:300]})
        def _sse(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache"); self.end_headers()
            for ev in reversed(app.core.bus.recent(20)):
                self.wfile.write(f"data: {json.dumps(ev, default=str)}\n\n".encode())
            self.wfile.write(b"data: {\"kind\": \"stream.ready\"}\n\n"); self.wfile.flush()
        def _dispatch(self, method, path, q, body, ident):
            c, s = app.core, self._send
            if path == "/api/status": return s(200, {**c.status(), "health": c.health.check()})
            if path == "/api/services": return s(200, {"services": c.registry.list()})
            if path == "/api/services/register" and method == "POST":
                return s(200, c.registry.register(body["name"], body.get("kind", "service"),
                                                  body.get("endpoint", ""), bool(body.get("critical"))))
            if path == "/api/events": return s(200, {"events": c.bus.recent(int(q.get("limit", [100])[0]))})
            if path == "/api/incidents": return s(200, {"incidents": c.incidents.list()})
            if path == "/api/audit": return s(200, {"audit": c.store.audit_list(100),
                                                     "chain_ok": c.store.audit_verify()[0]})
            if path == "/api/policy" and method == "GET": return s(200, {"policy": c.policy.all()})
            if path == "/api/policy" and method == "POST":
                if ROLES[ident["role"]] < ROLES["admin"]: return s(403, {"error": "requires admin"})
                c.policy.set(body["key"], body["value"], actor=ident["name"])
                return s(200, {"policy": c.policy.all()})
            if path == "/api/innate/scan": return s(200, {"processes": app.innate.scan_processes()[:200]})
            if path == "/api/innate/ingest" and method == "POST":
                return s(200, app.innate.ingest(body, source=ident["name"]))
            if path == "/api/innate/actions": return s(200, {"actions": app.innate.actions()})
            if path == "/api/adaptive/agents": return s(200, {"agents": app.adaptive.agents(),
                                                              "router": app.adaptive.router.status()})
            if path == "/api/adaptive/run" and method == "POST":
                return s(200, app.adaptive.run_agent(body.get("agent", "threat"),
                                                     body.get("task", ""), body.get("context", "")))
            if path == "/api/adaptive/generate" and method == "POST":
                return s(200, app.adaptive.generate(body.get("kind", "yara"), body.get("indicators", {}),
                                                    body.get("generator", "policy-gen")))
            if path == "/api/genome/mutations": return s(200, {"mutations": app.genome.list()})
            if path == "/api/genome/mutate" and method == "POST":
                return s(200, app.genome.mutate(seed=body.get("seed"), parent=body.get("parent")))
            if path == "/api/genome/promote" and method == "POST":
                return s(200, app.genome.promote(body["id"], actor=ident["name"]))
            if path == "/api/genome/rollback" and method == "POST":
                return s(200, app.genome.rollback(body.get("id"), actor=ident["name"]))
            if path == "/api/genome/decoy": return s(200, app.genome.decoy(q.get("seed", [None])[0]))
            if path == "/api/autopoiesis": return s(200, app.autopoiesis.diagnostics())
            if path == "/api/autopoiesis/reconcile" and method == "POST":
                return s(200, {"report": app.autopoiesis.reconcile(body.get("observed"))})
            if path == "/api/autopoiesis/recovery": return s(200, app.autopoiesis.recovery_artifact())
            if path == "/api/memory": return s(200, {"stats": app.memory.stats(),
                                                     "items": app.memory.query(limit=100)})
            if path == "/api/memory/kg": return s(200, app.memory.kg_export())
            if path == "/api/veritas/artifacts": return s(200, {"artifacts": app.veritas.list()})
            if path == "/api/veritas/submit" and method == "POST":
                return s(200, app.veritas.submit(body.get("kind", "detection-rule"), body.get("title", ""),
                                                 body.get("content", ""), generator=ident["name"],
                                                 risk=body.get("risk", "medium")))
            if path == "/api/veritas/approve" and method == "POST":
                return s(200, app.veritas.approve(body["id"], ident["name"], ident["role"]))
            if path == "/api/veritas/sbom": return s(200, sbom())
            if path == "/api/origin/catalog": return s(200, {"catalog": app.origin.catalog()})
            if path == "/api/origin/matrix": return s(200, {"comparison": app.origin.comparison_matrix(),
                                                            "licenses": app.origin.license_matrix(),
                                                            "gaps": app.origin.gap_analysis()})
            if path == "/api/origin/discover" and method == "POST":
                return s(200, app.origin.discover_github(body.get("query", "artificial immune system")))
            if path == "/api/lab/run" and method == "POST": return s(200, run_lab())
            if path == "/api/admin/identity" and method == "POST":
                if ROLES[ident["role"]] < ROLES["admin"]: return s(403, {"error": "requires admin"})
                return s(200, c.identity.create(body["name"], body.get("role", "viewer")))
            if path == "/api/admin/emergency" and method == "POST":
                if ROLES[ident["role"]] < ROLES["admin"]: return s(403, {"error": "requires admin"})
                action = body.get("action")
                mapping = {"safe-mode-on": ("safe_mode", True), "safe-mode-off": ("safe_mode", False),
                           "suspend-mutation": ("mutation.enabled", False),
                           "resume-mutation": ("mutation.enabled", True),
                           "isolate": ("enforcement.enabled", True)}
                if action not in mapping: return s(400, {"error": f"unknown action {action}"})
                k, v = mapping[action]; c.policy.set(k, v, actor=ident["name"])
                c.bus.publish("admin", "emergency.action", "high", {"action": action, "by": ident["name"]})
                return s(200, {"action": action, "policy": c.policy.all()})
            return s(404, {"error": f"no route {method} {path}"})
    return H

def serve(host="127.0.0.1", port=8787, db_path="aadis.db", seed=True):
    app = App(db_path)
    if seed: app.seed()
    # Bootstrap admin token printed once if none exists.
    if not app.core.store.one("SELECT id FROM components LIMIT 1"):
        admin = app.core.identity.create("admin", "admin")
        print(f"AADIS bootstrap admin token (store securely, shown once): {admin['token']}", flush=True)
    httpd = ThreadingHTTPServer((host, port), make_handler(app))
    print(f"AADIS v0.1.0 listening on http://{host}:{port} (db={db_path})", flush=True)
    try: httpd.serve_forever()
    except KeyboardInterrupt: pass
    return app

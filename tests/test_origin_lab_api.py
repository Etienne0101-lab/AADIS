import json, threading, unittest, urllib.request, urllib.error
from http.server import ThreadingHTTPServer
from aadis.core import Core
from aadis.origin import Origin, classify_license, license_compatible, score_repo
from aadis.lab import run_lab
from aadis.api import App, make_handler

class TestOrigin(unittest.TestCase):
    def setUp(self): self.c = Core(":memory:"); self.o = Origin(self.c); self.o.seed()
    def test_catalog_seeded_mapped(self):
        cat = self.o.catalog(); self.assertGreaterEqual(len(cat), 25)
        names = {c["name"] for c in cat}
        for expected in ("Cilium", "Tetragon", "Falco", "Kyverno", "Trivy", "Z3", "Qdrant"):
            self.assertIn(expected, names)
        self.assertTrue(all(c["classification"] in
                            ("ADOPT", "ADAPT", "RESEARCH", "BUILD", "REJECT") for c in cat))
    def test_license_classifier(self):
        self.assertEqual(classify_license("Apache-2.0"), "permissive")
        self.assertEqual(classify_license("AGPL-3.0"), "network-copyleft")
        self.assertEqual(classify_license("GPL-3.0"), "strong-copyleft")
        self.assertEqual(classify_license("LGPL-2.1"), "weak-copyleft")
        self.assertEqual(classify_license("RSALv2"), "source-available")
        self.assertEqual(classify_license("FooBar-1.0"), "unknown")
        self.assertTrue(license_compatible("MIT")["compatible"])
        self.assertFalse(license_compatible("AGPL-3.0")["compatible"])
        self.assertFalse(license_compatible("Unknown-9")["compatible"])  # legal review
    def test_score_and_gaps(self):
        self.assertGreater(score_repo({"license": "MIT", "security_policy": True,
                                       "recent_commits": True, "releases": True, "docs": True}), 0.8)
        gaps = self.o.gap_analysis()
        self.assertIn("Grafana", gaps["legal_review"])
        self.assertTrue(gaps["build_required"])
        self.assertFalse(self.o.propose_integration("Cilium")["auto_integrate"])
    def test_discovery_offline_safe(self):
        # Unroutable timeout path must degrade, not raise. (May return live
        # results if network is available; either shape is valid.)
        r = self.o.discover_github("artificial immune system", limit=2, timeout=5)
        self.assertIn("results", r)

class TestLab(unittest.TestCase):
    def test_all_simulations_pass(self):
        report = run_lab()
        self.assertEqual(report["failed"], 0, report)
        self.assertGreaterEqual(report["total"], 8)

class TestAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = App(":memory:"); cls.app.seed()
        cls.admin = cls.app.core.identity.create("admin", "admin")
        cls.viewer = cls.app.core.identity.create("vic", "viewer")
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.app))
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
    @classmethod
    def tearDownClass(cls): cls.httpd.shutdown()
    def req(self, path, token=None, body=None):
        r = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json",
                     **({"Authorization": "Bearer " + token} if token else {})},
            method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()
    def test_health_and_ui_public(self):
        code, body = self.req("/health"); self.assertEqual(code, 200)
        self.assertIn('"status": "ok"', body)
        code, body = self.req("/"); self.assertEqual(code, 200)
        for section in ("Immune Status", "VERITAS", "EVOLVE / ORIGIN", "System Administration"):
            self.assertIn(section, body)
    def test_auth_required_and_rbac(self):
        self.assertEqual(self.req("/api/status")[0], 401)
        self.assertEqual(self.req("/api/status", self.viewer["token"])[0], 200)
        # viewer cannot POST (operator+) nor emergency (admin)
        self.assertEqual(self.req("/api/genome/mutate", self.viewer["token"], {})[0], 403)
        code, body = self.req("/api/admin/emergency", self.admin["token"], {"action": "safe-mode-on"})
        self.assertEqual(code, 200); self.assertIn('"safe_mode": true', body)
        self.req("/api/admin/emergency", self.admin["token"], {"action": "safe-mode-off"})
    def test_endpoints_real_data(self):
        for path in ("/api/services", "/api/events", "/api/incidents", "/api/audit",
                     "/api/innate/actions", "/api/adaptive/agents", "/api/genome/mutations",
                     "/api/autopoiesis", "/api/memory", "/api/veritas/artifacts",
                     "/api/origin/catalog", "/api/origin/matrix", "/api/policy"):
            code, _ = self.req(path, self.admin["token"])
            self.assertEqual(code, 200, path)
        code, body = self.req("/api/lab/run", self.admin["token"], {})
        self.assertEqual(json.loads(body)["failed"], 0)
if __name__ == "__main__": unittest.main()

import unittest
from aadis.core import Core

class TestCore(unittest.TestCase):
    def setUp(self): self.c = Core(":memory:")
    def test_identity_rbac_revoke(self):
        a = self.c.identity.create("alice", "admin")
        v = self.c.identity.create("vic", "viewer")
        self.assertEqual(self.c.identity.authenticate(a["token"])["role"], "admin")
        self.assertIsNone(self.c.identity.authenticate(a["token"] + "x"))
        self.assertTrue(self.c.identity.authorized(self.c.identity.authenticate(a["token"]), "operator"))
        self.assertFalse(self.c.identity.authorized(self.c.identity.authenticate(v["token"]), "operator"))
        self.c.identity.revoke(a["id"])
        self.assertIsNone(self.c.identity.authenticate(a["token"]))
        with self.assertRaises(ValueError): self.c.identity.create("x", "superuser")
    def test_registry_health_critical(self):
        self.c.registry.register("aadis-core", critical=True)
        self.c.registry.register("worker")
        self.assertTrue(self.c.registry.is_critical("aadis-core"))
        self.assertFalse(self.c.registry.is_critical("worker"))
        h = self.c.health.check(); self.assertEqual(h["total"], 2); self.assertEqual(h["score"], 1.0)
    def test_trust_baseline_drift(self):
        self.c.trust.set_baseline("cfg", "tls=on")
        self.assertEqual(self.c.trust.verify("cfg", "tls=on")["status"], "match")
        self.assertEqual(self.c.trust.verify("cfg", "tls=off")["status"], "drift")
        self.assertEqual(self.c.trust.verify("nope", "x")["status"], "no-baseline")
    def test_audit_hash_chain_and_tamper(self):
        self.c.store.audit("a", "one", {}); self.c.store.audit("b", "two", {})
        self.assertTrue(self.c.store.audit_verify()[0])
        self.c.store.ex("UPDATE audit SET action='forged' WHERE seq=1")
        self.assertFalse(self.c.store.audit_verify()[0])
    def test_event_bus_and_correlation(self):
        seen = []; self.c.bus.subscribe(seen.append)
        for _ in range(5):
            self.c.bus.publish("edge-1", "auth.failure", "high", {})
        self.assertEqual(len(seen), 5)
        created = self.c.correlation.evaluate()
        self.assertEqual(len(created), 1)
        self.assertEqual(self.c.correlation.evaluate(), [])  # deduped
        self.assertEqual(len(self.c.incidents.list("open")), 1)
    def test_policy_safe_mode_and_critical_anomaly(self):
        ok, _ = self.c.policy.enforcement_allowed("terminate", "svc", critical=True, anomaly_score=0.99)
        self.assertFalse(ok)  # anomaly alone never terminates critical infra
        self.c.policy.set("safe_mode", True)
        ok, reason = self.c.policy.enforcement_allowed("isolate", "svc")
        self.assertFalse(ok); self.assertIn("safe-mode", reason)
    def test_status(self):
        self.c.registry.register("aadis-core", critical=True)
        s = self.c.status(); self.assertTrue(s["audit_chain_ok"]); self.assertEqual(s["version"], "0.1.0")
if __name__ == "__main__": unittest.main()

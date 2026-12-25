import json, unittest
from aadis.core import Core
from aadis.genome import Genome, diversify, functional_equivalence, BASE_CONFIG
from aadis.autopoiesis import Autopoiesis
from aadis.veritas import Veritas, static_scan, sbom

class TestGenome(unittest.TestCase):
    def setUp(self): self.c = Core(":memory:"); self.g = Genome(self.c)
    def test_seeded_reproducible_and_equivalent(self):
        a, b = diversify(BASE_CONFIG, "s1"), diversify(BASE_CONFIG, "s1")
        self.assertEqual(a, b)
        self.assertTrue(functional_equivalence(BASE_CONFIG, a)["ok"])
        self.assertNotEqual(diversify(BASE_CONFIG, "s1"), diversify(BASE_CONFIG, "s2"))
    def test_mutate_promote_rollback_lineage(self):
        m1 = self.g.mutate(seed="a"); self.assertEqual(m1["verification"], "passed")
        self.g.promote(m1["id"])
        m2 = self.g.mutate(seed="b", parent=m1["id"]); self.g.promote(m2["id"])
        rb = self.g.rollback()
        self.assertTrue(rb["rolled_back"]); self.assertEqual(rb["to"], m1["id"])
        self.assertEqual([x["id"] for x in self.g.lineage(m2["id"])][0], m2["id"])
    def test_suspend_and_safe_mode_block_mutation(self):
        self.c.policy.set("mutation.enabled", False)
        with self.assertRaises(PermissionError): self.g.mutate(seed="x")
        self.c.policy.set("mutation.enabled", True); self.c.policy.set("safe_mode", True)
        with self.assertRaises(PermissionError): self.g.mutate(seed="x")
    def test_decoy_holds_no_credentials(self):
        d = self.g.decoy("seed1"); self.assertEqual(d["kind"], "honeypot-decoy")
        self.assertIn("no credentials", d["note"])

class TestAutopoiesis(unittest.TestCase):
    def setUp(self): self.c = Core(":memory:"); self.ap = Autopoiesis(self.c)
    def test_drift_classification(self):
        self.ap.set_desired("aadis-core", {"critical": True, "config_content": "tls=on"})
        self.assertEqual(self.ap.classify_drift("aadis-core", "tls=on"), "expected")
        self.assertEqual(self.ap.classify_drift("aadis-core", "tls=off"), "compromise")
        self.ap.set_desired("worker", {"critical": False, "config_content": "x=1"})
        self.assertEqual(self.ap.classify_drift("worker", "x=2"), "unauthorized")
        self.assertEqual(self.ap.classify_drift("worker", None, {"reachable": False}), "failure")
    def test_reconcile_and_recovery(self):
        self.ap.set_desired("aadis-core", {"critical": True, "config_content": "tls=on"})
        report = self.ap.reconcile(observed={"aadis-core": "tls=off"})
        self.assertEqual(report[0]["drift"], "compromise")
        self.assertEqual(len(self.c.incidents.list("open")), 1)
        art = self.ap.recovery_artifact()
        self.assertTrue(art["digest"]); self.assertIn("aadis-core", art["desired"])
    def test_repair_bounded_dry_run(self):
        self.ap.set_desired("ghost", {"endpoint": "http://127.0.0.1:9/health"})
        report = self.ap.reconcile()
        self.assertEqual(report[0]["drift"], "failure")
        self.assertIn("dry-run", report[0]["action"])

class TestVeritas(unittest.TestCase):
    def setUp(self): self.c = Core(":memory:"); self.v = Veritas(self.c)
    def test_low_auto_medium_operator_high_human(self):
        low = self.v.submit("detection-rule", "t", json.dumps({"rule": 1}), "policy-gen", risk="low")
        self.assertEqual(low["status"], "approved-auto")
        med = self.v.submit("detection-rule", "t", json.dumps({"rule": 1}), "policy-gen", risk="medium")
        self.assertEqual(med["status"], "awaiting-operator")
        high = self.v.submit("detection-rule", "t", json.dumps({"rule": 1}), "policy-gen", risk="high")
        self.assertEqual(high["status"], "awaiting-human")
        with self.assertRaises(PermissionError): self.v.approve(high["id"], "op", "operator")
        self.assertEqual(self.v.approve(high["id"], "boss", "admin")["status"], "approved")
    def test_generator_cannot_self_approve(self):
        art = self.v.submit("detection-rule", "t", json.dumps({"rule": 1}), "policy-gen", risk="medium")
        with self.assertRaises(PermissionError): self.v.approve(art["id"], "policy-gen", "admin")
    def test_secret_and_dangerous_rejected(self):
        art = self.v.submit("patch", "t", "api_key = 'supersecretvalue123'", "remediation", risk="low")
        self.assertEqual(art["status"], "rejected")
        self.assertTrue(static_scan("os.system('id')"))
        with self.assertRaises(PermissionError): self.v.approve(art["id"], "op", "operator")
    def test_trust_anchor_never_auto(self):
        art = self.v.submit("detection-rule", "t", json.dumps({"rule": 1}), "policy-gen", risk="trust-anchor")
        self.assertEqual(art["status"], "rejected")  # policy gate fails closed
    def test_sbom_and_digest(self):
        doc = sbom(); self.assertEqual(doc["bomFormat"], "CycloneDX")
        from aadis.core import sha256_text
        self.assertTrue(self.v.verify_digest("abc", sha256_text("abc")))
        self.assertFalse(self.v.verify_digest("abc", sha256_text("abd")))
if __name__ == "__main__": unittest.main()

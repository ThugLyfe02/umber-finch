import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from umber_finch.taxonomy import CONCEPTS, catalog
from umber_finch.replay import synthetic_events
from umber_finch.observations import validate, read_events, correlate, graph
from umber_finch.policy import assess, drift
from umber_finch.registry import message, validate_manifest, verify_manifest
from umber_finch.qualification import qualify, propose
from umber_finch.fleet import aggregate
from umber_finch.evidence import seal, compare
from umber_finch.scanner import Audit, artifact, history


class PrivacyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.events = synthetic_events()

    def put(self, name, data):
        p = self.root / name
        p.write_bytes(data)
        return p

    def test_catalog(self):
        self.assertEqual(len(CONCEPTS), 128)
        self.assertEqual(sum(c.surface == "desktop" for c in CONCEPTS.values()), 109)
        self.assertEqual(sum(c.surface == "cli" for c in CONCEPTS.values()), 19)
        self.assertEqual(sum(catalog()["counts"].values()), 128)

    def test_synthetic_counts(self):
        report = correlate(self.events)
        self.assertEqual(report["counts"]["query_observed"], 153)
        self.assertEqual(report["counts"]["report_field_observed"], 136)
        self.assertEqual(len(report["associations"]), 1)
        self.assertTrue(report["associations"][0]["synthetic"])
        self.assertEqual(report["associations"][0]["interpretation"], "temporal_association_only")

    def test_no_raw_values(self):
        with self.assertRaises(ValueError):
            validate({**self.events[1], "value": "some private identifier"})

    def test_no_raw_urls(self):
        with self.assertRaises(ValueError):
            validate({**self.events[-2], "url": "https://example.test/private"})

    def test_no_raw_account_ids(self):
        with self.assertRaises(ValueError):
            validate({**self.events[1], "scope": "account-bob@example.test"})

    def test_bad_type(self):
        with self.assertRaises(ValueError):
            validate({**self.events[1], "concept": ["x"]})

    def test_scope_surface_mismatch(self):
        with self.assertRaises(ValueError):
            validate({**self.events[1], "surface": "cli"})

    def test_no_mixed_provenance_pairs(self):
        events = self.events[-2:]
        self.assertEqual(correlate([events[0], {**events[1], "synthetic": False}])["associations"], [])

    def test_no_cross_scope_pairs(self):
        events = self.events[-2:]
        self.assertEqual(correlate([events[0], {**events[1], "scope": "scope-2"}])["associations"], [])

    def test_no_cross_version_pairs(self):
        events = self.events[-2:]
        self.assertEqual(correlate([events[0], {**events[1], "build": "20.3155.2"}])["associations"], [])

    def test_duplicate_event(self):
        line = json.dumps(self.events[0]).encode() + b"\n"
        with self.assertRaises(ValueError):
            read_events(self.put("events.jsonl", line * 2))

    def test_duplicate_json_key(self):
        line = json.dumps(self.events[0]).encode().replace(b'"schema":', b'"schema": "other", "schema":')
        with self.assertRaises(ValueError):
            read_events(self.put("events.jsonl", line))

    def test_line_budget(self):
        with self.assertRaises(ValueError):
            read_events(self.put("events.jsonl", b"x" * 10000))

    def test_graph_determinism(self):
        self.assertEqual(graph(self.events), graph(reversed(self.events)))

    def test_policy_conflict(self):
        p = {"schema": "umber-finch.policy/v1", "desktop": {"locale": "forbidden"}, "cli": {}}
        result = assess(self.events, p)
        self.assertTrue(any(f["assessment"] == "potential_policy_conflict" for f in result["findings"]))
        self.assertTrue(all(f["synthetic"] for f in result["findings"]))

    def test_static_policy_not_violation(self):
        p = {"schema": "umber-finch.policy/v1", "desktop": {"locale": "forbidden"}, "cli": {}}
        e = {**self.events[1], "kind": "static_capability"}
        self.assertEqual(assess([e], p)["findings"][0]["assessment"], "static_review_required")

    def test_drift(self):
        before = self.events[1:2]
        after = [{**e, "build": "20.3155.2"} for e in self.events[1:3]]
        result = drift(before, after)["groups"][0]
        self.assertTrue(result["comparable"])
        self.assertEqual(len(result["added"]), 1)

    def test_no_cross_provenance_drift(self):
        before = self.events[1:2]
        after = [{**before[0], "synthetic": False}]
        self.assertTrue(all(not g["comparable"] for g in drift(before, after)["groups"]))

    def test_rule_qualification(self):
        result = propose()
        self.assertEqual(result["qualification"]["gate"], "review_eligible")
        self.assertFalse(result["automatic_promotion"])
        self.assertGreater(result["qualification"]["candidate"]["holdout"]["recall"],
                           result["qualification"]["baseline"]["holdout"]["recall"])

    def test_rule_regression(self):
        candidate = {"schema": "umber-finch.static-rule-candidate/v1", "rules": {"network": ["network"]}}
        self.assertEqual(qualify(candidate)["gate"], "rejected")

    def test_fleet(self):
        p = self.put("report.json", json.dumps(seal(Audit().report())).encode())
        result = aggregate([p, p])
        self.assertEqual(result["unique_report_contents"], 1)
        self.assertEqual(result["duplicate_contents"], 1)

    def test_build_dependent_record(self):
        self.put("umber-finch-3.json", b'{"key":"opaque"}')
        audit = Audit()
        history(self.root, "history", audit)
        self.assertEqual(audit.report()["history_stage"], "record_present")
        self.assertEqual(audit.report()["findings"][0]["reported_stage_hint"], "report_accepted")

    def test_fingerprint_drift(self):
        a, b = Audit(), Audit()
        artifact(self.put("a.js", b"const x = 1"), "app", a)
        artifact(self.put("b.js", b"const x = 2"), "app", b)
        self.assertEqual(len(compare(a.report(), b.report())["fingerprints_added"]), 1)

    def test_capability_candidate_is_not_uf_presence(self):
        audit = Audit(capabilities=True)
        artifact(self.put("a.js", b"MachineGuid"), "app", audit)
        report = audit.report()
        self.assertEqual(report["presence"], "no_match")
        self.assertTrue(any(f["kind"] == "capability_candidate" for f in report["findings"]))


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.fixture = b"synthetic payload only"
        self.digest = hashlib.sha256(self.fixture).hexdigest()
        self.manifest = {"schema": "umber-finch.indicator-manifest/v1", "revision": 2,
                         "samples": [{"sha256": self.digest, "size": len(self.fixture), "build": "20.3155.1", "kind": "encrypted"}]}

    def test_invalid_registry(self):
        with self.assertRaises(ValueError):
            validate_manifest({**self.manifest, "samples": self.manifest["samples"] * 2})

    def test_canonical_message(self):
        self.assertEqual(message(self.manifest), message(dict(reversed(list(self.manifest.items())))))

    @unittest.skipUnless(shutil.which("openssl"), "optional OpenSSL executable not available")
    def test_real_ed25519_signature_and_tamper(self):
        root = self.root
        openssl = shutil.which("openssl")
        key = root / "private.pem"
        pub = root / "public.pem"
        data = root / "message.bin"
        sig = root / "signature.bin"
        manifest = root / "manifest.json"
        try:
            subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(key)], check=True, capture_output=True)
            subprocess.run([openssl, "pkey", "-in", str(key), "-pubout", "-out", str(pub)], check=True, capture_output=True)
        except subprocess.CalledProcessError:
            self.skipTest("OpenSSL build lacks Ed25519")
        data.write_bytes(message(self.manifest))
        manifest.write_text(json.dumps(self.manifest))
        subprocess.run([openssl, "pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(data), "-out", str(sig)], check=True, capture_output=True)
        pin = hashlib.sha256(pub.read_bytes()).hexdigest()
        samples, proof = verify_manifest(manifest, sig, pub, pin, 2)
        self.assertTrue(proof["signature_valid"])
        audit = Audit()
        audit.hashes.update(samples)
        audit.registry = proof
        payload = root / "fixture.bin"
        payload.write_bytes(self.fixture)
        artifact(payload, "app", audit)
        self.assertEqual(audit.report()["presence"], "known_hash")
        with self.assertRaises(ValueError):
            verify_manifest(manifest, sig, pub, "0"*64, 2)
        with self.assertRaises(ValueError):
            verify_manifest(manifest, sig, pub, pin, 3)
        self.manifest["revision"] = 3
        manifest.write_text(json.dumps(self.manifest))
        with self.assertRaises(ValueError):
            verify_manifest(manifest, sig, pub, pin, 2)

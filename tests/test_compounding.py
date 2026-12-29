from contextlib import closing
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import unittest

from umber_finch import corpus, attestation, benchmark
from umber_finch.dashboard import write_dashboard, STYLE, SCRIPT, hash_for_csp
from umber_finch.dependencies import dependencies
from umber_finch.replay import synthetic_events
from umber_finch.wasm_graph import analyze
from umber_finch.evidence import seal
from umber_finch.scanner import Audit

HEADER = b"\0asm\1\0\0\0"
def section(kind, data):
    return bytes([kind,len(data)])+data

def module(body=b"\x00\x10\x00\x0b"):
    # Synthetic imported public marker, one function calls imported function 0.
    name = b"MachineGuid"
    imp = b"\x01\x03env"+bytes([len(name)])+name+b"\x00\x00"
    return HEADER+section(1,b"\x01\x60\x00\x00")+section(2,imp)+section(3,b"\x01\x00")+section(7,b"\x01\x03run\x00\x01")+section(10,b"\x01"+bytes([len(body)])+body)


class CorpusTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "corpus.db"
        corpus.initialize(self.db)
        self.events = synthetic_events()

    def write_events(self, name, events):
        p = self.root / name
        p.write_text("".join(json.dumps(e)+"\n" for e in events), encoding="utf-8")
        return p

    def add(self, name="events.jsonl"):
        p = self.write_events(name,self.events)
        record = corpus.from_observations(p,"claude","20.3155.1","desktop")
        return corpus.append(self.db,record)

    def test_ledger_file_released_after_operation(self):
        self.add()
        corpus.checkpoint(self.db)
        target = self.root / "renamed.db"
        self.db.rename(target)
        self.assertEqual(corpus.checkpoint(target)["entries"],1)

    def test_append_and_verify(self):
        first = self.add()
        self.assertTrue(first["inserted"])
        self.assertEqual(corpus.checkpoint(self.db, first["head"])["entries"],1)
        self.assertEqual(corpus.summary(self.db)["releases"][0]["provenance"],"synthetic")

    def test_idempotency(self):
        a, b = self.add(), self.add()
        self.assertFalse(b["inserted"])
        self.assertEqual(a["head"], b["head"])

    def test_tamper(self):
        self.add()
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE ledger SET payload=? WHERE seq=1", (b"{}",))
        with self.assertRaises(ValueError):
            corpus.checkpoint(self.db)

    def test_truncate_checkpoint(self):
        first = self.add()
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("DELETE FROM ledger")
        with self.assertRaises(ValueError):
            corpus.checkpoint(self.db,first["head"])

    def test_schema_trigger_rejected(self):
        self.add()
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TRIGGER surprise AFTER INSERT ON ledger BEGIN SELECT 1; END")
        with self.assertRaises(ValueError):
            corpus.checkpoint(self.db)

    def test_no_raw_observations_stored(self):
        self.add()
        with closing(sqlite3.connect(self.db)) as db, db:
            payload = db.execute("SELECT payload FROM ledger").fetchone()[0]
        for token in (b"timestamp",b"event-1",b"scope-1"):
            self.assertNotIn(token,payload)
        self.assertIn(b"concepts",payload)

    def test_mixed_provenance_rejected(self):
        p = self.write_events("mixed.jsonl",[self.events[0],{**self.events[1],"synthetic":False}])
        with self.assertRaises(ValueError):
            corpus.from_observations(p,"claude","20.3155.1","desktop")

    def test_source_relabel(self):
        p = self.write_events("input.jsonl",self.events)
        record = corpus.from_observations(p,"claude","20.3155.1","desktop")
        corpus.append(self.db,record)
        with self.assertRaises(ValueError):
            corpus.append(self.db,{**record,"vendor":"other"})

    def test_diff(self):
        self.add()
        other = [{**e,"build":"20.3155.2"} for e in self.events[1:2]]
        p = self.write_events("after.jsonl",other)
        corpus.append(self.db,corpus.from_observations(p,"claude","20.3155.2","desktop"))
        delta = corpus.compare_releases(self.db,"claude","desktop","synthetic","20.3155.1","20.3155.2")
        self.assertTrue(delta["comparable_record_kinds"])
        self.assertTrue(delta["not_reobserved"])
        self.assertIn("never proves removal",delta["limitation"])

    def test_research_plan(self):
        self.add()
        synthetic = corpus.research_plan(self.db,"claude","desktop","synthetic")
        imported = corpus.research_plan(self.db,"claude","desktop","imported_unverified")
        self.assertEqual(sum(t["concept_count"] for t in synthetic["tasks"]),109)
        self.assertEqual(sum(t["observed_concepts"] for t in synthetic["tasks"]),109)
        self.assertEqual(sum(t["observed_concepts"] for t in imported["tasks"]),0)
        self.assertTrue(all(t["research_priority"] >= 0 for t in imported["tasks"]))

    def test_no_cross_provenance(self):
        self.add()
        delta = corpus.compare_releases(self.db,"claude","desktop","imported_unverified","20.3155.1","20.3155.2")
        self.assertFalse(delta["comparable_record_kinds"])
        self.assertEqual(delta["not_reobserved"],[])

    def test_audit_redaction(self):
        report = Audit().report()
        report["findings"] = [{"kind":"other","sensitive":"secret-example"}]
        p=self.root/"audit.json"
        p.write_text(json.dumps(seal(report)),encoding="utf-8")
        record=corpus.from_audit(p,"other","1.2.3","desktop")
        self.assertNotIn("secret-example",json.dumps(record))
        corpus.append(self.db,record)

    def test_dashboard(self):
        self.add()
        output=self.root/"dashboard.html"
        write_dashboard(self.db,output)
        html=output.read_text(encoding="utf-8")
        self.assertIn('content="default-src',html)
        self.assertIn(hash_for_csp(STYLE),html)
        self.assertIn(hash_for_csp(SCRIPT),html)
        self.assertIn("synthetic",html)
        self.assertNotIn("scope-1",html)
        self.assertNotIn("https://",html)
        with self.assertRaises(FileExistsError):
            write_dashboard(self.db,output)

    @unittest.skipUnless(shutil.which("openssl"),"optional OpenSSL unavailable")
    def test_signed_checkpoint(self):
        self.add()
        k,p,m,s=(self.root/i for i in ("key.pem","pub.pem","message","sig"))
        openssl=shutil.which("openssl")
        try:
            subprocess.run([openssl,"genpkey","-algorithm","ED25519","-out",str(k)],check=True,capture_output=True)
            subprocess.run([openssl,"pkey","-in",str(k),"-pubout","-out",str(p)],check=True,capture_output=True)
            m.write_bytes(attestation.message(corpus.checkpoint(self.db)))
            subprocess.run([openssl,"pkeyutl","-sign","-rawin","-inkey",str(k),"-in",str(m),"-out",str(s)],check=True,capture_output=True)
        except subprocess.CalledProcessError:
            self.skipTest("OpenSSL Ed25519 signing unavailable")
        pin=hashlib.sha256(p.read_bytes()).hexdigest()
        self.assertTrue(attestation.verify(self.db,s,p,pin)["signature_valid"])
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("DELETE FROM ledger")
        with self.assertRaises(ValueError):
            attestation.verify(self.db,s,p,pin)


def challenge():
    cases=[]
    for family,split,positive,negative in [
        ("family-1","train",["hardwareProfileId"],["proxyConfig"]),
        ("family-2","train",["hardwareProfileId","proxyConfig"],["getLocale"]),
        ("family-3","holdout",["hardwareProfileId","getLocale"],["networkInterfaces"]),
        ("family-4","holdout",["hardwareProfileId","networkInterfaces"],["getGPUInfo"]),
    ]:
        for tokens,label in ((positive,True),(negative,False)):
            cases.append({"family":family,"split":split,"category":"device_identity","tokens":tokens,"positive":label})
    return {"schema":"umber-finch.external-benchmark/v1","provenance":"synthetic","cases":cases}


class BenchmarkTests(unittest.TestCase):
    def test_feature_gate(self):
        data=challenge()
        proposal={"schema":"umber-finch.static-rule-candidate/v1","rules":{"device_identity":["MachineGuid","device_attestation_","machineId","hardwareProfileId"]}}
        result=benchmark.evaluate(data,proposal,benchmark.holdout_pin(data)["sha256"],1,2)
        self.assertEqual(result["gate"],"review_eligible")
        self.assertFalse(result["active_rules_changed"])

    def test_pin_mismatch(self):
        with self.assertRaises(ValueError):
            benchmark.evaluate(challenge(),{}, "0"*64)

    def test_family_leakage(self):
        data=challenge()
        data["cases"][-1]["family"]="family-1"
        with self.assertRaises(ValueError):
            benchmark.validate(data)

    def test_feature_leakage(self):
        data=challenge()
        data["cases"][-1]["tokens"]=data["cases"][1]["tokens"]
        with self.assertRaises(ValueError):
            benchmark.validate(data)

    def test_unapproved_feature(self):
        data=challenge()
        data["cases"][0]["tokens"]=["secret-value"]
        with self.assertRaises(ValueError):
            benchmark.validate(data)

    def test_wilson(self):
        interval=benchmark.wilson(1,1)
        self.assertLess(interval[0],1)
        self.assertAlmostEqual(interval[1],1)


class StaticTests(unittest.TestCase):
    def test_direct_call(self):
        result=analyze(module())
        self.assertEqual(result["direct_edges"],[{"from":1,"to":0,"call_sites":1}])
        self.assertEqual(result["reachable_import_candidates"],[{"index":0,"category_candidates":["device_identity"]}])
        self.assertNotIn("MachineGuid",json.dumps(result))

    def test_unknown_opcode(self):
        result=analyze(module(b"\x00\xfd\x00\x0b"))
        self.assertEqual(result["coverage"],"partial")
        self.assertFalse(result["direct_edges"])

    def test_indirect_partial(self):
        result=analyze(module(b"\x00\x11\x00\x00\x0b"))
        self.assertEqual(result["coverage"],"partial")
        self.assertEqual(result["indirect_call_sites"],1)

    def test_trailing_bytes(self):
        result=analyze(module(b"\x00\x0b\x00"))
        self.assertEqual(result["coverage"],"partial")

    def test_invalid_call_target(self):
        result=analyze(module(b"\x00\x10\x03\x0b"))
        self.assertEqual(result["coverage"],"partial")

    def test_dependencies(self):
        q=synthetic_events()[1]
        r={**q,"event_id":"event-999","kind":"report_field_observed","timestamp":"2026-12-25T00:00:02Z"}
        result=dependencies([q,r])
        self.assertEqual(len(result["edges"]),1)

    def test_dependencies_no_cross_scope(self):
        q=synthetic_events()[1]
        r={**q,"event_id":"event-999","scope":"scope-2","kind":"report_field_observed","timestamp":"2026-12-25T00:00:02Z"}
        self.assertEqual(dependencies([q,r])["edges"],[])

    def test_dependencies_ambiguous(self):
        q=synthetic_events()[1]
        q2={**q,"event_id":"event-998"}
        r={**q,"event_id":"event-999","kind":"report_field_observed","timestamp":"2026-12-25T00:00:02Z"}
        result=dependencies([q,q2,r])
        self.assertEqual(result["edges"],[])
        self.assertEqual(result["unmatched"]["ambiguous_many_queries"],1)

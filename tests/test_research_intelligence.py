"""Synthetic, deterministic coverage for v0.4's evidence-first workflow."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import shutil
import tempfile
import unittest

from umber_finch import corpus, claims, research_journal as journal, dossier, benchmark
from umber_finch.replay import synthetic_events
from umber_finch.native_inventory import inspect
from test_compounding import challenge


def claim_manifest(concept="system_language"):
    common={"vendor":"claude","build":"20.3155.1","surface":"desktop","provenance":"synthetic"}
    return {"schema":"umber-finch.claim-manifest/v1","claims":[
        {**common,"name":"claim-1","type":"atomic","concept":concept,"evidence_kind":"query_observed"},
        {**common,"name":"claim-2","type":"atomic","concept":"processor_model","evidence_kind":"query_observed"},
        {**common,"name":"claim-3","type":"all","dependencies":["claim-1","claim-2"]},
        {**common,"name":"claim-4","type":"any","dependencies":["claim-1","claim-2"]},
        {**common,"name":"claim-5","type":"all","dependencies":["claim-3","claim-4"]}]}


def proposal():
    return {"schema":"umber-finch.static-rule-candidate/v1","rules":{"device_identity":["MachineGuid","device_attestation_","machineId","hardwareProfileId"]}}


class ResearchTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.corpus=self.root/"corpus.db"
        self.journal=self.root/"journal.db"
        corpus.initialize(self.corpus)
        journal.initialize(self.journal)
        self.manifest=claim_manifest()
        self.events=[e for e in synthetic_events() if e["kind"]=="query_observed"]
        self.first=self.ingest("system_language","one")
        self.second=self.ingest("processor_model","two")
    def ingest(self,concept,name,scope="scope-1",vendor="claude",synthetic=True):
        e=next(e for e in self.events if e["concept"]==concept)
        path=self.root/(name+".jsonl")
        path.write_text(json.dumps({**e,"scope":scope,"synthetic":synthetic})+"\n")
        record=corpus.from_observations(path,vendor,"20.3155.1","desktop")
        return corpus.append(self.corpus,record)["record_digest"]
    def assessment(self):
        return {c["name"]:c for c in claims.evaluate(self.corpus,self.manifest,self.journal)["claims"]}
    def test_support_dependency(self):
        result=self.assessment()
        self.assertEqual(result["claim-1"]["state"],"observed_record")
        self.assertEqual(result["claim-5"]["state"],"derived_supported")
    def test_invalidation_propagates(self):
        journal.review(self.journal,self.corpus,"withdraw_record",self.first,self.second,"method_error")
        result=self.assessment()
        self.assertEqual(result["claim-1"]["state"],"invalidated")
        self.assertEqual(result["claim-3"]["state"],"dependency_blocked")
        self.assertEqual(result["claim-4"]["state"],"derived_supported")
        self.assertEqual(result["claim-5"]["state"],"dependency_blocked")
    def test_revalidate_record(self):
        journal.review(self.journal,self.corpus,"withdraw_record",self.first,self.second,"method_error")
        third=self.ingest("system_language","three","scope-3")
        journal.review(self.journal,self.corpus,"restore_record",self.first,third,"revalidated")
        self.assertEqual(self.assessment()["claim-5"]["state"],"derived_supported")
    def test_reject_reused_basis(self):
        journal.review(self.journal,self.corpus,"withdraw_record",self.first,self.second,"method_error")
        with self.assertRaises(ValueError):
            journal.review(self.journal,self.corpus,"restore_record",self.first,self.second,"revalidated")
    def test_challenge(self):
        target=self.assessment()["claim-1"]["id"]
        journal.review(self.journal,self.corpus,"challenge_claim",target,self.second,"contradictory_review")
        self.assertEqual(self.assessment()["claim-1"]["state"],"challenged")
        self.assertEqual(self.assessment()["claim-5"]["state"],"dependency_blocked")
    def test_rebuttal_scope_mismatch(self):
        target=self.assessment()["claim-1"]["id"]
        wrong=self.ingest("system_language","three","scope-3","codex")
        journal.review(self.journal,self.corpus,"challenge_claim",target,wrong,"contradictory_review")
        with self.assertRaises(ValueError):
            self.assessment()
    def test_counterfactual(self):
        result=claims.counterfactual(self.corpus,self.manifest,self.journal,[self.first])
        self.assertEqual(result["lost_supported_claims"],3)
        self.assertEqual(self.assessment()["claim-5"]["state"],"derived_supported")
    def test_unknown_exclusion(self):
        with self.assertRaises(ValueError):
            claims.counterfactual(self.corpus,self.manifest,self.journal,["0"*64])
    def test_cycle(self):
        self.manifest["claims"][2]["dependencies"]=["claim-5"]
        with self.assertRaises(ValueError):
            claims.validate(self.manifest)
    def test_cross_scope_dependency(self):
        self.manifest["claims"][2]["vendor"]="codex"
        with self.assertRaises(ValueError):
            claims.validate(self.manifest)
    def test_semantic_digest_changes_downstream(self):
        before=self.assessment()["claim-5"]["id"]
        modified=claim_manifest("time_zone")
        after={c["name"]:c for c in claims.evaluate(self.corpus,modified)["claims"]}["claim-5"]["id"]
        self.assertNotEqual(before,after)
    def test_corroboration_no_independence(self):
        self.ingest("system_language","three","scope-2")
        c=self.assessment()["claim-1"]
        self.assertEqual(c["distinct_record_count"],2)
        self.assertIn("not_independence",c["corroboration"])
    def test_priority(self):
        journal.review(self.journal,self.corpus,"withdraw_record",self.first,self.second,"method_error")
        rows=claims.research_priority(self.corpus,self.manifest,self.journal)["tasks"]
        self.assertEqual(rows[0]["concept"],"system_language")
        self.assertGreater(rows[0]["blocked_downstream_claims"],0)
    def test_vendor_separation(self):
        self.ingest("system_language","three","scope-2","codex")
        result=claims.cross_vendor(self.corpus)
        one=next(c for c in result["edges"] if c["concept"]=="system_language")
        self.assertEqual(one["distinct_vendor_labels"],2)
        self.assertEqual(self.assessment()["claim-1"]["distinct_record_count"],1)
    def test_anchor_failure(self):
        journal.review(self.journal,self.corpus,"withdraw_record",self.first,self.second,"method_error")
        with closing(sqlite3.connect(self.corpus)) as db,db:
            db.execute("DELETE FROM ledger")
        with self.assertRaises(ValueError):
            self.assessment()
    def test_journal_tamper(self):
        journal.review(self.journal,self.corpus,"withdraw_record",self.first,self.second,"method_error")
        with closing(sqlite3.connect(self.journal)) as db,db:
            db.execute("UPDATE events SET payload=? WHERE seq=1",(b"{}",))
        with self.assertRaises(ValueError):
            journal.read(self.journal)
    def test_qualification_journal_idempotent_and_reuse(self):
        data=challenge()
        pin=benchmark.holdout_pin(data)["sha256"]
        a=journal.qualify(self.journal,data,proposal(),pin,1,2)
        b=journal.qualify(self.journal,data,proposal(),pin,1,2)
        self.assertTrue(a["journal"]["inserted"])
        self.assertFalse(b["journal"]["inserted"])
        self.assertEqual(a["qualification"]["gate"],"review_eligible")
        with self.assertRaises(ValueError):
            journal.qualify(self.journal,data,proposal(),pin,2,2)
        self.assertEqual(journal.history(self.journal)["consumed_holdouts"],1)
    def test_qualification_reject_unknown_parent(self):
        data=challenge()
        with self.assertRaises(ValueError):
            journal.qualify(self.journal,data,proposal(),benchmark.holdout_pin(data)["sha256"],1,2,"0"*64)
    def test_release_files(self):
        journal.review(self.journal,self.corpus,"withdraw_record",self.first,self.second,"method_error")
        journal.read(self.journal)
        target=self.root/"renamed.db"
        self.journal.rename(target)
        self.assertEqual(journal.read(target)[1]["entries"],1)
    def test_report_reproducible(self):
        a=dossier.build(self.corpus,self.manifest,self.journal)
        b=dossier.build(self.corpus,self.manifest,self.journal)
        self.assertEqual(a,b)
        p=self.root/"report.json"
        dossier.write(self.corpus,self.manifest,self.journal,p)
        self.assertEqual(dossier.load(p),a)
        with self.assertRaises(FileExistsError):
            dossier.write(self.corpus,self.manifest,self.journal,p)
    def test_report_tamper(self):
        p=self.root/"report.json"
        dossier.write(self.corpus,self.manifest,self.journal,p)
        report=json.loads(p.read_bytes())
        report["report"]["state_counts"]={}
        p.write_text(json.dumps(report))
        with self.assertRaises(ValueError):
            dossier.load(p)
    @unittest.skipUnless(shutil.which("openssl"),"optional OpenSSL unavailable")
    def test_signed_report_and_reproduction(self):
        root=self.root
        report=root/"report.json"
        dossier.write(self.corpus,self.manifest,self.journal,report)
        key,pub,msg,sig=(root/x for x in ("key.pem","public.pem","message","sig"))
        cmd=shutil.which("openssl")
        try:
            subprocess.run([cmd,"genpkey","-algorithm","ED25519","-out",str(key)],check=True,capture_output=True)
            subprocess.run([cmd,"pkey","-in",str(key),"-pubout","-out",str(pub)],check=True,capture_output=True)
            msg.write_bytes(dossier.message(report))
            subprocess.run([cmd,"pkeyutl","-sign","-rawin","-inkey",str(key),"-in",str(msg),"-out",str(sig)],check=True,capture_output=True)
        except subprocess.CalledProcessError:
            self.skipTest("OpenSSL Ed25519 unavailable")
        pin=hashlib.sha256(pub.read_bytes()).hexdigest()
        self.assertTrue(dossier.verify(report,sig,pub,pin,self.corpus,self.journal,self.manifest)["reproduced"])
        journal.review(self.journal,self.corpus,"withdraw_record",self.first,self.second,"method_error")
        with self.assertRaises(ValueError):
            dossier.verify(report,sig,pub,pin,self.corpus,self.journal,self.manifest)


def pe_fixture():
    data=bytearray(512)
    data[:2]=b"MZ"
    struct.pack_into("<I",data,0x3c,64)
    data[64:68]=b"PE\0\0"
    struct.pack_into("<HHIIIHH",data,68,0x8664,1,0,0,0,112,0)
    struct.pack_into("<H",data,88,0x20b)
    off=200
    struct.pack_into("<II",data,off+16,16,480)
    struct.pack_into("<I",data,off+36,0x60000000)
    data[480:491]=b"MachineGuid"
    return bytes(data)


def elf_fixture():
    data=bytearray(256)
    data[:16]=b"\x7fELF\x02\x01\x01"+b"\0"*9
    struct.pack_into("<HHIQQQIHHHHHH",data,16,2,62,1,0,0,64,0,64,0,0,64,2,0)
    struct.pack_into("<IIQQQQIIQQ",data,128,0,1,6,0,224,16,0,0,1,0)
    data[224:235]=b"MachineGuid"
    return bytes(data)


def macho_fixture(bits=64):
    data=bytearray(192)
    if bits==64:
        struct.pack_into("<IIIIIIII",data,0,0xfeedfacf,0x1000007,0,2,1,72,0,0)
        struct.pack_into("<II16sQQQQIIII",data,32,0x19,72,b"",0,16,160,16,5,5,0,0)
    else:
        struct.pack_into("<IIIIIII",data,0,0xfeedface,7,0,2,1,56,0)
        struct.pack_into("<II16sIIIIIIII",data,28,1,56,b"",0,16,160,16,5,5,0,0)
    data[160:171]=b"MachineGuid"
    return bytes(data)


class NativeTests(unittest.TestCase):
    def test_pe(self):
        r=inspect(pe_fixture())
        self.assertEqual(r["format"],"pe")
        self.assertEqual(r["regions"][0]["category_candidates"],["device_identity"])
        self.assertNotIn("MachineGuid",json.dumps(r))
    def test_elf(self):
        r=inspect(elf_fixture())
        self.assertEqual(r["format"],"elf")
        self.assertEqual(len(r["regions"]),1)
    def test_macho_64(self):
        r=inspect(macho_fixture())
        self.assertEqual(r["format"],"macho")
        self.assertEqual(r["bits"],64)
        self.assertEqual(len(r["regions"]),1)
    def test_macho_32(self):
        r=inspect(macho_fixture(32))
        self.assertEqual(r["bits"],32)
        self.assertEqual(len(r["regions"]),1)
    def test_universal(self):
        thin=macho_fixture()
        data=struct.pack(">II",0xcafebabe,1)+struct.pack(">IIIII",0x1000007,0,32,len(thin),0)+bytes(4)+thin
        self.assertEqual(inspect(data)["slices"][0]["format"],"macho")
    def test_pe_bad_offsets(self):
        data=bytearray(pe_fixture())
        struct.pack_into("<I",data,220,9999)
        with self.assertRaises(ValueError):
            inspect(bytes(data))
    def test_elf_truncated(self):
        with self.assertRaises(ValueError):
            inspect(elf_fixture()[:128])
    def test_macho_truncated(self):
        with self.assertRaises(ValueError):
            inspect(macho_fixture()[:50])
    def test_fat_overlap(self):
        thin=macho_fixture()
        header=struct.pack(">II",0xcafebabe,2)+struct.pack(">IIIII",0x1000007,0,48,len(thin),0)*2
        with self.assertRaises(ValueError):
            inspect(header+thin)
    def test_unknown(self):
        with self.assertRaises(ValueError):
            inspect(b"not a binary")

if __name__=="__main__":
    unittest.main()

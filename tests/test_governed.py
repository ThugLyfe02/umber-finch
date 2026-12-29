"""Adversarial and integration regression tests for local research trust gates."""
import copy
import hashlib
import json
from pathlib import Path
import random
import shutil
import subprocess
import tempfile
import unittest

from umber_finch import assurance, benchmark, claims, corpus, dossier, governed, lineage, research_journal, research_metrics
from umber_finch.native_inventory import inspect
from umber_finch.replay import synthetic_events
from test_compounding import challenge
from test_research_intelligence import claim_manifest, pe_fixture, elf_fixture, macho_fixture


class ProtocolTests(unittest.TestCase):
    def test_train_only(self):
        data=challenge()
        commitment=governed.challenge(data)
        train=governed.training_export(data)
        r=governed.training_proposal(train,commitment)
        self.assertIn("hardwareProfileId",r["proposal"]["rules"]["device_identity"])
        self.assertEqual(r["commitment"],governed.candidate_commitment(commitment,r["proposal"]))
    def test_holdout_input_rejected(self):
        data=challenge()
        with self.assertRaises(ValueError):
            governed.training_proposal(data,governed.challenge(data))
    def test_training_tamper(self):
        data=challenge()
        train=governed.training_export(data)
        train["cases"][0]["positive"]=not train["cases"][0]["positive"]
        with self.assertRaises(ValueError):
            governed.training_proposal(train,governed.challenge(data))
    def test_commitment_order_stable(self):
        data=challenge()
        first=governed.challenge(data)
        data["cases"].reverse()
        self.assertEqual(first,governed.challenge(data))
    def test_heldout_change_committed(self):
        data=challenge()
        prior=governed.challenge(data)
        data["cases"][-1]["positive"]=True
        next=governed.challenge(data)
        self.assertEqual(prior["training_digest"],next["training_digest"])
        self.assertNotEqual(prior["holdout_digest"],next["holdout_digest"])
    def test_candidate_private_literal_rejected(self):
        with self.assertRaises(ValueError):
            governed.candidate_commitment(governed.challenge(challenge()),{"schema":"umber-finch.static-rule-candidate/v1","rules":{"device_identity":["not-public"]}})
    def test_paired_family_report(self):
        data=challenge()
        c=governed.challenge(data)
        proposal=governed.training_proposal(governed.training_export(data),c)["proposal"]
        r=governed.paired_family_report(data,proposal,c["holdout_digest"])
        self.assertEqual(r["improved_families"],2)
        self.assertEqual(r["regressed_families"],0)
        self.assertAlmostEqual(r["two_sided_sign_test_p"],.5)
        with self.assertRaises(ValueError):
            governed.paired_family_report(data,proposal,"0"*64)
    def test_domains_differ(self):
        data=challenge()
        c=governed.challenge(data)
        result=governed.training_proposal(governed.training_export(data),c)
        self.assertTrue(governed.challenge_message(c).startswith(governed.CHALLENGE))
        self.assertTrue(governed.candidate_message(result["commitment"]).startswith(governed.CANDIDATE))


class SignedTests(unittest.TestCase):
    def setUp(self):
        self.openssl=shutil.which("openssl")
        if not self.openssl:
            self.skipTest("OpenSSL unavailable")
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.j=self.root/"journal.db"
        research_journal.initialize(self.j)
    def sign(self,name,message,existing=None):
        priv=self.root/(name+".priv.pem") if existing is None else existing
        pub=self.root/(name+".pub.pem")
        src=self.root/(name+".message")
        sig=self.root/(name+".sig")
        try:
            if existing is None:
                subprocess.run([self.openssl,"genpkey","-algorithm","ED25519","-out",str(priv)],check=True,capture_output=True)
            subprocess.run([self.openssl,"pkey","-in",str(priv),"-pubout","-out",str(pub)],check=True,capture_output=True)
            src.write_bytes(message)
            subprocess.run([self.openssl,"pkeyutl","-sign","-rawin","-inkey",str(priv),"-in",str(src),"-out",str(sig)],check=True,capture_output=True)
        except subprocess.CalledProcessError:
            self.skipTest("Ed25519 unavailable")
        return sig,pub,hashlib.sha256(pub.read_bytes()).hexdigest()
    def prepared(self,same_key=False):
        data=challenge()
        c=governed.challenge(data)
        result=governed.training_proposal(governed.training_export(data),c)
        curator=self.sign("curator",governed.challenge_message(c))
        evaluator=self.sign("evaluator",governed.candidate_message(result["commitment"]),self.root/"curator.priv.pem" if same_key else None)
        return [self.j,data,result["proposal"],c,*curator,result["commitment"],*evaluator]
    def test_signed_qualification(self):
        args=self.prepared()
        r=governed.qualify(*args,1,2)
        self.assertEqual(r["qualification"]["gate"],"review_eligible")
        self.assertFalse(r["active_rules_changed"])
        self.assertIn("authorization",research_journal.history(self.j)["qualifications"][0])
        self.assertFalse(governed.qualify(*args,1,2)["journal"]["inserted"])
    def test_reproduce_and_refine(self):
        args=self.prepared()
        first=governed.qualify(*args,1,2)
        event=first["journal"]["event_id"]
        self.assertTrue(governed.reproduce(self.j,event,args[1],args[2])["reproduced"])
        data=copy.deepcopy(args[1])
        data["cases"][4]["tokens"]=["hardwareProfileId","getGPUInfo"]
        with self.assertRaises(ValueError):
            governed.reproduce(self.j,event,data,args[2])
        c=governed.challenge(data)
        result=governed.training_proposal(governed.training_export(data),c,self.j,event)
        self.assertEqual(result["commitment"]["parent_event"],event)
        curator=self.sign("curator2",governed.challenge_message(c))
        evaluator=self.sign("evaluator2",governed.candidate_message(result["commitment"]))
        new_args=[self.j,data,result["proposal"],c,*curator,result["commitment"],*evaluator]
        with self.assertRaises(ValueError):
            governed.qualify(*new_args,1,2)
        second=governed.qualify(*new_args,1,2,event)
        self.assertEqual(second["qualification"]["gate"],"review_eligible")
        self.assertEqual(research_journal.history(self.j)["consumed_holdouts"],2)
    def test_same_key_rejected(self):
        args=self.prepared(True)
        with self.assertRaises(ValueError):
            governed.qualify(*args,1,2)
    def test_wrong_signature(self):
        args=self.prepared()
        args[8]=args[4]
        with self.assertRaises(ValueError):
            governed.qualify(*args,1,2)
        self.assertEqual(research_journal.history(self.j)["consumed_holdouts"],0)
    def test_changed_candidate_rejected(self):
        args=self.prepared()
        args[2]["rules"]["device_identity"].pop()
        with self.assertRaises(ValueError):
            governed.qualify(*args,1,2)
    def test_cost_accounting(self):
        result=governed.qualify(*self.prepared(),1,2)
        costs={"schema":"umber-finch.research-costs/v1","costs":[{"event_id":result["journal"]["event_id"],"elapsed_ms":3600000,"compute_ms":1800000}]}
        report=research_metrics.accounting(self.j,costs)
        self.assertEqual(report["groups"][0]["review_eligible_per_elapsed_hour"],1)
        self.assertEqual(report["unpriced_attempts"],0)
        costs["costs"]*=2
        with self.assertRaises(ValueError):
            research_metrics.accounting(self.j,costs)
    def make_corpus(self):
        db=self.root/"corpus.db"
        corpus.initialize(db)
        for i in range(3):
            event=next(e for e in synthetic_events() if e["kind"]=="query_observed" and e["concept"]=="system_language")
            p=self.root/("event"+str(i)+".jsonl")
            p.write_text(json.dumps({**event,"scope":"scope-"+str(i+1)})+"\n")
            corpus.append(db,corpus.from_observations(p,"claude","20.3155.1","desktop"))
        return db
    def test_gateway_reproduction(self):
        db=self.make_corpus()
        report=self.root/"dossier.json"
        manifest=claim_manifest()
        dossier.write(db,manifest,self.j,report)
        signature,key,pin=self.sign("dossier",dossier.message(report))
        c=corpus.checkpoint(db)["head"]
        j=research_journal.read(self.j)[1]["head"]
        self.assertTrue(assurance.gateway(report,signature,key,pin,db,manifest,self.j,c,j)["admitted"])
        with self.assertRaises(ValueError):
            assurance.gateway(report,signature,key,pin,db,manifest,self.j,"f"*64,j)
    def test_federated_summary(self):
        db=self.make_corpus()
        d=assurance.summarize(db,self.j,claim_manifest())
        self.assertEqual(len(d["categories"]),1)
        self.assertEqual(d["categories"][0]["support_band"],"3-9")
        self.assertNotIn("build",json.dumps(d))
        self.assertNotIn("scope",json.dumps(d))
        self.assertEqual(assurance.summarize(db,self.j,claim_manifest(),4)["categories"],[])
        a=self.sign("a",assurance.summary_message(d))
        b=self.sign("b",assurance.summary_message(d))
        self.assertEqual(assurance.combine([(d,*a),(d,*b)])["categories"][0]["publisher_key_count"],2)
        with self.assertRaises(ValueError):
            assurance.combine([(d,*a),(d,*a)])
        changed=copy.deepcopy(d)
        changed["categories"][0]["support_band"]="50+"
        with self.assertRaises(ValueError):
            assurance.combine([(changed,*a)])


class StructuralTests(unittest.TestCase):
    def test_lineage(self):
        with tempfile.TemporaryDirectory() as temp:
            a,b=Path(temp)/"a",Path(temp)/"b"
            a.write_bytes(elf_fixture())
            b.write_bytes(elf_fixture())
            self.assertEqual(lineage.compare(a,b)["exact_region_jaccard"],1)
            body=bytearray(elf_fixture())
            body[224:235]=b"\0"*11
            b.write_bytes(body)
            r=lineage.compare(a,b)
            self.assertEqual(r["shared_region_count"],0)
            self.assertEqual(r["no_longer_present_static_categories"][0]["category"],"device_identity")
    def test_architecture_not_merged(self):
        with tempfile.TemporaryDirectory() as temp:
            a,b=Path(temp)/"a",Path(temp)/"b"
            a.write_bytes(elf_fixture())
            b.write_bytes(pe_fixture())
            self.assertEqual(lineage.compare(a,b)["shared_region_count"],0)
    def test_mutation_robustness(self):
        rng=random.Random(127)
        for fixture in (pe_fixture(),elf_fixture(),macho_fixture()):
            for _ in range(100):
                body=bytearray(fixture)
                for i in range(rng.randint(1,8)):
                    body[rng.randrange(len(body))]=rng.randrange(256)
                try:
                    r=inspect(bytes(body))
                    self.assertEqual(r["sha256"],hashlib.sha256(body).hexdigest())
                except ValueError:
                    pass
    def test_truncation_robustness(self):
        for fixture in (pe_fixture(),elf_fixture(),macho_fixture()):
            for n in range(len(fixture)):
                try:
                    r=inspect(fixture[:n])
                    self.assertEqual(r["bytes"],n)
                except ValueError:
                    pass
    def test_beta_model(self):
        doc={"schema":"umber-finch.beta-plan/v1","tasks":[{"id":"a","successes":8,"failures":2,"prior_alpha":1,"prior_beta":1,"cost":1}]}
        row=research_metrics.posterior_plan(doc)["tasks"][0]
        self.assertAlmostEqual(row["posterior_mean"],.75)
        doc["tasks"][0]["successes"]=True
        with self.assertRaises(ValueError):
            research_metrics.posterior_plan(doc)

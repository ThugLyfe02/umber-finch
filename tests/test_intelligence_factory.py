"""Tests for bounded research campaigns, temporal replay and trust boundaries."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from umber_finch import corpus, claims, dossier, governed, lineage, orchestration, research_journal, temporal, tenant, vault
from umber_finch.replay import synthetic_events
from test_compounding import challenge
from test_research_intelligence import claim_manifest, elf_fixture, proposal
import test_governed


def portfolio():
    return {"schema":"umber-finch.experiment-portfolio/v1","budget":4,"tasks":[
        {"id":"large","cost":3,"prior":.5,"sensitivity":1,"specificity":1},
        {"id":"small-a","cost":2,"prior":.5,"sensitivity":.99,"specificity":.99},
        {"id":"small-b","cost":2,"prior":.5,"sensitivity":.99,"specificity":.99}]}


class CampaignTests(unittest.TestCase):
    def test_knapsack_beats_greedy_largest(self):
        r=orchestration.schedule(portfolio())
        self.assertEqual([t["id"] for t in r["selected"]],["small-a","small-b"])
        self.assertEqual(r["scheduled_cost"],4)
    def test_budget_validation(self):
        p=portfolio()
        p["budget"]=True
        with self.assertRaises(ValueError):
            orchestration.schedule(p)
    def test_zero_gain_deferred(self):
        p=portfolio()
        p["tasks"][0]["sensitivity"]=.5
        p["tasks"][0]["specificity"]=.5
        self.assertIn("large",orchestration.schedule(p)["deferred"])
    def test_repair_training_only(self):
        data=challenge()
        c=governed.challenge(data)
        blank={"schema":"umber-finch.static-rule-candidate/v1","rules":{}}
        r=orchestration.repair(governed.training_export(data),c,blank,32)
        self.assertLess(r["final_training_errors"],r["initial_training_errors"])
        self.assertFalse(r["baseline_regression_remaining"])
        self.assertFalse(r["active_rules_changed"])
        with self.assertRaises(ValueError):
            orchestration.repair(data,c,blank)
    def test_trial_limit(self):
        data=challenge()
        r=orchestration.repair(governed.training_export(data),governed.challenge(data),proposal(),1)
        self.assertLessEqual(r["trials"],1)
    def test_campaign(self):
        data=challenge()
        p=portfolio()
        jobs=[{"id":row["id"],"training":governed.training_export(data),"commitment":governed.challenge(data),"proposal":proposal()} for row in p["tasks"]]
        r=orchestration.run_campaign(p,jobs)
        self.assertEqual(len(r["results"]),2)
        self.assertLessEqual(r["trials_used"],4)
        jobs[0]["id"]="foreign"
        with self.assertRaises(ValueError):
            orchestration.run_campaign(p,jobs)
    def test_transfer_overlap(self):
        source=challenge()
        pin=governed.challenge(source)["holdout_digest"]
        with self.assertRaises(ValueError):
            orchestration.transfer(source,source,proposal(),pin,pin)
    def test_transfer_disjoint(self):
        source=challenge()
        target=copy.deepcopy(source)
        for c in target["cases"]:
            c["family"]="family-"+str(100+int(c["family"].split("-")[1]))
            c["tokens"].append("graphicsDriverVersion")
        r=orchestration.transfer(source,target,proposal(),governed.challenge(source)["holdout_digest"],governed.challenge(target)["holdout_digest"])
        self.assertEqual(r["target"]["families"],2)
        self.assertFalse(r["active_rules_changed"])
    def test_structural_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            a,b=Path(tmp)/"a",Path(tmp)/"b"
            a.write_bytes(elf_fixture())
            body=bytearray(elf_fixture())
            body[-17]=17
            b.write_bytes(body)
            r=lineage.structural_profile(a,b)
            self.assertEqual(r["profile_jaccard"],1)
            self.assertNotEqual(r["before_sha256"],r["after_sha256"])


class TemporalTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.c=self.root/"corpus.db"
        self.j=self.root/"journal.db"
        corpus.initialize(self.c)
        research_journal.initialize(self.j)
        self.m=claim_manifest()
        self.ids=[]
        for i,concept in enumerate(("system_language","processor_model","processor_model")):
            e=next(e for e in synthetic_events() if e["kind"]=="query_observed" and e["concept"]==concept)
            p=self.root/("e"+str(i))
            p.write_text(json.dumps({**e,"scope":"scope-"+str(i+1)})+"\n")
            self.ids.append(corpus.append(self.c,corpus.from_observations(p,"claude","20.3155.1","desktop"))["record_digest"])
    def test_temporal_invalidation(self):
        research_journal.review(self.j,self.c,"withdraw_record",self.ids[0],self.ids[1],"method_error")
        t=temporal.timeline(self.c,self.j,self.m,[{"corpus_entries":0,"journal_entries":0},{"corpus_entries":3,"journal_entries":0},{"corpus_entries":3,"journal_entries":1}],1)
        self.assertEqual(len(t["snapshots"]),3)
        self.assertIn("derived_supported",{x["current"]["state"] for x in t["snapshots"][1]["changes"]})
        self.assertIn("invalidated",{x["current"]["state"] for x in t["snapshots"][2]["changes"]})
        self.assertTrue(any(x["current"]["review_due"] for x in t["snapshots"][1]["changes"]))
    def test_incompatible_prefix(self):
        research_journal.review(self.j,self.c,"withdraw_record",self.ids[0],self.ids[1],"method_error")
        with self.assertRaises(ValueError):
            temporal.timeline(self.c,self.j,self.m,[{"corpus_entries":1,"journal_entries":1}])
    def test_nonmonotonic(self):
        with self.assertRaises(ValueError):
            temporal.timeline(self.c,self.j,self.m,[{"corpus_entries":3,"journal_entries":0},{"corpus_entries":1,"journal_entries":0}])
    def test_consensus_separates_scope(self):
        manifest=copy.deepcopy(self.m)
        atomic=copy.deepcopy(manifest["claims"][0])
        atomic["name"]="claim-9"
        atomic["vendor"]="codex"
        manifest["claims"].append(atomic)
        r=temporal.consensus(self.c,self.j,manifest)
        group=next(g for g in r["groups"] if g["concept"]=="system_language")
        self.assertEqual(group["classification"],"mixed_support_or_review")
        self.assertEqual({r["state"] for r in group["scope_observations"]},{"unsupported","observed_record"})


class WitnessTests(unittest.TestCase):
    setUp=test_governed.SignedTests.setUp
    sign=test_governed.SignedTests.sign
    make_corpus=test_governed.SignedTests.make_corpus

    def prepare(self):
        data=challenge()
        c=governed.challenge(data)
        p=governed.training_proposal(governed.training_export(data),c)
        a=self.sign("curator",governed.challenge_message(c))
        b=self.sign("evaluator",governed.candidate_message(p["commitment"]))
        # Generate witness key with a disposable domain message first, then sign receipt.
        w=self.sign("witness",b"initial")
        receipt=vault.receipt(c,p["commitment"],a[2],b[2],w[2])
        w=self.sign("witness-final",vault.message(receipt),self.root/"witness.priv.pem")
        path=self.root/"vault.db"
        vault.initialize(path)
        return path,data,p,c,a,b,w,receipt
    def test_witnessed_qualification_and_retry(self):
        path,data,p,c,a,b,w,r=self.prepare()
        args=[path,self.j,data,p["proposal"],c,p["commitment"],r,*a[:2],*b[:2],*w[:2]]
        first=vault.qualify(*args,1,2)
        self.assertTrue(first["reservation"]["inserted"])
        self.assertFalse(vault.qualify(*args,1,2)["reservation"]["inserted"])
        self.assertEqual(first["qualification"]["qualification"]["gate"],"review_eligible")
    def test_wrong_witness_sig(self):
        path,data,p,c,a,b,w,r=self.prepare()
        with self.assertRaises(ValueError):
            vault.register(path,c,p["commitment"],r,*a[:2],*b[:2],a[0],w[1])
    def test_conflicting_candidate_reservation(self):
        path,data,p,c,a,b,w,r=self.prepare()
        vault.register(path,c,p["commitment"],r,*a[:2],*b[:2],*w[:2])
        new={"schema":"umber-finch.static-rule-candidate/v1","rules":{}}
        cand=governed.candidate_commitment(c,new)
        b2=self.sign("evaluator2",governed.candidate_message(cand))
        r2=vault.receipt(c,cand,a[2],b2[2],w[2])
        w2=self.sign("witness2",vault.message(r2),self.root/"witness.priv.pem")
        with self.assertRaises(ValueError):
            vault.register(path,c,cand,r2,*a[:2],*b2[:2],*w2[:2])
    def test_tenant_bound_admission(self):
        db=self.make_corpus()
        manifest=claim_manifest()
        report=self.root/"dossier.json"
        dossier.write(db,manifest,self.j,report)
        r=self.sign("report",dossier.message(report))
        a=self.sign("authority",b"initial")
        grant={"schema":"umber-finch.tenant-grant/v1","tenant":"tenant-a","role":"assurance_verifier",
               "dossier_digest":dossier.load(report)["sha256"],"corpus_head":corpus.checkpoint(db)["head"],
               "journal_head":research_journal.read(self.j)[1]["head"],"report_signer_pin":r[2],"authority_pin":a[2]}
        a=self.sign("authority-final",tenant.grant_message(grant),self.root/"authority.priv.pem")
        params=[grant,*a,report,*r,db,manifest,self.j]
        self.assertTrue(tenant.admit("tenant-a",*params)["admission"]["admitted"])
        with self.assertRaises(ValueError):
            tenant.admit("tenant-b",*params)

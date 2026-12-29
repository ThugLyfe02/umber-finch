"""Offline, two-role commitment protocol for independent benchmark custody.

The protocol binds a fixed challenge, training-derived proposal and evaluator
approval. It cannot prove that an operator actually kept a holdout secret or
that labels are true; custody and commitment chronology are external controls.
"""
from __future__ import annotations
import base64
import hashlib
from . import benchmark, corpus, research_journal
from .evidence import canonical
from .qualification import PROPOSAL_VOCABULARY, candidate_rules
from .registry import bounded, verify_detached
from .taxonomy import STATIC_RULES

CHALLENGE = b"UMBER-FINCH-CURATOR-COMMITMENT-V1\0"
CANDIDATE = b"UMBER-FINCH-CANDIDATE-COMMITMENT-V1\0"


def split(data):
    data = benchmark.validate(data)
    train = [c for c in data["cases"] if c["split"] == "train"]
    held = [c for c in data["cases"] if c["split"] == "holdout"]
    if not train or not held:
        raise ValueError("both benchmark splits required")
    return data, train, held


def challenge(data):
    data, train, held = split(data)
    return {"schema":"umber-finch.curator-commitment/v1",
            "training_digest":corpus.digest({"provenance":data["provenance"],"cases":train}),
            "holdout_digest":corpus.digest({"provenance":data["provenance"],"cases":held}),
            "corpus_digest":corpus.digest(data),
            "provenance":data["provenance"],
            "baseline_digest":research_journal.base_rules_digest()}


def challenge_message(commitment):
    required={"schema","training_digest","holdout_digest","corpus_digest","provenance","baseline_digest"}
    if not isinstance(commitment,dict) or set(commitment)!=required or commitment["schema"]!="umber-finch.curator-commitment/v1":
        raise ValueError("invalid challenge commitment")
    if not all(corpus._sha(commitment[k]) for k in required-{"schema","provenance"}) or commitment["provenance"] not in ("synthetic","analyst_labeled_unverified"):
        raise ValueError("invalid challenge fields")
    return CHALLENGE+canonical(commitment)


def training_export(data):
    data, train, _=split(data)
    return {"schema":data["schema"],"provenance":data["provenance"],"cases":train}


def training_proposal(training, commitment, journal=None, parent=None):
    challenge_message(commitment)
    training=benchmark.validate(training)
    if any(c["split"]!="train" for c in training["cases"]):
        raise ValueError("training input may not contain holdout")
    if commitment["provenance"]!=training["provenance"] or commitment["baseline_digest"]!=research_journal.base_rules_digest() or commitment["training_digest"]!=corpus.digest({"provenance":training["provenance"],"cases":training["cases"]}):
        raise ValueError("training commitment mismatch")
    current=dict(STATIC_RULES)
    if (journal is None)!=(parent is None):
        raise ValueError("both parent and journal required for refinement")
    if parent is not None:
        state=research_journal.history(journal)
        prior=next((q for q in state["qualifications"] if q["event_id"]==parent),None)
        if prior is None or prior["gate"]!="review_eligible" or prior["base_rules"]!=commitment["baseline_digest"]:
            raise ValueError("ineligible refinement parent")
        current.update(candidate_rules(prior["proposal"]))
    selected=[]
    for category, markers in sorted(PROPOSAL_VOCABULARY.items()):
        for marker in sorted(markers):
            trial=dict(current)
            trial[category]=tuple(sorted(set(current[category])|{marker}))
            before=benchmark.counts(current,training["cases"])["total"]
            after=benchmark.counts(trial,training["cases"])["total"]
            if after["fp"]<=before["fp"] and after["fn"]<before["fn"]:
                current=trial
                selected.append(category)
    proposal={"schema":"umber-finch.static-rule-candidate/v1",
              "rules":{k:[v.decode("ascii") for v in values] for k,values in sorted(current.items()) if set(values)!=set(STATIC_RULES[k])}}
    return {"proposal":proposal,"commitment":candidate_commitment(commitment,proposal,parent),
            "warning":"Training-only deterministic selection; no claim of improvement before held-out evaluation."}


def candidate_commitment(commitment,proposal,parent=None):
    challenge_message(commitment)
    rules=candidate_rules(proposal)
    if any(t.decode("ascii") not in benchmark.VOCAB for values in rules.values() for t in values):
        raise ValueError("only approved public literals")
    if parent is not None and not corpus._sha(parent):
        raise ValueError("invalid lineage parent")
    value={"schema":"umber-finch.candidate-commitment/v1","challenge_digest":corpus.digest(commitment),
            "proposal_digest":corpus.digest(proposal),"baseline_digest":commitment["baseline_digest"]}
    if parent is not None:
        value["parent_event"]=parent
    return value


def candidate_message(value):
    required={"schema","challenge_digest","proposal_digest","baseline_digest"}
    if not isinstance(value,dict) or set(value) not in (required,required|{"parent_event"}) or value["schema"]!="umber-finch.candidate-commitment/v1" or not all(corpus._sha(value[k]) for k in set(value)-{"schema"}):
        raise ValueError("invalid candidate commitment")
    return CANDIDATE+canonical(value)


def key_identity(path,pin):
    # Compare actual key encoding, not merely PEM file formatting.
    pem=bounded(path,4096)
    if hashlib.sha256(pem).hexdigest()!=pin:
        raise ValueError("key identity pin mismatch")
    try:
        data=base64.b64decode(b"".join(pem.splitlines()[1:-1]),validate=True)
    except ValueError as exc:
        raise ValueError("invalid key encoding") from exc
    if len(data)!=44 or data[:12]!=bytes.fromhex("302a300506032b6570032100"):
        raise ValueError("invalid Ed25519 key")
    return hashlib.sha256(data).hexdigest()


def qualify(journal,data,proposal,curator_commitment,curator_signature,curator_key,curator_pin,
            evaluator_commitment,evaluator_signature,evaluator_key,evaluator_pin,
            minimum_per_class=5,minimum_families=2,parent=None):
    if curator_commitment!=challenge(data) or evaluator_commitment!=candidate_commitment(curator_commitment,proposal,parent):
        raise ValueError("commitment mismatch")
    if curator_pin==evaluator_pin or key_identity(curator_key,curator_pin)==key_identity(evaluator_key,evaluator_pin):
        raise ValueError("distinct curator and evaluator keys required")
    verify_detached(challenge_message(curator_commitment),curator_signature,curator_key,curator_pin)
    verify_detached(candidate_message(evaluator_commitment),evaluator_signature,evaluator_key,evaluator_pin)
    authorization={"curator_pin":curator_pin,"evaluator_pin":evaluator_pin,
                   "challenge_digest":corpus.digest(curator_commitment),"candidate_digest":corpus.digest(evaluator_commitment)}
    result=research_journal.qualify(journal,data,proposal,curator_commitment["holdout_digest"],minimum_per_class,minimum_families,parent,authorization=authorization)
    return {"schema":"umber-finch.governed-qualification/v1","curator_pin":curator_pin,
            "evaluator_pin":evaluator_pin,"challenge_digest":corpus.digest(curator_commitment),
            "candidate_digest":corpus.digest(evaluator_commitment),
            "qualification":result["qualification"],"journal":result["journal"],
            "active_rules_changed":False,
            "warning":"Distinct pinned keys authenticate commitments, not persons, label validity, secrecy or commitment chronology. Retain signed commitments independently."}


def reproduce(journal,event_id,data,proposal):
    """Re-execute the exact qualification without altering journal state."""
    if not corpus._sha(event_id):
        raise ValueError("invalid event identity")
    history=research_journal.history(journal)
    event=next((q for q in history["qualifications"] if q["event_id"]==event_id),None)
    if event is None or event["proposal"]!=proposal or event["base_rules"]!=research_journal.base_rules_digest():
        raise ValueError("qualification or baseline mismatch")
    r=benchmark.evaluate(data,proposal,event["holdout_digest"],**event["support"])
    if corpus.digest(r)!=event["evaluation_digest"] or event["corpus_digest"]!=r["corpus_digest"]:
        raise ValueError("qualification does not reproduce")
    return {"schema":"umber-finch.qualification-reproduction/v1","event_id":event_id,
            "evaluation_digest":event["evaluation_digest"],"journal_checkpoint":history["checkpoint"],
            "reproduced":True,"gate":r["gate"],
            "warning":"Reproduced numerical qualification, not independently reverified curator signatures."}


def paired_family_report(data,proposal,expected_holdout):
    """Describe paired error changes at family rather than sample level."""
    import math
    from collections import defaultdict
    data,_,held=split(data)
    if challenge(data)["holdout_digest"]!=expected_holdout:
        raise ValueError("holdout commitment mismatch")
    rules=dict(STATIC_RULES)
    rules.update(candidate_rules(proposal))
    if any(t.decode("ascii") not in benchmark.VOCAB for values in rules.values() for t in values):
        raise ValueError("only approved public vocabulary")
    groups=defaultdict(list)
    for row in held:
        groups[row["family"]].append(row)
    wins=losses=ties=0
    for family in groups.values():
        b=benchmark.counts(STATIC_RULES,family)["total"]
        c=benchmark.counts(rules,family)["total"]
        change=(b["fp"]+b["fn"])-(c["fp"]+c["fn"])
        wins+=change>0
        losses+=change<0
        ties+=change==0
    n=wins+losses
    # Stable log-space exact two-sided sign test (up to MAX_CASES families).
    if n:
        terms=[math.lgamma(n+1)-math.lgamma(i+1)-math.lgamma(n-i+1)-n*math.log(2)
               for i in range(min(wins,losses)+1)]
        peak=max(terms)
        p=min(1.0,2*math.exp(peak)*sum(math.exp(t-peak) for t in terms))
    else:
        p=None
    return {"schema":"umber-finch.paired-family-report/v1","holdout_digest":expected_holdout,
            "proposal_digest":corpus.digest(proposal),"families":len(groups),
            "improved_families":wins,"regressed_families":losses,"tied_families":ties,
            "two_sided_sign_test_p":p,"warning":"Descriptive paired sign test assumes independently sampled families; multiple comparisons and repeated evaluation not controlled. Does not promote rules."}

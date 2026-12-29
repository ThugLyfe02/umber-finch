"""Auditable research yield and descriptive beta-binomial planning.

Costs are operator-supplied and joined to verified qualification events.
Different holdouts are not comparable as an improvement time series.
"""
from . import corpus, research_journal
from collections import defaultdict
import math


def accounting(journal,document):
    if not isinstance(document,dict) or set(document)!={"schema","costs"} or document["schema"]!="umber-finch.research-costs/v1":
        raise ValueError("invalid cost document")
    history=research_journal.history(journal)
    events={q["event_id"]:q for q in history["qualifications"]}
    costs=document["costs"]
    if not isinstance(costs,list) or len(costs)>len(events):
        raise ValueError("invalid cost count")
    seen=set()
    groups=defaultdict(lambda:{"attempts":0,"review_eligible":0,"elapsed_ms":0,"compute_ms":0,"paired_error_reduction":0})
    for row in costs:
        if not isinstance(row,dict) or set(row)!={"event_id","elapsed_ms","compute_ms"} or not corpus._sha(row["event_id"]) or row["event_id"] not in events or row["event_id"] in seen:
            raise ValueError("invalid cost event")
        if any(type(row[k]) is not int or not 1<=row[k]<=10**12 for k in ("elapsed_ms","compute_ms")):
            raise ValueError("invalid resource count")
        seen.add(row["event_id"])
        event=events[row["event_id"]]
        group=groups[event["provenance"]]
        group["attempts"]+=1
        group["review_eligible"]+=event["gate"]=="review_eligible"
        group["elapsed_ms"]+=row["elapsed_ms"]
        group["compute_ms"]+=row["compute_ms"]
        error=event["errors"]["holdout"]
        group["paired_error_reduction"]+=error["baseline"]-error["challenger"]
    result=[]
    for provenance,group in sorted(groups.items()):
        result.append({"provenance":provenance,**group,
                       "review_eligible_per_elapsed_hour":group["review_eligible"]*3600000/group["elapsed_ms"],
                       "paired_errors_reduced_per_compute_hour":group["paired_error_reduction"]*3600000/group["compute_ms"]})
    return {"schema":"umber-finch.research-yield/v1","checkpoint":history["checkpoint"],
            "cost_digest":corpus.digest(document),"unpriced_attempts":len(events)-len(seen),"groups":result,
            "warning":"Operator costs are not independently verified. Paired reductions on different holdouts are descriptive, not additive generalization gains."}


def posterior_plan(document):
    if not isinstance(document,dict) or set(document)!={"schema","tasks"} or document["schema"]!="umber-finch.beta-plan/v1":
        raise ValueError("invalid posterior plan")
    rows=document["tasks"]
    if not isinstance(rows,list) or not 1<=len(rows)<=1000:
        raise ValueError("invalid task count")
    seen=set()
    result=[]
    from .uncertainty import LABEL
    for row in rows:
        if not isinstance(row,dict) or set(row)!={"id","successes","failures","prior_alpha","prior_beta","cost"}:
            raise ValueError("invalid task")
        id=row["id"]
        if not isinstance(id,str) or not LABEL.fullmatch(id) or id in seen:
            raise ValueError("invalid task identity")
        seen.add(id)
        if not all(corpus._number(row[k],1000000) for k in ("successes","failures")):
            raise ValueError("invalid outcomes")
        for k in ("prior_alpha","prior_beta","cost"):
            v=row[k]
            if type(v) not in (int,float) or not 0.000001<=v<=1e9 or not math.isfinite(v):
                raise ValueError("invalid prior/cost")
        a=row["prior_alpha"]+row["successes"]
        b=row["prior_beta"]+row["failures"]
        mean=a/(a+b)
        sd=math.sqrt(a*b/((a+b)**2*(a+b+1)))
        result.append({"id":id,"posterior_alpha":a,"posterior_beta":b,"posterior_mean":mean,
                       "posterior_standard_deviation":sd,"expected_success_per_cost":mean/row["cost"]})
    return {"schema":"umber-finch.beta-priority/v1","input_digest":corpus.digest(document),
            "tasks":sorted(result,key=lambda r:(-r["expected_success_per_cost"],r["id"])),
            "warning":"Conditional on explicitly supplied independent Bernoulli outcomes and priors; not verified confidence or demonstrated causal learning."}

"""Bounded experiment portfolio and conservative, train-only detector repair."""
from collections import defaultdict
from . import corpus, benchmark, governed, uncertainty, research_journal
from .taxonomy import STATIC_RULES
from .qualification import candidate_rules, PROPOSAL_VOCABULARY

MAX_TASKS=128
MAX_BUDGET=10000
MAX_TRIALS=64


def schedule(document):
    if not isinstance(document,dict) or set(document)!={"schema","budget","tasks"} or document["schema"]!="umber-finch.experiment-portfolio/v1":
        raise ValueError("invalid portfolio")
    budget=document["budget"]
    tasks=document["tasks"]
    if not corpus._number(budget,MAX_BUDGET) or not budget or not isinstance(tasks,list) or not 1<=len(tasks)<=MAX_TASKS:
        raise ValueError("portfolio bounds")
    units=[]
    seen=set()
    for task in tasks:
        if not isinstance(task,dict) or set(task)!={"id","cost","prior","sensitivity","specificity"}:
            raise ValueError("invalid experiment")
        id=task["id"]
        if not isinstance(id,str) or not uncertainty.LABEL.fullmatch(id) or id in seen or not corpus._number(task["cost"],MAX_BUDGET) or not task["cost"]:
            raise ValueError("invalid experiment id or cost")
        seen.add(id)
        gain=uncertainty.information_gain(task["prior"],task["sensitivity"],task["specificity"])
        units.append((id,task["cost"],gain))
    # Exact 0/1 budget selection on independent additive assumed utility.
    # Scale at 1e-9 bit to avoid floating tie instability.
    best=[(0,()) for _ in range(budget+1)]
    for id,cost,gain in sorted(units):
        value=round(gain*1e9)
        if not value:
            continue
        for cap in range(budget,cost-1,-1):
            before=best[cap-cost]
            new=(before[0]+value,before[1]+(id,))
            if new[0]>best[cap][0] or (new[0]==best[cap][0] and new[1]<best[cap][1]):
                best[cap]=new
    ids=set(best[budget][1])
    selected=[{"id":id,"cost":cost,"assumed_bits":gain} for id,cost,gain in sorted(units) if id in ids]
    return {"schema":"umber-finch.experiment-schedule/v1","input_digest":corpus.digest(document),
            "budget":budget,"scheduled_cost":sum(x["cost"] for x in selected),"selected":selected,
            "deferred":sorted(seen-ids),"assumed_total_bits":sum(x["assumed_bits"] for x in selected),
            "warning":"Exact budget optimization of rounded additive hypothetical information gains; correlated experiment value is not additive in reality. No evidence collected or external jobs executed."}


def _errors(rules,cases):
    # Disallow worsening either error type in each observed family/category.
    groups=defaultdict(list)
    for row in cases:
        groups[(row["family"],row["category"])].append(row)
    result={}
    for key,rows in groups.items():
        total=benchmark.counts(rules,rows)["total"]
        result[key]=(total["fp"],total["fn"])
    return result


def repair(training,commitment,proposal,max_trials=32,parent=None):
    governed.challenge_message(commitment)
    training=benchmark.validate(training)
    if any(c["split"]!="train" for c in training["cases"]) or corpus.digest({"provenance":training["provenance"],"cases":training["cases"]})!=commitment["training_digest"] or training["provenance"]!=commitment["provenance"] or commitment["baseline_digest"]!=research_journal.base_rules_digest():
        raise ValueError("training commitment mismatch")
    governed.candidate_commitment(commitment,proposal,parent)
    if not corpus._number(max_trials,MAX_TRIALS) or not max_trials:
        raise ValueError("invalid repair budget")
    current=dict(STATIC_RULES)
    current.update(candidate_rules(proposal))
    baseline=_errors(STATIC_RULES,training["cases"])
    start=_errors(current,training["cases"])
    errors=start
    trials=0
    accepted=[]
    # Restore baseline markers or remove only added public markers, then
    # consider approved additions. All moves must improve family-wise errors.
    for _ in range(MAX_TRIALS):
        options=[]
        for group in sorted(current):
            old=set(current[group])
            for token in sorted(set(STATIC_RULES[group])|set(PROPOSAL_VOCABULARY.get(group,()))):
                if token not in old:
                    options.append((group,token,True))
                elif token not in STATIC_RULES[group] and len(old)>1:
                    options.append((group,token,False))
            for token in sorted(old-set(STATIC_RULES[group])-set(PROPOSAL_VOCABULARY.get(group,()))):
                if len(old)>1:
                    options.append((group,token,False))
        best=None
        for group,token,add in options:
            if trials>=max_trials:
                break
            trials+=1
            trial=dict(current)
            trial[group]=tuple(sorted(set(trial[group])|{token} if add else set(trial[group])-{token}))
            if len(trial[group])>32:
                continue
            delta=_errors(trial,training["cases"])
            if any(delta[k][i]>errors[k][i] for k in errors for i in (0,1)):
                continue
            reduced=sum(sum(errors[k])-sum(delta[k]) for k in errors)
            if reduced>0 and (best is None or reduced>best[0]):
                best=(reduced,trial,delta,group,add)
        if best is None:
            break
        reduction,current,errors,group,add=best
        accepted.append({"category":group,"operation":"add" if add else "remove","training_errors_reduced":reduction})
        if trials>=max_trials:
            break
    result={"schema":"umber-finch.static-rule-candidate/v1","rules":{k:[t.decode("ascii") for t in v] for k,v in sorted(current.items()) if set(v)!=set(STATIC_RULES[k])}}
    return {"schema":"umber-finch.regression-repair/v1","proposal":result,
            "commitment":governed.candidate_commitment(commitment,result,parent),
            "trials":trials,"accepted_moves":accepted,"initial_training_errors":sum(map(sum,start.values())),
            "final_training_errors":sum(map(sum,errors.values())),
            "baseline_regression_remaining":any(errors[k][i]>baseline[k][i] for k in baseline for i in (0,1)),
            "active_rules_changed":False,"warning":"Training-only local search over approved public literals; fresh independent qualification required."}


def transfer(source_data,target_data,proposal,source_pin,target_pin):
    source,_,sh=governed.split(source_data)
    target,_,th=governed.split(target_data)
    if governed.challenge(source)["holdout_digest"]!=source_pin or governed.challenge(target)["holdout_digest"]!=target_pin:
        raise ValueError("transfer commitment mismatch")
    if source["provenance"]!=target["provenance"]:
        raise ValueError("provenance mismatch")
    # Reject feature and family overlap across entire source and target.
    def families(data): return {c["family"] for c in data["cases"]}
    def vectors(data): return {(c["category"],tuple(c["tokens"])) for c in data["cases"]}
    if families(source)&families(target) or vectors(source)&vectors(target):
        raise ValueError("cross-corpus leakage")
    governed.candidate_commitment(governed.challenge(source),proposal)
    return {"schema":"umber-finch.transfer-evaluation/v1","proposal_digest":corpus.digest(proposal),
            "source":governed.paired_family_report(source,proposal,source_pin),
            "target":governed.paired_family_report(target,proposal,target_pin),
            "active_rules_changed":False,"warning":"Disjoint submitted labels/features only; not authenticated vendor or domain independence. Descriptive transfer, not qualification or promotion."}


def run_campaign(document,jobs):
    """Execute only budgeted, input-bound training repairs, no shell or external actions."""
    planned=schedule(document)
    if not isinstance(jobs,list) or len(jobs)!=len(document["tasks"]):
        raise ValueError("campaign job count mismatch")
    by_id={}
    for job in jobs:
        if not isinstance(job,dict) or set(job)!={"id","training","commitment","proposal"} or not isinstance(job["id"],str) or job["id"] in by_id:
            raise ValueError("invalid job")
        by_id[job["id"]]=job
    if set(by_id)!={t["id"] for t in document["tasks"]}:
        raise ValueError("campaign task binding mismatch")
    results=[]
    for task in planned["selected"]:
        job=by_id[task["id"]]
        if task["cost"]>MAX_TRIALS:
            raise ValueError("trial budget exceeds per-job limit")
        output=repair(job["training"],job["commitment"],job["proposal"],task["cost"])
        results.append({"id":task["id"],"input_digest":corpus.digest(job),"result":output})
    return {"schema":"umber-finch.training-campaign/v1","schedule":planned,"results":results,
            "trials_used":sum(r["result"]["trials"] for r in results),"active_rules_changed":False,
            "warning":"Deterministic bounded training jobs only; no holdout access, automatic promotion or external actions."}

"""Explicit-assumption information gain and externally labeled forecast scoring."""
import math
import re
from . import corpus

LABEL = re.compile(r"^[a-z][a-z0-9-]{0,63}$")
LIMIT = 10000


def probability(value):
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 1:
        raise ValueError("invalid probability")
    return float(value)


def entropy(p):
    return -sum(v * math.log2(v) for v in (p, 1-p) if v)


def information_gain(prior, sensitivity, specificity):
    p, s, t = map(probability, (prior, sensitivity, specificity))
    positive = p*s + (1-p)*(1-t)
    negative = 1-positive
    remaining = 0.0
    if positive:
        remaining += positive * entropy(min(1.0, p*s/positive))
    if negative:
        remaining += negative * entropy(min(1.0, p*(1-s)/negative))
    return max(0.0, entropy(p)-remaining)


def plan(document):
    if not isinstance(document, dict) or set(document) != {"schema", "tasks"} or document["schema"] != "umber-finch.assumption-plan/v1":
        raise ValueError("invalid plan")
    tasks = document["tasks"]
    if not isinstance(tasks,list) or not 1 <= len(tasks) <= LIMIT:
        raise ValueError("task count")
    result, seen = [], set()
    for row in tasks:
        if not isinstance(row,dict) or set(row) != {"id","prior","sensitivity","specificity","cost"}:
            raise ValueError("invalid task")
        name = row["id"]
        if not isinstance(name,str) or not LABEL.fullmatch(name) or name in seen:
            raise ValueError("invalid task id")
        seen.add(name)
        cost = row["cost"]
        if type(cost) not in (int,float) or not math.isfinite(cost) or not 0.000001 <= cost <= 1e12:
            raise ValueError("invalid cost")
        gain = information_gain(row["prior"],row["sensitivity"],row["specificity"])
        result.append({"id":name,"expected_bits":gain,"bits_per_cost":gain/cost})
    return {"schema":"umber-finch.assumption-priority/v1","input_digest":corpus.digest(document),
            "tasks":sorted(result,key=lambda r:(-r["bits_per_cost"],r["id"])),
            "warning":"Hypothetical gain under supplied binary-test assumptions; not learned or empirical."}


def calibration(document, expected_holdout=None):
    if not isinstance(document,dict) or set(document)!={"schema","cases"} or document["schema"]!="umber-finch.forecasts/v1":
        raise ValueError("invalid forecast collection")
    cases=document["cases"]
    if not isinstance(cases,list) or not 1<=len(cases)<=LIMIT:
        raise ValueError("case count")
    seen=set()
    groups={"development":set(),"holdout":set()}
    selected=[]
    for row in cases:
        if not isinstance(row,dict) or set(row)!={"id","family","split","label","probability"}:
            raise ValueError("invalid case")
        identifier,family,split,label=row["id"],row["family"],row["split"],row["label"]
        if any(not isinstance(v,str) or not LABEL.fullmatch(v) for v in (identifier,family)) or identifier in seen:
            raise ValueError("invalid case identity")
        if not isinstance(split,str) or split not in groups or type(label) is not int or label not in (0,1):
            raise ValueError("invalid label or split")
        seen.add(identifier)
        groups[split].add(family)
        probability(row["probability"])
        if split=="holdout":
            selected.append(row)
    if not all(groups.values()) or groups["development"] & groups["holdout"] or not selected:
        raise ValueError("family leakage or missing split")
    held=sorted(selected,key=lambda r:r["id"])
    pinned=corpus.digest([{k:r[k] for k in ("id","family","label")} for r in held])
    if expected_holdout is None:
        return {"schema":"umber-finch.forecast-holdout/v1","holdout_sha256":pinned,"cases":len(held)}
    if pinned!=expected_holdout:
        raise ValueError("holdout mismatch")
    bins=[[] for _ in range(10)]
    for r in held:
        p=probability(r["probability"])
        bins[min(9,int(p*10))].append((p,r["label"]))
    n=len(held)
    brier=sum((r["probability"]-r["label"])**2 for r in held)/n
    # Report clipped log loss explicitly to retain finite JSON at exact 0/1.
    def loss(r):
        p=max(1e-15,min(1-1e-15,r["probability"]))
        return -math.log(p if r["label"] else 1-p)
    result=[]
    for index,entries in enumerate(bins):
        if entries:
            mp=sum(p for p,_ in entries)/len(entries)
            rate=sum(y for _,y in entries)/len(entries)
            result.append({"bin":index,"count":len(entries),"mean_probability":mp,"observed_rate":rate})
    return {"schema":"umber-finch.calibration-report/v1","holdout_sha256":pinned,"forecast_digest":corpus.digest(held),
            "n":n,"families":len(groups["holdout"]),"brier":brier,"clipped_log_loss":sum(map(loss,held))/n,
            "ece_10_bins":sum(r["count"]*abs(r["mean_probability"]-r["observed_rate"]) for r in result)/n,
            "bins":result,"warning":"Descriptive metrics on supplied labels only; label independence and representative sampling are not established."}

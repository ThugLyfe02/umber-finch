"""Sequence-based historical replay, evidence aging and dissent-preserving consensus."""
from collections import defaultdict
from . import corpus, claims, research_journal

MAX_SNAPSHOTS=64
MAX_WORK=2_000_000


def prefixes(rows, chain, schema):
    result=[{"schema":schema,"entries":0,"head":corpus.GENESIS}]
    for n,(id,_) in enumerate(rows,1):
        result.append({"schema":schema,"entries":n,"head":chain(n,result[-1]["head"],id)})
    return result


def timeline(ledger,journal,manifest,points,stale_after=20):
    if not isinstance(points,list) or not 1<=len(points)<=MAX_SNAPSHOTS or type(stale_after) is not int or not 1<=stale_after<=corpus.MAX_ENTRIES:
        raise ValueError("timeline bounds")
    ordered,_,_=claims.validate(manifest)
    source,head=corpus.records(ledger)
    reviews,jhead=research_journal.read(journal)
    if len(points)*(len(source)+len(reviews)+len(ordered))>MAX_WORK:
        raise ValueError("timeline work budget")
    cp=prefixes(source,corpus.chain_hash,head["schema"])
    jp=prefixes(reviews,research_journal.chain_hash,jhead["schema"])
    positions={id:i for i,(id,_) in enumerate(source,1)}
    previous=(-1,-1)
    old={}
    history=[]
    for point in points:
        if not isinstance(point,dict) or set(point)!={"corpus_entries","journal_entries"}:
            raise ValueError("invalid timeline point")
        a,b=point["corpus_entries"],point["journal_entries"]
        if not corpus._number(a,len(source)) or not corpus._number(b,len(reviews)) or a<previous[0] or b<previous[1] or (a,b)==previous:
            raise ValueError("nonmonotonic or invalid snapshot")
        previous=(a,b)
        assessed=claims.evaluate_snapshot(manifest,source[:a],cp[a],reviews[:b],jp[b])
        transitions=[]
        current={}
        for row in assessed["claims"]:
            id=row["id"]
            support=row.get("supporting_records",[])
            last=max((positions[i] for i in support),default=None)
            age=a-last if last is not None else None
            # Structural aging only. Unrelated corpus appends can increase age.
            current[id]={"state":row["state"],"support_records":len(support),"last_support_sequence":last,
                         "entries_since_support":age,"review_due":age is not None and age>=stale_after}
            if old.get(id)!=current[id]:
                transitions.append({"id":id,"previous":old.get(id),"current":current[id]})
        history.append({"corpus_checkpoint":cp[a],"journal_checkpoint":jp[b],"changes":transitions})
        old=current
    return {"schema":"umber-finch.claim-timeline/v1","source_head":head,"journal_head":jhead,
            "manifest_digest":corpus.digest(manifest),"snapshots":history,
            "warning":"Explicit verified sequence prefixes, not wall-clock history. Aging is an investigation heuristic, not probabilistic decay."}


def consensus(ledger,journal,manifest):
    report=claims.evaluate(ledger,manifest,journal)
    groups=defaultdict(list)
    for row in report["claims"]:
        if row["type"]=="atomic":
            groups[(row["surface"],row["provenance"],row["concept"],row["evidence_kind"])].append(
                {"vendor":row["vendor"],"build":row["build"],"claim_id":row["id"],"state":row["state"],
                 "record_count":row["distinct_record_count"]})
    result=[]
    for (surface,provenance,concept,kind),rows in sorted(groups.items()):
        states={r["state"] for r in rows}
        result.append({"surface":surface,"provenance":provenance,"concept":concept,"evidence_kind":kind,
                       "scope_observations":sorted(rows,key=lambda r:(r["vendor"],r["build"],r["claim_id"])),
                       "classification":"mixed_support_or_review" if len(states)>1 else "uniform_record_state",
                       "has_challenge":"challenged" in states})
    return {"schema":"umber-finch.scope-consensus/v1","corpus_checkpoint":report["corpus_checkpoint"],
            "journal_checkpoint":report["journal_checkpoint"],"groups":result,
            "warning":"Separate release scopes retained; no votes, inference of independence, or transference of factual claims."}

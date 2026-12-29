"""Dependency-aware research claims and counterfactual evidence removal.

Claims concern the presence of a normalized observation record, not the truth
of host collection or transmission. Missing evidence is not negation. Review
challenges and withdrawals are conservative analyst actions with provenance.
"""
from collections import defaultdict, deque, Counter
from . import corpus, research_journal
from .taxonomy import CONCEPTS
import re

MAX_CLAIMS=2000
MAX_EDGES=20000
MAX_SUPPORT_LINKS=200000
NAME=re.compile(r"^claim-[0-9]{1,6}$")
KINDS={"static_capability","query_observed","report_field_observed"}
SCOPE=("vendor","build","surface","provenance")
ACTIVE={"observed_record","derived_supported"}


def context(claim):
    return tuple(claim[k] for k in SCOPE)


def validate(manifest):
    if not isinstance(manifest,dict) or set(manifest)!={"schema","claims"} or manifest["schema"]!="umber-finch.claim-manifest/v1":
        raise ValueError("invalid claims manifest")
    items=manifest["claims"]
    if not isinstance(items,list) or not 1<=len(items)<=MAX_CLAIMS:
        raise ValueError("claim count")
    by_name={}
    edges=0
    base={"name","vendor","build","surface","provenance","type"}
    for c in items:
        if not isinstance(c,dict) or not isinstance(c.get("name"),str) or not NAME.fullmatch(c["name"]) or c["name"] in by_name:
            raise ValueError("invalid claim name")
        if not corpus._enum(c.get("vendor"),corpus.VENDORS) or not isinstance(c.get("build"),str) or not corpus.BUILD.fullmatch(c["build"]) or not corpus._enum(c.get("surface"),corpus.SURFACES) or not corpus._enum(c.get("provenance"),corpus.PROVENANCE):
            raise ValueError("invalid claim scope")
        if c.get("type")=="atomic":
            if set(c)!=base|{"concept","evidence_kind"} or not isinstance(c["concept"],str) or c["concept"] not in CONCEPTS or CONCEPTS[c["concept"]].surface!=c["surface"] or not corpus._enum(c["evidence_kind"],KINDS):
                raise ValueError("invalid atomic predicate")
        elif c.get("type") in ("all","any"):
            deps=c.get("dependencies")
            if set(c)!=base|{"dependencies"} or not isinstance(deps,list) or not 1<=len(deps)<=MAX_CLAIMS or any(not isinstance(d,str) or not NAME.fullmatch(d) for d in deps) or len(set(deps))!=len(deps):
                raise ValueError("invalid dependencies")
            edges+=len(deps)
            if edges>MAX_EDGES:
                raise ValueError("edge budget")
        else:
            raise ValueError("unknown claim type")
        by_name[c["name"]]=c
    children=defaultdict(list)
    indegree={}
    for name,c in by_name.items():
        deps=c.get("dependencies",[])
        indegree[name]=len(deps)
        for d in deps:
            if d not in by_name or context(by_name[d])!=context(c):
                raise ValueError("dependency scope mismatch")
            children[d].append(name)
    queue=deque(sorted(n for n,v in indegree.items() if v==0))
    ordered=[]
    identities={}
    seen=set()
    while queue:
        name=queue.popleft()
        c=by_name[name]
        semantic={k:v for k,v in c.items() if k not in ("name","dependencies")}
        if c["type"]!="atomic":
            semantic["dependencies"]=sorted(identities[d] for d in c["dependencies"])
        identifier=corpus.digest(semantic)
        if identifier in seen:
            raise ValueError("duplicate semantic claim")
        seen.add(identifier)
        identities[name]=identifier
        ordered.append(c)
        for next_name in sorted(children[name]):
            indegree[next_name]-=1
            if indegree[next_name]==0:
                queue.append(next_name)
    if len(ordered)!=len(items):
        raise ValueError("claim graph cycle")
    return ordered,identities,children


def evaluate(path,manifest,journal=None,exclude=()):
    source_rows,check=corpus.records(path)
    jrows,jcheck=research_journal.read(journal) if journal is not None else ([],None)
    return evaluate_snapshot(manifest,source_rows,check,jrows,jcheck,exclude)


def evaluate_snapshot(manifest,source_rows,check,jrows,jcheck,exclude=()):
    """Evaluate already-verified immutable prefixes (internal caller contract)."""
    ordered,ids,children=validate(manifest)
    source_map=dict(source_rows)
    if not isinstance(exclude,(list,tuple,set)) or len(exclude)>corpus.MAX_ENTRIES or any(not corpus._sha(e) or e not in source_map for e in exclude):
        raise ValueError("unknown excluded evidence")
    excluded=set(exclude)
    withdrawn,challenged,_,_=research_journal.validate_anchors(jrows,source_rows)
    # All historical challenges against a present claim must use its context,
    # including resolved challenges. An unrelated release cannot rebut it.
    by_id={ids[c["name"]]:c for c in ordered}
    for _,event in jrows:
        if event["kind"] in ("challenge_claim","resolve_claim") and event["target"] in by_id:
            if context(source_map[event["basis"]])!=context(by_id[event["target"]]):
                raise ValueError("claim review scope mismatch")
    index=defaultdict(set)
    for identifier,record in source_rows:
        for c in record["concepts"]:
            index[context(record)+(c["concept"],c["kind"])].add(identifier)
    results={}
    support_links=0
    for c in ordered:
        name=c["name"]
        identifier=ids[name]
        row={"name":name,"id":identifier,**{k:c[k] for k in SCOPE},"type":c["type"]}
        if c["type"]=="atomic":
            total=index.get(context(c)+(c["concept"],c["evidence_kind"]),set())
            support=total-set(withdrawn)-excluded
            support_links+=len(total)
            if support_links>MAX_SUPPORT_LINKS:
                raise ValueError("claim support budget")
            state="observed_record" if support else "invalidated" if total else "unsupported"
            row.update(concept=c["concept"],evidence_kind=c["evidence_kind"],
                       supporting_records=sorted(support),removed_support=sorted(total-support),
                       distinct_record_count=len(support),
                       corroboration="multiple_record_claims_not_independence" if len(support)>1 else "single_record" if support else "none")
        else:
            deps=[results[d] for d in sorted(c["dependencies"])]
            active=[d for d in deps if d["state"] in ACTIVE]
            passed=len(active)==len(deps) if c["type"]=="all" else bool(active)
            state="derived_supported" if passed else "dependency_blocked"
            row.update(dependencies=[d["id"] for d in deps],
                       blocked_dependencies=[d["id"] for d in deps if d["state"] not in ACTIVE])
        if identifier in challenged:
            state="challenged"
            row["review_event"]=challenged[identifier][0]
        row["state"]=state
        results[name]=row
    return {"schema":"umber-finch.claim-assessment/v1","corpus_checkpoint":check,"journal_checkpoint":jcheck,
            "manifest_digest":corpus.digest(manifest),"claims":list(results.values()),
            "excluded_records":sorted(excluded),
            "unresolved_review_targets":sorted(set(challenged)-set(by_id)),
            "warning":"Record support is not verified collection. Challenges are analyst decisions; absence is not negation."}


def counterfactual(path,manifest,journal,exclude):
    if not exclude:
        raise ValueError("select evidence to exclude")
    # Each evaluation reads a transactional snapshot independently; refuse to
    # compare if either ledger changed mid-operation.
    before=evaluate(path,manifest,journal)
    after=evaluate(path,manifest,journal,exclude)
    if before["corpus_checkpoint"]!=after["corpus_checkpoint"] or before["journal_checkpoint"]!=after["journal_checkpoint"]:
        raise ValueError("snapshot changed during comparison")
    old={c["id"]:c for c in before["claims"]}
    transitions=[]
    for c in after["claims"]:
        base=old[c["id"]]
        if c["state"]!=base["state"]:
            transitions.append({"id":c["id"],"from":base["state"],"to":c["state"]})
    return {"schema":"umber-finch.claim-counterfactual/v1","checkpoint":before["corpus_checkpoint"],
            "journal_checkpoint":before["journal_checkpoint"],"excluded_records":sorted(set(exclude)),
            "transitions":transitions,
            "lost_supported_claims":sum(t["from"] in ACTIVE and t["to"] not in ACTIVE for t in transitions),
            "warning":"Structural sensitivity to excluded evidence, not causal inference or actual removal."}


def research_priority(path,manifest,journal=None):
    report=evaluate(path,manifest,journal)
    rows={c["id"]:c for c in report["claims"]}
    reverse=defaultdict(set)
    for c in rows.values():
        for d in c.get("dependencies",[]):
            reverse[d].add(c["id"])
    tasks=[]
    for c in rows.values():
        if c["type"]!="atomic":
            continue
        count=c["distinct_record_count"]
        if c["state"] in ACTIVE and count>=2:
            continue
        visited=set()
        queue=deque(reverse[c["id"]])
        while queue:
            nxt=queue.popleft()
            if nxt in visited:
                continue
            visited.add(nxt)
            queue.extend(reverse[nxt]-visited)
        blocked=sum(rows[i]["state"]=="dependency_blocked" for i in visited)
        # One independent binary fact can resolve at most one bit if equally
        # likely; multiplying downstream reach is a structural prioritization
        # proxy, not an expected entropy reduction or true confidence.
        sensitivity=2 if CONCEPTS[c["concept"]].sensitivity=="sensitive" else 1
        priority=sensitivity*(1+blocked+len(visited))*(2 if c["state"] not in ACTIVE else 1)
        tasks.append({"id":c["id"],"concept":c["concept"],"state":c["state"],
                      "distinct_record_count":count,"downstream_claims":len(visited),
                      "blocked_downstream_claims":blocked,"priority":priority})
    return {"schema":"umber-finch.claim-research-priority/v1","corpus_checkpoint":report["corpus_checkpoint"],
            "journal_checkpoint":report["journal_checkpoint"],
            "tasks":sorted(tasks,key=lambda r:(-r["priority"],r["id"])),
            "warning":"Structural resolution leverage heuristic, not calibrated probability or empirical information gain."}


def cross_vendor(path):
    rows,check=corpus.records(path)
    pairs=defaultdict(set)
    for _,r in rows:
        for c in r["concepts"]:
            pairs[(r["surface"],r["provenance"],c["concept"],c["kind"])].add((r["vendor"],r["build"]))
    if len(pairs)>MAX_CLAIMS:
        raise ValueError("cross-vendor budget")
    return {"schema":"umber-finch.cross-vendor-evidence/v1","checkpoint":check,
            "edges":[{"surface":s,"provenance":p,"concept":c,"kind":k,
                      "release_labels":[{"vendor":v,"build":b} for v,b in sorted(releases)],
                      "distinct_vendor_labels":len({v for v,_ in releases})} for (s,p,c,k),releases in sorted(pairs.items())],
            "warning":"Common vocabulary only. Operator vendor labels are not authenticated; no independent corroboration or equal collection inferred."}

"""Local assurance gateway and privacy-minimized research exchange."""
from collections import Counter,defaultdict
from . import corpus, claims, dossier, research_journal
from .evidence import canonical
from .registry import verify_detached
from .taxonomy import CONCEPTS

DOMAIN=b"UMBER-FINCH-FEDERATED-SUMMARY-V1\0"
STATES={"observed_record","derived_supported","invalidated","unsupported","dependency_blocked","challenged"}
MAX_SOURCES=100


def gateway(report,signature,key,pin,ledger,manifest,journal,expected_corpus,expected_journal):
    if not corpus._sha(expected_corpus) or not corpus._sha(expected_journal):
        raise ValueError("independent checkpoint pins required")
    verified=dossier.verify(report,signature,key,pin,ledger,journal,manifest)
    # Recheck report digest and exact independently pinned snapshot; fail closed
    # when any input has changed between verification and admission.
    envelope=dossier.load(report)
    if envelope["sha256"]!=verified["sha256"]:
        raise ValueError("report changed during admission")
    body=envelope["report"]
    if body["corpus_checkpoint"]["head"]!=expected_corpus or body["journal_checkpoint"] is None or body["journal_checkpoint"]["head"]!=expected_journal or not verified["reproduced"]:
        raise ValueError("reproduction or checkpoint pin mismatch")
    return {"schema":"umber-finch.assurance-admission/v1","admitted":True,
            "dossier_sha256":verified["sha256"],"public_key_sha256":pin,
            "corpus_head":expected_corpus,"journal_head":expected_journal,
            "state_counts":body["state_counts"],
            "warning":"Local reproducibility admission only; no compliance or factual certification."}


def summarize(ledger,journal,manifest,minimum_records=3):
    if type(minimum_records) is not int or not 3<=minimum_records<=100:
        raise ValueError("invalid suppression floor")
    evidence=claims.evaluate(ledger,manifest,journal)
    # Export only coarse aggregate categories; no build, vendor, exact evidence
    # digest, timestamps, record IDs, source paths, values, or device identifiers.
    grouped=defaultdict(set)
    for row in evidence["claims"]:
        if row["type"]=="atomic" and row["state"]=="observed_record":
            key=(row["surface"],row["concept"],row["provenance"])
            grouped[key].update(row["supporting_records"])
    rows=[]
    for (surface,concept,provenance),ids in sorted(grouped.items()):
        if len(ids)>=minimum_records:
            # Buckets intentionally avoid disclosing exact population size.
            rows.append({"surface":surface,"concept":concept,"provenance":provenance,
                         "support_band":"3-9" if len(ids)<10 else "10-49" if len(ids)<50 else "50+"})
    return {"schema":"umber-finch.federated-summary/v1","minimum_records":minimum_records,"categories":rows}


def summary_message(doc):
    if not isinstance(doc,dict) or set(doc)!={"schema","minimum_records","categories"} or doc["schema"]!="umber-finch.federated-summary/v1" or type(doc["minimum_records"]) is not int or not 3<=doc["minimum_records"]<=100:
        raise ValueError("invalid federation summary")
    rows=doc["categories"]
    if not isinstance(rows,list) or len(rows)>len(CONCEPTS)*len(corpus.PROVENANCE):
        raise ValueError("invalid category count")
    seen=set()
    for r in rows:
        if not isinstance(r,dict) or set(r)!={"surface","concept","provenance","support_band"}:
            raise ValueError("invalid category")
        if not isinstance(r["concept"],str) or r["concept"] not in CONCEPTS or r["surface"]!=CONCEPTS[r["concept"]].surface or not corpus._enum(r["provenance"],corpus.PROVENANCE) or not corpus._enum(r["support_band"],{"3-9","10-49","50+"}):
            raise ValueError("invalid category value")
        if (r["support_band"]=="3-9" and doc["minimum_records"]>9) or (r["support_band"]=="10-49" and doc["minimum_records"]>49):
            raise ValueError("support band incompatible with suppression floor")
        key=(r["surface"],r["concept"],r["provenance"])
        if key in seen:
            raise ValueError("repeated category")
        seen.add(key)
    return DOMAIN+canonical(doc)


def combine(sources):
    if not 1<=len(sources)<=MAX_SOURCES:
        raise ValueError("invalid source count")
    from .governed import key_identity
    seen=set()
    groups=Counter()
    for doc,sig,key,pin in sources:
        identity=key_identity(key,pin)
        if identity in seen:
            raise ValueError("duplicate publisher key")
        verify_detached(summary_message(doc),sig,key,pin)
        seen.add(identity)
        for row in doc["categories"]:
            groups[(row["surface"],row["concept"],row["provenance"])]+=1
    return {"schema":"umber-finch.federated-comparison/v1","publisher_keys":len(seen),
            "categories":[{"surface":s,"concept":c,"provenance":p,"publisher_key_count":n} for (s,c,p),n in sorted(groups.items())],
            "warning":"Signed coarse observations, not independent studies. Do not sum supporting records across publishers; thresholding is not differential privacy."}

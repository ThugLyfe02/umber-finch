"""Reproducible, domain-separated local research dossier and detached signature."""
from pathlib import Path
import hashlib
import json
import hmac
from collections import Counter
from . import corpus, claims, research_journal
from .registry import bounded, verify_detached
from .observations import unique
from .evidence import canonical

MAX_BYTES=32*1024*1024
DOMAIN=b"UMBER-FINCH-ASSURANCE-DOSSIER-V1\0"


def build(path,manifest,journal=None):
    assessment=claims.evaluate(path,manifest,journal)
    overview=corpus.summary(path)
    if assessment["corpus_checkpoint"]!=overview["checkpoint"]:
        raise ValueError("corpus changed during report creation")
    qualification_summary=None
    if journal is not None:
        history=research_journal.history(journal)
        if assessment["journal_checkpoint"]!=history["checkpoint"]:
            raise ValueError("journal changed during report creation")
        qualification_summary={"checkpoint":history["checkpoint"],"gate_counts":dict(sorted(Counter(q["gate"] for q in history["qualifications"]).items())),
                               "consumed_holdouts":history["consumed_holdouts"]}
    report={"schema":"umber-finch.assurance-dossier/v1","corpus_checkpoint":overview["checkpoint"],
            "journal_checkpoint":assessment["journal_checkpoint"],"manifest_digest":assessment["manifest_digest"],
            "release_summary":overview["releases"],"claims":assessment["claims"],
            "state_counts":dict(sorted(Counter(c["state"] for c in assessment["claims"]).items())),
            "qualification_summary":qualification_summary,
            "limitations":["Imported observations and labels are unverified claims.",
                           "This report describes evidence support, not legal compliance, actual collection, or causality.",
                           "Signed checkpoint authenticates a snapshot to a pinned key, not research accuracy."]}
    envelope={"schema":"umber-finch.dossier-envelope/v1","sha256":corpus.digest(report),"report":report}
    if len(canonical(envelope))+1>MAX_BYTES:
        raise ValueError("dossier size")
    return envelope


def write(path,manifest,journal,out):
    envelope=build(path,manifest,journal)
    with Path(out).open("xb") as stream:
        stream.write(canonical(envelope)+b"\n")
    return {"schema":"umber-finch.dossier-export/v1","sha256":envelope["sha256"],
            "corpus_checkpoint":envelope["report"]["corpus_checkpoint"],
            "journal_checkpoint":envelope["report"]["journal_checkpoint"]}


def load(path):
    value=json.loads(bounded(path,MAX_BYTES),object_pairs_hook=unique)
    if not isinstance(value,dict) or set(value)!={"schema","sha256","report"} or value["schema"]!="umber-finch.dossier-envelope/v1" or not corpus._sha(value["sha256"]):
        raise ValueError("invalid dossier envelope")
    report=value["report"]
    required={"schema","corpus_checkpoint","journal_checkpoint","manifest_digest","release_summary","claims","state_counts","qualification_summary","limitations"}
    if not isinstance(report,dict) or set(report)!=required or report["schema"]!="umber-finch.assurance-dossier/v1" or not corpus._sha(report["manifest_digest"]) or not hmac.compare_digest(corpus.digest(report),value["sha256"]):
        raise ValueError("dossier checksum mismatch")
    return value


def message(path):
    return DOMAIN+canonical(load(path))


def verify(path,signature,key,pin,corpus_path=None,journal_path=None,manifest=None):
    # One bounded read avoids signing/checking different snapshots of a mutable file.
    envelope=load(path)
    data=DOMAIN+canonical(envelope)
    verify_detached(data,signature,key,pin)
    report=envelope["report"]
    if manifest is not None:
        if corpus_path is None:
            raise ValueError("source corpus required for reproducibility")
        if build(corpus_path,manifest,journal_path)!=envelope:
            raise ValueError("dossier does not reproduce against supplied sources")
    elif corpus_path is not None or journal_path is not None:
        if corpus_path is None or corpus.checkpoint(corpus_path)!=report["corpus_checkpoint"]:
            raise ValueError("source corpus checkpoint mismatch")
        if journal_path is not None and research_journal.read(journal_path)[1]!=report["journal_checkpoint"]:
            raise ValueError("source journal checkpoint mismatch")
    return {"schema":"umber-finch.dossier-verification/v1","sha256":envelope["sha256"],"signature_valid":True,
            "public_key_sha256":pin,"signed_message_sha256":hashlib.sha256(data).hexdigest(),
            "reproduced":manifest is not None,"warning":"Signature authenticates bytes to pinned key, not claims or legal compliance."}

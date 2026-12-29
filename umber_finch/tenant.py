"""Offline tenant-bound admission, no network-facing service or path resolver."""
from . import assurance, corpus, governed
from .evidence import canonical
from .registry import verify_detached
from .uncertainty import LABEL

DOMAIN=b"UMBER-FINCH-TENANT-GRANT-V1\0"


def grant_message(grant):
    fields={"schema","tenant","role","dossier_digest","corpus_head","journal_head","report_signer_pin","authority_pin"}
    if not isinstance(grant,dict) or set(grant)!=fields or grant["schema"]!="umber-finch.tenant-grant/v1":
        raise ValueError("invalid tenant grant")
    if not isinstance(grant["tenant"],str) or not LABEL.fullmatch(grant["tenant"]) or grant["role"]!="assurance_verifier" or not all(corpus._sha(grant[k]) for k in fields-{"schema","tenant","role"}) or grant["authority_pin"]==grant["report_signer_pin"]:
        raise ValueError("invalid access grant")
    return DOMAIN+canonical(grant)


def admit(tenant,grant,grant_signature,authority_key,authority_pin,report,report_signature,report_key,
          report_pin,ledger,manifest,journal):
    data=grant_message(grant)
    if tenant!=grant["tenant"] or authority_pin!=grant["authority_pin"] or report_pin!=grant["report_signer_pin"]:
        raise ValueError("tenant or key binding mismatch")
    if governed.key_identity(authority_key,authority_pin)==governed.key_identity(report_key,report_pin):
        raise ValueError("authority and report keys must differ")
    verify_detached(data,grant_signature,authority_key,authority_pin)
    result=assurance.gateway(report,report_signature,report_key,report_pin,ledger,manifest,journal,
                             grant["corpus_head"],grant["journal_head"])
    if result["dossier_sha256"]!=grant["dossier_digest"]:
        raise ValueError("grant not valid for this dossier")
    return {"schema":"umber-finch.tenant-admission/v1","tenant":tenant,"grant_digest":corpus.digest(grant),
            "admission":result,"warning":"Offline scoped authorization for an exact dossier; no online RBAC, revocation service, session auth, or tenant storage isolation."}

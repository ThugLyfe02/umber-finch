"""Signable, domain-separated corpus checkpoints; no private keys retained."""
from .corpus import checkpoint, SHA, MAX_ENTRIES
from .evidence import canonical
from .registry import verify_detached
import hashlib

DOMAIN = b"UMBER-FINCH-RESEARCH-CHECKPOINT-V1\x00"


def message(check):
    if not isinstance(check, dict) or set(check) != {"schema", "entries", "head"} or check["schema"] != "umber-finch.corpus-checkpoint/v1":
        raise ValueError("invalid checkpoint")
    if type(check["entries"]) is not int or not 0 <= check["entries"] <= MAX_ENTRIES or not isinstance(check["head"], str) or not SHA.fullmatch(check["head"]):
        raise ValueError("invalid attestation contents")
    return DOMAIN + canonical(check)


def verify(path, signature, key, pin):
    check = checkpoint(path)
    data = message(check)
    verify_detached(data, signature, key, pin)
    return {"schema": "umber-finch.research-attestation/v1", "checkpoint": check, "signature_valid": True,
            "public_key_sha256": pin, "signed_message_sha256": hashlib.sha256(data).hexdigest(),
            "trust": "operator_pinned_key; signature authenticates this checkpoint, not underlying research claims"}

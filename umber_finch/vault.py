"""Local witness commitment registry; does not store holdout data or secrets.

A third role signs the exact curator and evaluator commitments. Registration
is transactional and pins one candidate per holdout, independently of the
research journal. The registry cannot establish external timing or secrecy.
"""
from contextlib import closing
from pathlib import Path
import sqlite3
from . import corpus, governed
from .evidence import canonical
from .registry import verify_detached

DOMAIN=b"UMBER-FINCH-WITNESS-RECEIPT-V1\0"
MAX_RECEIPTS=10000


def receipt(challenge,candidate,curator_pin,evaluator_pin,witness_pin):
    governed.challenge_message(challenge)
    governed.candidate_message(candidate)
    if candidate["challenge_digest"]!=corpus.digest(challenge) or candidate["baseline_digest"]!=challenge["baseline_digest"]:
        raise ValueError("candidate not bound to challenge")
    pins=(curator_pin,evaluator_pin,witness_pin)
    if not all(corpus._sha(p) for p in pins) or len(set(pins))!=3:
        raise ValueError("distinct role pins required")
    return {"schema":"umber-finch.witness-receipt/v1","challenge_digest":corpus.digest(challenge),
            "candidate_digest":corpus.digest(candidate),"holdout_digest":challenge["holdout_digest"],
            "curator_pin":curator_pin,"evaluator_pin":evaluator_pin,"witness_pin":witness_pin}


def message(doc):
    fields={"schema","challenge_digest","candidate_digest","holdout_digest","curator_pin","evaluator_pin","witness_pin"}
    if not isinstance(doc,dict) or set(doc)!=fields or doc["schema"]!="umber-finch.witness-receipt/v1" or not all(corpus._sha(doc[k]) for k in fields-{"schema"}) or len({doc["curator_pin"],doc["evaluator_pin"],doc["witness_pin"]})!=3:
        raise ValueError("invalid witness receipt")
    return DOMAIN+canonical(doc)


def initialize(path):
    path=Path(path)
    with path.open("xb"):
        pass
    try:
        with closing(sqlite3.connect(path)) as db,db:
            db.execute("CREATE TABLE reservations (holdout TEXT PRIMARY KEY, receipt TEXT NOT NULL UNIQUE, payload BLOB NOT NULL)")
            db.execute("PRAGMA user_version=1")
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return {"schema":"umber-finch.vault-state/v1","reservations":0}


def register(path,challenge,candidate,doc,curator_signature,curator_key,evaluator_signature,evaluator_key,witness_signature,witness_key):
    if not isinstance(doc,dict):
        raise ValueError("invalid receipt")
    message(doc)
    if doc!=receipt(challenge,candidate,doc["curator_pin"],doc["evaluator_pin"],doc["witness_pin"]):
        raise ValueError("receipt commitment mismatch")
    pins=[doc["curator_pin"],doc["evaluator_pin"],doc["witness_pin"]]
    keys=[curator_key,evaluator_key,witness_key]
    if len({governed.key_identity(k,p) for k,p in zip(keys,pins)})!=3:
        raise ValueError("distinct actual role keys required")
    for data,sig,key,pin in zip((governed.challenge_message(challenge),governed.candidate_message(candidate),message(doc)),
                               (curator_signature,evaluator_signature,witness_signature),keys,pins):
        verify_detached(data,sig,key,pin)
    path=Path(path)
    if not path.is_file():
        raise ValueError("initialize vault first")
    payload=canonical(doc)
    identifier=corpus.digest(doc)
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=rw",uri=True,timeout=5,isolation_level=None)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN IMMEDIATE")
        try:
            schema=db.execute("SELECT type,name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()
            if db.execute("PRAGMA user_version").fetchone()[0]!=1 or schema!=[("table","reservations")]:
                raise ValueError("invalid vault schema")
            existing=db.execute("SELECT receipt,payload FROM reservations WHERE holdout=?",(doc["holdout_digest"],)).fetchone()
            if existing is not None and existing!=(identifier,payload):
                raise ValueError("holdout reserved for different receipt")
            if existing is None:
                if db.execute("SELECT count(*) FROM reservations").fetchone()[0]>=MAX_RECEIPTS:
                    raise ValueError("vault capacity")
                db.execute("INSERT INTO reservations VALUES (?,?,?)",(doc["holdout_digest"],identifier,payload))
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
    return {"schema":"umber-finch.vault-registration/v1","receipt_digest":identifier,"holdout_digest":doc["holdout_digest"],
            "inserted":existing is None,"warning":"Local reservation only; external witness chronology, custody and independent checkpoint retention required."}


def qualify(path,journal,data,proposal,challenge,candidate,doc,curator_signature,curator_key,
            evaluator_signature,evaluator_key,witness_signature,witness_key,minimum_per_class=5,minimum_families=2,parent=None):
    # Validate benchmark and proposal binding before reserving anything.
    if challenge!=governed.challenge(data) or candidate!=governed.candidate_commitment(challenge,proposal,parent):
        raise ValueError("qualification commitment mismatch")
    reservation=register(path,challenge,candidate,doc,curator_signature,curator_key,
                         evaluator_signature,evaluator_key,witness_signature,witness_key)
    result=governed.qualify(journal,data,proposal,challenge,curator_signature,curator_key,doc["curator_pin"],
                            candidate,evaluator_signature,evaluator_key,doc["evaluator_pin"],
                            minimum_per_class,minimum_families,parent)
    return {"schema":"umber-finch.witnessed-qualification/v1","reservation":reservation,"qualification":result,
            "warning":"Local reservation precedes journal evaluation. On interruption retry the identical committed inputs. No external custody or chronology proven."}

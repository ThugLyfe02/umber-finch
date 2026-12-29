"""Local transactional research history with a separate domain-separated chain.

Qualification inputs are evaluated by the caller, not accepted as arbitrary
pass/fail verdicts. Review events are explicitly analyst decisions, not proof
of source falsity. External checkpoints remain necessary for tamper evidence.
"""
from __future__ import annotations
from contextlib import contextmanager, closing
from pathlib import Path
import sqlite3
import json
import hashlib
from .evidence import canonical
from .observations import unique
from . import corpus, benchmark
from .qualification import candidate_rules
from .taxonomy import STATIC_RULES, GROUPS

SCHEMA = "umber-finch.research-event/v1"
DOMAIN = b"UMBER-FINCH-RESEARCH-JOURNAL-V1\0"
MAX_EVENTS = 10000
MAX_PAYLOAD = 256 * 1024
MAX_TOTAL = 64 * 1024 * 1024
REASONS = {"incorrect_label", "provenance_lost", "scope_mismatch", "duplicate_source",
           "method_error", "contradictory_review", "revalidated", "other_review"}
VERDICTS = {"review_eligible", "rejected"}


def base_rules_digest():
    return corpus.digest({k: [v.decode("ascii") for v in values] for k, values in sorted(STATIC_RULES.items())})


def chain_hash(seq, previous, identifier):
    return hashlib.sha256(DOMAIN + canonical([seq, previous, identifier])).hexdigest()


def validate(event):
    if not isinstance(event, dict) or event.get("schema") != SCHEMA:
        raise ValueError("invalid journal event")
    kind = event.get("kind")
    if kind in ("withdraw_record", "restore_record", "challenge_claim", "resolve_claim"):
        if set(event) != {"schema","kind","target","reason","checkpoint","basis"}:
            raise ValueError("invalid review event")
        if not corpus._sha(event["target"]) or not corpus._sha(event["basis"]) or event["reason"] not in REASONS:
            raise ValueError("invalid review inputs")
        if kind in ("restore_record", "resolve_claim") and event["reason"] != "revalidated":
            raise ValueError("restoration must be explicitly revalidated")
        if kind in ("withdraw_record", "challenge_claim") and event["reason"] == "revalidated":
            raise ValueError("invalid withdrawal reason")
        check = event["checkpoint"]
        if not isinstance(check, dict) or set(check) != {"schema","entries","head"} or check["schema"] != "umber-finch.corpus-checkpoint/v1" or not corpus._number(check["entries"], corpus.MAX_ENTRIES) or not corpus._sha(check["head"]):
            raise ValueError("invalid corpus anchor")
    elif kind == "qualification":
        required = {"schema","kind","base_rules","proposal","parent_event","corpus_digest",
                    "holdout_digest","provenance","gate","changed_categories","cases","support","errors",
                    "evaluation_digest"}
        if set(event) not in (required,required|{"authorization"}) or not all(corpus._sha(event[k]) for k in ("base_rules","corpus_digest","holdout_digest","evaluation_digest")):
            raise ValueError("invalid qualification")
        if "authorization" in event:
            auth=event["authorization"]
            if not isinstance(auth,dict) or set(auth)!={"curator_pin","evaluator_pin","challenge_digest","candidate_digest"} or not all(corpus._sha(v) for v in auth.values()) or auth["curator_pin"]==auth["evaluator_pin"]:
                raise ValueError("invalid qualification authorization")
        if event["parent_event"] is not None and not corpus._sha(event["parent_event"]):
            raise ValueError("invalid lineage")
        if event["provenance"] not in ("synthetic", "analyst_labeled_unverified") or event["gate"] not in VERDICTS:
            raise ValueError("invalid gate")
        approved=candidate_rules(event["proposal"])
        if any(token.decode("ascii") not in benchmark.VOCAB for tokens in approved.values() for token in tokens):
            raise ValueError("journal only accepts approved public vocabulary")
        groups = event["changed_categories"]
        if not isinstance(groups, list) or any(not isinstance(g,str) or g not in GROUPS for g in groups) or len(groups) != len(set(groups)):
            raise ValueError("invalid changes")
        if not corpus._number(event["cases"], benchmark.MAX_CASES) or not event["cases"]:
            raise ValueError("invalid cases")
        support = event["support"]
        if not isinstance(support, dict) or set(support) != {"minimum_per_class","minimum_families"} or not all(corpus._number(v,1000) and v>0 for v in support.values()) or support["minimum_families"] < 2:
            raise ValueError("invalid support")
        errors = event["errors"]
        if not isinstance(errors,dict) or set(errors) != {"train","holdout"}:
            raise ValueError("invalid errors")
        for row in errors.values():
            if not isinstance(row,dict) or set(row) != {"baseline","challenger"} or not all(corpus._number(v,event["cases"]) for v in row.values()):
                raise ValueError("invalid error counts")
    else:
        raise ValueError("unknown event kind")
    if len(canonical(event)) > MAX_PAYLOAD:
        raise ValueError("event size")
    return event


@contextmanager
def connect(path, write=False):
    path = Path(path)
    if not path.is_file():
        raise ValueError("initialize journal first")
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=" + ("rw" if write else "ro"),uri=True,timeout=5,isolation_level=None)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=" + ("OFF" if write else "ON"))
        if db.execute("PRAGMA user_version").fetchone()[0] != 1 or db.execute("SELECT type,name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name").fetchall() != [("table","events")]:
            raise ValueError("invalid journal schema")
        yield db
    finally:
        db.close()


def initialize(path):
    path = Path(path)
    with path.open("xb"):
        pass
    try:
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE events (seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, identifier TEXT NOT NULL UNIQUE, head TEXT NOT NULL UNIQUE, payload BLOB NOT NULL)")
            db.execute("PRAGMA user_version=1")
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return {"schema":"umber-finch.research-journal-checkpoint/v1","entries":0,"head":corpus.GENESIS}


def _state(rows):
    """Deterministic review state and one-challenge-per-holdout lineage."""
    withdrawn = {}
    challenged = {}
    qualifications = {}
    holdouts = {}
    for identifier,event in rows:
        kind = event["kind"]
        if kind == "qualification":
            parent = event["parent_event"]
            if parent is not None and (parent not in qualifications or qualifications[parent]["gate"] != "review_eligible"):
                raise ValueError("qualification parent not review eligible")
            if parent is not None and qualifications[parent]["base_rules"] != event["base_rules"]:
                raise ValueError("lineage baseline mismatch")
            if event["holdout_digest"] in holdouts:
                raise ValueError("holdout already consumed")
            holdouts[event["holdout_digest"]] = identifier
            qualifications[identifier] = event
        else:
            table = withdrawn if kind in ("withdraw_record","restore_record") else challenged
            target = event["target"]
            if kind in ("withdraw_record","challenge_claim"):
                if target in table:
                    raise ValueError("target already under review")
                table[target] = (identifier,event)
            else:
                if target not in table or event["basis"] == table[target][1]["basis"]:
                    raise ValueError("resolution needs new review basis")
                table.pop(target)
    return withdrawn, challenged, qualifications, holdouts


def checked_rows(db):
    previous = corpus.GENESIS
    rows = []
    total = 0
    for seq,parent,identifier,head,size in db.execute("SELECT seq,previous,identifier,head,length(payload) FROM events ORDER BY seq"):
        if len(rows)>=MAX_EVENTS or seq != len(rows)+1 or parent != previous or not corpus._number(size,MAX_PAYLOAD):
            raise ValueError("journal continuity/budget")
        total += size
        if total > MAX_TOTAL:
            raise ValueError("journal byte budget")
        payload = db.execute("SELECT payload FROM events WHERE seq=?",(seq,)).fetchone()[0]
        if not isinstance(payload,bytes):
            raise ValueError("invalid journal storage")
        event = validate(json.loads(payload,object_pairs_hook=unique))
        if payload != canonical(event) or corpus.digest(event)!=identifier or chain_hash(seq,previous,identifier)!=head:
            raise ValueError("journal digest mismatch")
        rows.append((identifier,event))
        previous=head
    _state(rows)
    return rows,{"schema":"umber-finch.research-journal-checkpoint/v1","entries":len(rows),"head":previous}


def read(path, expected_head=None):
    with connect(path) as db:
        db.execute("BEGIN")
        rows,check=checked_rows(db)
    if expected_head is not None and check["head"]!=expected_head:
        raise ValueError("journal checkpoint mismatch")
    return rows,check


def append(path,event):
    event=validate(event)
    identifier=corpus.digest(event)
    with connect(path,True) as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            rows,check=checked_rows(db)
            if identifier in {i for i,_ in rows}:
                db.execute("COMMIT")
                return {**check,"event_id":identifier,"inserted":False}
            if check["entries"]>=MAX_EVENTS or sum(len(canonical(e)) for _,e in rows)+len(canonical(event))>MAX_TOTAL:
                raise ValueError("journal capacity")
            _state(rows+[(identifier,event)])
            seq=check["entries"]+1
            head=chain_hash(seq,check["head"],identifier)
            db.execute("INSERT INTO events VALUES (?,?,?,?,?)",(seq,check["head"],identifier,head,canonical(event)))
            db.execute("COMMIT")
            return {"schema":check["schema"],"entries":seq,"head":head,"event_id":identifier,"inserted":True}
        except Exception:
            db.execute("ROLLBACK")
            raise


def qualify(path,data,proposal,holdout,minimum_per_class=5,minimum_families=2,parent=None,authorization=None):
    result=benchmark.evaluate(data,proposal,holdout,minimum_per_class,minimum_families)
    errors={}
    for split,metrics in result["metrics"].items():
        errors[split]={k:row["total"]["fp"]+row["total"]["fn"] for k,row in metrics.items()}
    event={"schema":SCHEMA,"kind":"qualification","base_rules":base_rules_digest(),
           "proposal":proposal,"parent_event":parent,"corpus_digest":result["corpus_digest"],
           "holdout_digest":result["holdout_digest"],"provenance":result["provenance"],
           "gate":result["gate"],"changed_categories":result["changed_categories"],"cases":result["case_count"],
           "support":{"minimum_per_class":minimum_per_class,"minimum_families":minimum_families},
           "errors":errors,"evaluation_digest":corpus.digest(result)}
    if authorization is not None:
        event["authorization"]=authorization
    return {"qualification":result,"journal":append(path,event)}


def history(path):
    rows,check=read(path)
    withdrawn,challenged,qualifications,holdouts=_state(rows)
    return {"schema":"umber-finch.research-history/v1","checkpoint":check,
            "withdrawn_records":sorted(withdrawn),"challenged_claims":sorted(challenged),
            "qualifications":[{"event_id":id,**event} for id,event in qualifications.items()],
            "consumed_holdouts":len(holdouts),
            "warning":"Local anti-reuse history only; no automatic promotion or authenticity."}


def validate_anchors(rows,corpus_rows):
    """Validate every review's exact historical corpus prefix and basis."""
    prefixes=[corpus.GENESIS]
    contexts={}
    for seq,(identifier,record) in enumerate(corpus_rows,1):
        prefixes.append(corpus.chain_hash(seq,prefixes[-1],identifier))
        contexts[identifier]=(seq,record)
    for _,event in rows:
        if event["kind"]=="qualification":
            continue
        check=event["checkpoint"]
        if check["entries"]>=len(prefixes) or prefixes[check["entries"]]!=check["head"]:
            raise ValueError("review corpus anchor is not a verified prefix")
        basis=contexts.get(event["basis"])
        if basis is None or basis[0]>check["entries"]:
            raise ValueError("review basis missing at anchor")
        if event["kind"] in ("withdraw_record","restore_record"):
            target=contexts.get(event["target"])
            if target is None or target[0]>check["entries"]:
                raise ValueError("review record missing at anchor")
            if event["kind"]=="restore_record" and event["basis"]==event["target"]:
                raise ValueError("restoration requires different source")
            if any(target[1][k]!=basis[1][k] for k in ("vendor","build","surface","provenance")):
                raise ValueError("review basis context mismatch")
    return _state(rows)


def review(path,corpus_path,kind,target,basis,reason):
    source_rows,check=corpus.records(corpus_path)
    existing,_=read(path)
    event={"schema":SCHEMA,"kind":kind,"target":target,"basis":basis,"reason":reason,"checkpoint":check}
    validate(event)
    if corpus.digest(event) in {i for i,_ in existing}:
        return append(path,event)
    validate_anchors(existing+[(corpus.digest(event),event)],source_rows)
    return append(path,event)

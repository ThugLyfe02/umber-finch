"""Bounded, transactional, local-only longitudinal research corpus.

The ledger commits normalized, privacy-minimized evidence rather than raw files,
event timestamps, device identities, or proprietary program bytes. A local hash
chain is tamper-evident against an independently held checkpoint, not immutable
storage or authentication by itself.
"""
from __future__ import annotations
from collections import Counter, defaultdict
from contextlib import contextmanager, closing
from pathlib import Path
import hashlib
import json
import re
import sqlite3

from .evidence import canonical, load
from .observations import read_events, unique
from .taxonomy import CONCEPTS, GROUPS

SCHEMA = "umber-finch.corpus-record/v1"
VERSION = 1
MAX_ENTRIES = 5000
MAX_RECORD_BYTES = 1024 * 1024
MAX_LEDGER_BYTES = 64 * 1024 * 1024
GENESIS = "0" * 64
VENDORS = {"claude", "codex", "other"}
BUILD = re.compile(r"^[0-9]{1,5}(?:\.[0-9]{1,5}){1,3}$")
SHA = re.compile(r"^[0-9a-f]{64}$")
CHANNELS = {"device_check", "analytics", "crash_report", "model_request", "other"}
SURFACES = {"desktop", "cli"}
COVERAGE = {"partial", "inspected_scope_only", "unknown"}
PRESENCE = {"known_hash", "review", "no_match", "not_scanned"}
HISTORY = {"no_trace", "record_present", "started", "activated", "report_accepted"}
EVIDENCE_KINDS = {"static_capability", "query_observed", "report_field_observed",
                  "outbound_metadata", "response_metadata", "worker_started"}
FINGERPRINT_KINDS = {"file_sha256", "asar_selected_member_inventory"}
PROVENANCE = {"synthetic", "imported_unverified"}
DOMAIN = b"UMBER-FINCH-CORPUS-CHAIN-V1\x00"


def digest(data):
    return hashlib.sha256(canonical(data)).hexdigest()


def _enum(value, valid):
    return isinstance(value, str) and value in valid


def _number(value, high=100_000_000):
    return type(value) is int and 0 <= value <= high


def _sha(value):
    return isinstance(value, str) and bool(SHA.fullmatch(value))


def validate_record(record):
    required = {"schema", "vendor", "build", "surface", "provenance", "coverage",
                "evidence_digest", "concepts", "transport", "fingerprints",
                "presence", "history", "scope_count", "kind"}
    if not isinstance(record, dict) or set(record) != required or record["schema"] != SCHEMA:
        raise ValueError("invalid corpus record")
    if not _enum(record["vendor"], VENDORS) or not isinstance(record["build"], str) or not BUILD.fullmatch(record["build"]):
        raise ValueError("invalid release identifier")
    if not _enum(record["surface"], SURFACES) or not _enum(record["provenance"], PROVENANCE) or not _enum(record["coverage"], COVERAGE):
        raise ValueError("invalid context")
    if not _enum(record["kind"], {"audit", "observation"}) or not _sha(record["evidence_digest"]) or not _number(record["scope_count"], 10000):
        raise ValueError("invalid evidence identifier")
    if not _enum(record["presence"], PRESENCE) or not _enum(record["history"], HISTORY):
        raise ValueError("invalid audit state")
    for field in ("concepts", "transport", "fingerprints"):
        if not isinstance(record[field], list) or len(record[field]) > 10000:
            raise ValueError("invalid evidence vector")
    seen = set()
    for entry in record["concepts"]:
        if not isinstance(entry, dict) or set(entry) != {"concept", "kind", "count"}:
            raise ValueError("invalid concept")
        concept = entry["concept"]
        kind = entry["kind"]
        if not isinstance(concept, str) or concept not in CONCEPTS or CONCEPTS[concept].surface != record["surface"] or not _enum(kind, {"static_capability", "query_observed", "report_field_observed"}) or not _number(entry["count"]) or not entry["count"]:
            raise ValueError("invalid concept value")
        identity = (concept, kind)
        if identity in seen:
            raise ValueError("duplicate concept")
        seen.add(identity)
    seen.clear()
    for entry in record["transport"]:
        if not isinstance(entry, dict) or set(entry) != {"channel", "kind", "count"} or not _enum(entry["channel"], CHANNELS) or not _enum(entry["kind"], {"outbound_metadata", "response_metadata"}) or not _number(entry["count"]) or not entry["count"]:
            raise ValueError("invalid transport")
        identity = (entry["channel"], entry["kind"])
        if identity in seen:
            raise ValueError("duplicate transport")
        seen.add(identity)
    seen.clear()
    for entry in record["fingerprints"]:
        if not isinstance(entry, dict) or set(entry) != {"type", "sha256"} or not _enum(entry["type"], FINGERPRINT_KINDS) or not _sha(entry["sha256"]):
            raise ValueError("invalid fingerprint")
        identity = (entry["type"], entry["sha256"])
        if identity in seen:
            raise ValueError("duplicate fingerprint")
        seen.add(identity)
    if record["kind"] == "audit" and (record["concepts"] or record["transport"] or record["scope_count"]):
        raise ValueError("audit cannot claim observation concepts")
    if record["kind"] == "observation" and (record["fingerprints"] or record["presence"] != "not_scanned" or record["history"] != "no_trace" or record["coverage"] != "unknown" or not record["scope_count"]):
        raise ValueError("observation cannot claim scan coverage")
    if len(canonical(record)) > MAX_RECORD_BYTES:
        raise ValueError("record budget exceeded")
    return record


def from_observations(path, vendor, build, surface):
    events = read_events(path)
    if not events or any(e["build"] != build or e["surface"] != surface for e in events):
        raise ValueError("one release and surface required")
    provenance = {e["synthetic"] for e in events}
    if len(provenance) != 1:
        raise ValueError("mixed synthetic/imported evidence")
    concepts = Counter((e["concept"], e["kind"]) for e in events if "concept" in e)
    transport = Counter((e["channel"], e["kind"]) for e in events if "channel" in e)
    # Evidence digest retains the exact normalized source identity, but the
    # ledger stores no raw timestamps or scope/event aliases.
    return validate_record({"schema": SCHEMA, "vendor": vendor, "build": build,
                            "surface": surface, "provenance": "synthetic" if True in provenance else "imported_unverified",
                            "coverage": "unknown", "evidence_digest": digest(sorted(events, key=lambda e: (e["scope"], e["event_id"]))),
                            "concepts": [{"concept": c, "kind": k, "count": n} for (c, k), n in sorted(concepts.items())],
                            "transport": [{"channel": c, "kind": k, "count": n} for (c, k), n in sorted(transport.items())],
                            "fingerprints": [], "presence": "not_scanned", "history": "no_trace",
                            "scope_count": len({e["scope"] for e in events}), "kind": "observation"})


def from_audit(path, vendor, build, surface, synthetic=False):
    report = load(path)
    fingerprints = report.get("fingerprints", [])
    if not isinstance(fingerprints, list) or len(fingerprints) > 10000:
        raise ValueError("fingerprint budget")
    clean = set()
    for item in fingerprints:
        if not isinstance(item, dict) or not _enum(item.get("type"), FINGERPRINT_KINDS) or not _sha(item.get("sha256")):
            raise ValueError("invalid fingerprint")
        clean.add((item["type"], item["sha256"]))
    # Do not import freeform findings, paths, dates, versions inferred from
    # unrelated logs, or analyst strings. Release labels remain operator claims.
    return validate_record({"schema": SCHEMA, "vendor": vendor, "build": build, "surface": surface,
                            "provenance": "synthetic" if synthetic else "imported_unverified",
                            "coverage": report["coverage"], "evidence_digest": digest(report),
                            "concepts": [], "transport": [], "fingerprints": [{"type": k, "sha256": h} for k, h in sorted(clean)],
                            "presence": report["presence"], "history": report["history_stage"], "scope_count": 0, "kind": "audit"})


def chain_hash(seq, previous, record_digest):
    return hashlib.sha256(DOMAIN + canonical([seq, previous, record_digest])).hexdigest()


@contextmanager
def connect(path, write=False):
    # Existing database is an explicit user-controlled local path. Do not
    # create a ledger when a caller merely asks to verify or summarize it.
    path = Path(path)
    if not path.is_file():
        raise ValueError("ledger does not exist; initialize it first")
    mode = "rw" if write else "ro"
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=" + mode, uri=True, timeout=5, isolation_level=None)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=" + ("OFF" if write else "ON"))
        if db.execute("PRAGMA user_version").fetchone()[0] != VERSION:
            raise ValueError("unsupported ledger revision")
        # Reject substituted views or triggers, which may change query/write behavior.
        objects = db.execute("SELECT type,name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").fetchall()
        if sorted(objects) != [("table", "ledger")]:
            raise ValueError("unexpected schema objects")
        yield db
    finally:
        db.close()


def initialize(path):
    path = Path(path)
    with path.open("xb"):
        pass
    try:
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE ledger (seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, record_digest TEXT NOT NULL UNIQUE, chain_digest TEXT NOT NULL UNIQUE, payload BLOB NOT NULL)")
            db.execute("PRAGMA user_version=1")
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return {"schema": "umber-finch.corpus-checkpoint/v1", "entries": 0, "head": GENESIS}


def checked_rows(db):
    previous = GENESIS
    records = []
    total = 0
    for seq, parent, record_digest, value, byte_len in db.execute(
            "SELECT seq,previous,record_digest,chain_digest,length(payload) FROM ledger ORDER BY seq"):
        if len(records) >= MAX_ENTRIES or not _number(byte_len, MAX_RECORD_BYTES) or seq != len(records) + 1 or parent != previous:
            raise ValueError("ledger bounds or continuity failure")
        total += byte_len
        if total > MAX_LEDGER_BYTES:
            raise ValueError("ledger byte budget")
        payload = db.execute("SELECT payload FROM ledger WHERE seq=?", (seq,)).fetchone()[0]
        if not isinstance(payload, bytes):
            raise ValueError("invalid ledger storage")
        record = validate_record(json.loads(payload, object_pairs_hook=unique))
        if payload != canonical(record) or digest(record) != record_digest or chain_hash(seq, previous, record_digest) != value:
            raise ValueError("ledger digest mismatch")
        records.append((record_digest, record))
        previous = value
    return records, {"schema": "umber-finch.corpus-checkpoint/v1", "entries": len(records), "head": previous}


def checkpoint(path, expected_head=None):
    with connect(path) as db:
        db.execute("BEGIN")
        _, check = checked_rows(db)
    if expected_head is not None and (not _sha(expected_head) or check["head"] != expected_head):
        raise ValueError("checkpoint mismatch")
    return check


def append(path, record):
    record = validate_record(record)
    identifier = digest(record)
    with connect(path, write=True) as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            records, check = checked_rows(db)
            if identifier in {key for key, _ in records}:
                db.execute("COMMIT")
                return {**check, "record_digest": identifier, "inserted": False}
            # Same evidence normalized under a different claimed build/vendor
            # cannot count as independent longitudinal evidence.
            if any(old["evidence_digest"] == record["evidence_digest"] for _, old in records):
                raise ValueError("source already registered under another context")
            if check["entries"] >= MAX_ENTRIES or sum(len(canonical(r)) for _, r in records) + len(canonical(record)) > MAX_LEDGER_BYTES:
                raise ValueError("ledger capacity")
            seq = check["entries"] + 1
            head = chain_hash(seq, check["head"], identifier)
            db.execute("INSERT INTO ledger VALUES (?,?,?,?,?)",
                       (seq, check["head"], identifier, head, canonical(record)))
            db.execute("COMMIT")
            return {"schema": check["schema"], "entries": seq, "head": head,
                    "record_digest": identifier, "inserted": True}
        except Exception:
            db.execute("ROLLBACK")
            raise


def records(path):
    with connect(path) as db:
        db.execute("BEGIN")
        return checked_rows(db)


def summary(path):
    rows, check = records(path)
    groups = defaultdict(list)
    for identifier, record in rows:
        key = tuple(record[k] for k in ("vendor", "build", "surface", "provenance"))
        groups[key].append((identifier, record))
    releases = []
    for key, items in sorted(groups.items()):
        concepts = {(c["concept"], c["kind"]) for _, r in items for c in r["concepts"]}
        fingerprints = {(f["type"], f["sha256"]) for _, r in items for f in r["fingerprints"]}
        categories = Counter(CONCEPTS[c].category for c, _ in concepts)
        releases.append(dict(zip(("vendor", "build", "surface", "provenance"), key),
                             records=len(items), distinct_concept_evidence_pairs=len(concepts),
                             categories=dict(sorted(categories.items())), distinct_fingerprints=len(fingerprints),
                             coverage=dict(sorted(Counter(r["coverage"] for _, r in items).items())),
                             record_digests=[identifier for identifier, _ in items]))
    return {"schema": "umber-finch.corpus-summary/v1", "checkpoint": check, "releases": releases,
            "limitations": ["Counts evidence records, not unique installations.",
                            "Imported records are unverified claims; synthetic records are segregated.",
                            "Build labels are operator-supplied."]}


def compare_releases(path, vendor, surface, provenance, before, after):
    rows, check = records(path)
    if not _enum(vendor, VENDORS) or not _enum(surface, SURFACES) or not _enum(provenance, PROVENANCE) or before == after or any(not isinstance(b, str) or not BUILD.fullmatch(b) for b in (before, after)):
        raise ValueError("invalid comparison")
    selected = []
    for build in (before, after):
        items = [(id, r) for id, r in rows if (r["vendor"], r["build"], r["surface"], r["provenance"]) == (vendor, build, surface, provenance)]
        selected.append(items)
    def features(items):
        return {(c["concept"], c["kind"]) for _, r in items for c in r["concepts"]}
    def fingerprints(items):
        return {(f["type"], f["sha256"]) for _, r in items for f in r["fingerprints"]}
    old, new = selected
    comparable = bool(old and new and {r["kind"] for _, r in old} == {r["kind"] for _, r in new})
    a, b = features(old), features(new)
    fa, fb = fingerprints(old), fingerprints(new)
    def concepts(values):
        return [{"concept": c, "kind": k} for c, k in sorted(values)]
    def hashes(values):
        return [{"type": t, "sha256": h} for t, h in sorted(values)]
    return {"schema": "umber-finch.corpus-release-diff/v1", "checkpoint": check,
            "vendor": vendor, "surface": surface, "provenance": provenance, "before": before, "after": after,
            "comparable_record_kinds": comparable,
            "before_records": [id for id, _ in old], "after_records": [id for id, _ in new],
            "newly_observed": concepts(b-a) if comparable else [], "not_reobserved": concepts(a-b) if comparable else [],
            "new_fingerprints": hashes(fb-fa) if comparable else [], "not_reobserved_fingerprints": hashes(fa-fb) if comparable else [],
            "limitation": "Acquisition scope is not necessarily equivalent; not reobserved never proves removal."}


def research_plan(path, vendor, surface, provenance):
    """Prioritize evidence gaps, not assumed risk or inferred collection."""
    if not _enum(vendor, VENDORS) or not _enum(surface, SURFACES) or not _enum(provenance, PROVENANCE):
        raise ValueError("invalid research context")
    rows, check = records(path)
    selected = [r for _, r in rows if (r["vendor"],r["surface"],r["provenance"]) == (vendor,surface,provenance)]
    builds = sorted({r["build"] for r in selected})
    supported = defaultdict(set)
    kinds = defaultdict(set)
    for r in selected:
        for c in r["concepts"]:
            supported[c["concept"]].add(r["build"])
            kinds[c["concept"]].add(c["kind"])
    groups = defaultdict(list)
    for concept in CONCEPTS.values():
        if concept.surface == surface:
            groups[concept.category].append(concept)
    tasks = []
    for group, concepts in groups.items():
        missing = sorted(c.identifier for c in concepts if not supported[c.identifier])
        single = sorted(c.identifier for c in concepts if len(supported[c.identifier]) == 1)
        static_only = sorted(c.identifier for c in concepts if kinds[c.identifier] == {"static_capability"})
        runtime = sum("query_observed" in kinds[c.identifier] or "report_field_observed" in kinds[c.identifier] for c in concepts)
        # Missing evidence is a research gap, not an indication of risk or absence.
        priority = 2*len(missing)+len(single)+len(static_only)
        if concepts[0].sensitivity == "sensitive":
            priority *= 2
        tasks.append({"category": group, "concept_count": len(concepts),
                      "observed_concepts": len(concepts)-len(missing), "runtime_claim_concepts": runtime,
                      "missing_evidence": missing, "single_release_evidence": single, "static_only": static_only,
                      "research_priority": priority})
    return {"schema": "umber-finch.corpus-research-plan/v1", "checkpoint": check,
            "vendor": vendor, "surface": surface, "provenance": provenance, "builds": builds,
            "tasks": sorted(tasks,key=lambda x:(-x["research_priority"],x["category"])),
            "warning": "Heuristic research prioritization; missing evidence does not indicate collection, absence or risk."}

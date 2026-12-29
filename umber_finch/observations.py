"""Strict input contract for already-redacted evidence from authorized analysis.

No collection, packet interception, request bodies, URLs, account IDs or device
values are accepted. Importing records cannot authenticate their source.
"""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path
import json
import re
from collections import Counter, defaultdict
from .taxonomy import CONCEPTS
from .evidence import canonical
import hashlib

MAX_EVENTS = 100_000
MAX_LINE = 8192
MAX_BYTES = 64 * 1024**2
MAX_SCOPE = 256
SURFACES = {"desktop", "cli"}
KINDS = {"static_capability", "query_observed", "report_field_observed",
         "outbound_metadata", "response_metadata", "worker_started"}
TRANSPORT = {"device_check", "analytics", "crash_report", "model_request", "other"}
SAFE_SCOPE = re.compile(r"^scope-[0-9]{1,5}$")
SAFE_BUILD = re.compile(r"^[0-9]{1,5}(?:\.[0-9]{1,5}){1,3}$")
SAFE_EVENT = re.compile(r"^event-[0-9]{1,8}$")
KEYS = {"schema", "event_id", "scope", "surface", "build", "kind", "timestamp",
        "concept", "channel", "status_code", "synthetic"}


def parse_time(value):
    if not isinstance(value, str) or not re.fullmatch(r"20\d{2}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z", value):
        raise ValueError("timestamp must be normalized UTC")
    return datetime.fromisoformat(value[:-1] + "+00:00")


def validate(event):
    if not isinstance(event, dict) or set(event) - KEYS:
        raise ValueError("unrecognized observation keys")
    required = {"schema", "event_id", "scope", "surface", "build", "kind", "timestamp", "synthetic"}
    if required - set(event) or event["schema"] != "umber-finch.observation/v1":
        raise ValueError("missing fields or invalid schema")
    if any(not isinstance(event[k], str) for k in required - {"synthetic"}):
        raise ValueError("invalid field type")
    if not SAFE_SCOPE.fullmatch(event["scope"]) or not SAFE_EVENT.fullmatch(event["event_id"]) or not SAFE_BUILD.fullmatch(event["build"]):
        raise ValueError("identifiers must use local ordinal scope/event aliases and numeric versions")
    if event["surface"] not in SURFACES or event["kind"] not in KINDS or type(event["synthetic"]) is not bool:
        raise ValueError("unknown surface, kind, or provenance")
    parse_time(event["timestamp"])
    kind = event["kind"]
    if kind in {"static_capability", "query_observed", "report_field_observed"}:
        concept = event.get("concept")
        if not isinstance(concept, str) or concept not in CONCEPTS:
            raise ValueError("unknown concept")
        # Desktop concepts are not automatically CLI concepts or vice versa.
        if CONCEPTS[concept].surface != event["surface"]:
            raise ValueError("concept/surface mismatch")
        if "channel" in event or "status_code" in event:
            raise ValueError("unexpected transport field")
    elif kind in {"outbound_metadata", "response_metadata"}:
        if "concept" in event or not isinstance(event.get("channel"), str) or event["channel"] not in TRANSPORT:
            raise ValueError("invalid transport metadata")
        if kind == "response_metadata":
            code = event.get("status_code")
            if type(code) is not int or not 100 <= code <= 599:
                raise ValueError("invalid response status")
        elif "status_code" in event:
            raise ValueError("request cannot have response status")
    elif set(event) & {"concept", "channel", "status_code"}:
        raise ValueError("unexpected worker fields")
    return dict(event)


def unique(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate key")
        obj[k] = v
    return obj


def read_events(path: Path):
    events = []
    seen = set()
    scopes = set()
    size = 0
    with path.open("rb") as stream:
        while True:
            line = stream.readline(MAX_LINE + 1)
            if not line:
                break
            size += len(line)
            if size > MAX_BYTES or len(line) > MAX_LINE or len(events) >= MAX_EVENTS:
                raise ValueError("observation budget exceeded")
            if not line.strip():
                continue
            event = validate(json.loads(line, object_pairs_hook=unique))
            identifier = (event["scope"], event["event_id"])
            if identifier in seen:
                raise ValueError("duplicate event alias")
            seen.add(identifier)
            scopes.add(event["scope"])
            if len(scopes) > MAX_SCOPE:
                raise ValueError("scope budget")
            events.append(event)
    return events


def correlate(events, window_seconds=60):
    """Associate adjacent metadata without claiming causality, content, or execution."""
    if type(window_seconds) is not int or not 1 <= window_seconds <= 300:
        raise ValueError("window out of range")
    groups = defaultdict(list)
    for evt in events:
        e = validate(evt)
        key = (e["scope"], e["surface"], e["build"], e["synthetic"])
        groups[key].append(e)
    correlations = []
    counts = Counter()
    for key, group in sorted(groups.items()):
        ordered = sorted(group, key=lambda e: (parse_time(e["timestamp"]), e["event_id"]))
        last_request = None
        for e in ordered:
            counts[e["kind"]] += 1
            if e["kind"] == "outbound_metadata" and e["channel"] == "device_check":
                last_request = e
            elif e["kind"] == "response_metadata" and e["channel"] == "device_check" and last_request:
                elapsed = (parse_time(e["timestamp"]) - parse_time(last_request["timestamp"])).total_seconds()
                if 0 <= elapsed <= window_seconds:
                    correlations.append({"scope": key[0], "surface": key[1], "build": key[2],
                                         "synthetic": key[3], "request": last_request["event_id"],
                                         "response": e["event_id"], "elapsed_seconds": elapsed,
                                         "response_status": e["status_code"],
                                         "interpretation": "temporal_association_only"})
                # Never reuse one request for multiple responses.
                last_request = None
    return {"schema": "umber-finch.correlation/v1", "counts": dict(sorted(counts.items())),
            "associations": correlations,
            "limitations": ["Imported metadata is not automatically trusted.",
                            "Temporal proximity is not a matched transport transaction.",
                            "HTTP success does not establish report content or acceptance."]}


def graph(events):
    """Aggregate concepts by isolated scope/build/provenance; no host-level identifiers."""
    edges = Counter()
    nodes = set()
    for event in events:
        e = validate(event)
        scope = f'{e["scope"]}:{e["surface"]}:{e["build"]}:{"synthetic" if e["synthetic"] else "imported"}'
        nodes.add(("scope", scope))
        if "concept" in e:
            target = e["concept"]
            category = CONCEPTS[target].category
            nodes.update({("concept", target), ("category", category)})
            edges[(scope, e["kind"], target)] += 1
            edges[(target, "belongs_to", category)] = 1
        elif "channel" in e:
            target = "channel:" + e["channel"]
            nodes.add(("channel", target))
            edges[(scope, e["kind"], target)] += 1
        else:
            nodes.add(("signal", "worker_started"))
            edges[(scope, "observed", "worker_started")] += 1
    result = {"schema": "umber-finch.behavior-graph/v1",
              "nodes": [{"kind": k, "id": ident} for k, ident in sorted(nodes)],
              "edges": [{"from": src, "relationship": rel, "to": dst, "count": n}
                        for (src, rel, dst), n in sorted(edges.items())],
              "disclaimer": "Imported observations, not independently verified evidence."}
    result["sha256"] = hashlib.sha256(canonical(result)).hexdigest()
    return result

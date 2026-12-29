"""Evidence links between already-redacted query and report-field observations.

Only same-concept, same-scope, same-release, same-provenance temporal candidates
are reported. No claim of actual data flow or report content.
"""
from collections import defaultdict, Counter, deque
from .observations import validate, parse_time

MAX_EVENTS = 100000
MAX_PENDING = 100000


def dependencies(events, window_seconds=60):
    if type(window_seconds) is not int or not 1 <= window_seconds <= 300:
        raise ValueError("association window")
    groups = defaultdict(list)
    for i, evt in enumerate(events):
        if i >= MAX_EVENTS:
            raise ValueError("event budget")
        e = validate(evt)
        if e["kind"] in ("query_observed", "report_field_observed"):
            groups[(e["scope"], e["surface"], e["build"], e["synthetic"], e["concept"])].append(e)
    result = Counter()
    unmatched = Counter()
    for key, group in sorted(groups.items()):
        pending = deque()
        for event in sorted(group, key=lambda e: (parse_time(e["timestamp"]), 0 if e["kind"] == "query_observed" else 1, e["event_id"])):
            now = parse_time(event["timestamp"])
            while pending and (now-pending[0]).total_seconds() > window_seconds:
                pending.popleft()
                unmatched["query_expired"] += 1
            if event["kind"] == "query_observed":
                if len(pending) >= MAX_PENDING:
                    raise ValueError("pending query budget")
                pending.append(now)
            elif len(pending) == 1:
                delta = (now-pending.popleft()).total_seconds()
                if delta > 0:
                    result[(key[1], key[2], key[3], key[4])] += 1
                else:
                    unmatched["same_timestamp_ambiguous"] += 1
            elif len(pending) > 1:
                unmatched["ambiguous_many_queries"] += 1
                # Do not resolve ambiguous matching by choosing a convenient query.
                unmatched["query_ambiguous"] += len(pending)
                pending.clear()
            else:
                unmatched["report_without_candidate"] += 1
        unmatched["query_unmatched"] += len(pending)
    return {"schema": "umber-finch.query-dependencies/v1",
            "edges": [{"surface": s, "build": b, "synthetic": p, "concept": c,
                       "relationship": "query_precedes_same_concept_report_field_candidate", "count": n}
                      for (s, b, p, c), n in sorted(result.items())],
            "unmatched": dict(sorted(unmatched.items())),
            "warning": "Temporal one-candidate association only; no verified data flow, field mapping, or transfer."}

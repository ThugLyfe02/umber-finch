"""Aggregate independent verified audit envelopes without retaining per-host data."""
from collections import Counter
from .evidence import load, canonical
import hashlib

MAX_REPORTS = 1000


def aggregate(paths):
    if not 1 <= len(paths) <= MAX_REPORTS:
        raise ValueError("invalid report count")
    presence, history, coverage = Counter(), Counter(), Counter()
    seen = set()
    unique_reports = 0
    duplicates = 0
    for path in paths:
        report = load(path)
        digest = hashlib.sha256(canonical(report)).digest()
        if digest in seen:
            duplicates += 1
            continue
        seen.add(digest)
        p, h, c = (report[k] for k in ("presence", "history_stage", "coverage"))
        if p not in {"known_hash", "review", "no_match", "not_scanned"} or h not in {"no_trace", "record_present", "started", "activated", "report_accepted"} or c not in {"partial", "inspected_scope_only"}:
            raise ValueError("unsupported state")
        presence[p] += 1
        history[h] += 1
        coverage[c] += 1
        unique_reports += 1
    return {"schema": "umber-finch.fleet-aggregate/v1", "unique_report_contents": unique_reports,
            "duplicate_contents": duplicates, "presence_counts": dict(sorted(presence.items())),
            "history_counts": dict(sorted(history.items())), "coverage_counts": dict(sorted(coverage.items())),
            "limitations": ["Counts unique report contents, not unique devices or users.",
                            "No machine identifiers, paths, dates, or individual findings are retained.",
                            "A checksum verifies integrity, not provenance."]}

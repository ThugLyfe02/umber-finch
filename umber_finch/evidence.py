"""Portable integrity envelopes and semantic report comparison."""
from __future__ import annotations
import hashlib
import hmac
import json
from pathlib import Path

MAX_REPORT = 64 * 1024 * 1024


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def seal(report):
    return {"format": "umber-finch.evidence/v1", "sha256": hashlib.sha256(canonical(report)).hexdigest(), "report": report}


def load(path: Path):
    with path.open("rb") as stream:
        data = stream.read(MAX_REPORT + 1)
    if len(data) > MAX_REPORT:
        raise ValueError("report too large")
    envelope = json.loads(data)
    if not isinstance(envelope, dict) or envelope.get("format") != "umber-finch.evidence/v1":
        raise ValueError("unsupported envelope")
    report = envelope.get("report")
    if not isinstance(report, dict) or report.get("schema") != "umber-finch.audit/v1":
        raise ValueError("unsupported report")
    actual = hashlib.sha256(canonical(report)).hexdigest()
    expected = envelope.get("sha256")
    if not isinstance(expected, str) or not hmac.compare_digest(actual, expected):
        raise ValueError("report digest mismatch")
    return report


def compare(before, after):
    def semantic(report):
        return {canonical({k: v for k, v in finding.items() if k != "target"})
                for finding in report["findings"]}
    old, new = semantic(before), semantic(after)
    def fingerprints(report):
        return {canonical({k: v for k, v in f.items() if k != "target"}) for f in report.get("fingerprints", [])}
    old_fp, new_fp = fingerprints(before), fingerprints(after)
    return {"fingerprints_added": [json.loads(x) for x in sorted(new_fp - old_fp)],
            "fingerprints_removed": [json.loads(x) for x in sorted(old_fp - new_fp)],
            "added": [json.loads(x) for x in sorted(new - old)],
            "removed": [json.loads(x) for x in sorted(old - new)],
            "before": {k: before[k] for k in ("presence", "history_stage", "coverage")},
            "after": {k: after[k] for k in ("presence", "history_stage", "coverage")},
            "warning": "Removed findings may reflect scope changes, log rotation or update; not proof of remediation."}


def sarif(report):
    rules = sorted({f["kind"] for f in report["findings"]})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "Umber Finch", "rules": [{"id": name} for name in rules]}},
                      "results": [{"ruleId": f["kind"], "level": "note",
                                   "message": {"text": f'{f["kind"]}: {f.get("stage", f.get("indicator", "review evidence"))}'},
                                   "properties": {"scope_id": f["target"]}} for f in report["findings"]],
                      "properties": {"coverage": report["coverage"], "gaps": report["gaps"]}}]}

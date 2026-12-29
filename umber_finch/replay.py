"""Synthetic research replay: no OS inspection, native queries or transmission."""
from datetime import datetime, timezone, timedelta
from .taxonomy import CONCEPTS
from .observations import validate

def synthetic_events():
    concepts = [c for c in CONCEPTS.values() if c.surface == "desktop"]
    start = datetime(2026, 12, 25, tzinfo=timezone.utc)
    base = {"schema": "umber-finch.observation/v1", "scope": "scope-1",
            "surface": "desktop", "build": "20.3155.1", "synthetic": True}
    result = []
    def emit(kind, **data):
        i = len(result)
        stamp = (start + timedelta(seconds=i)).isoformat().replace("+00:00", "Z")
        result.append(validate({**base, "event_id": f"event-{i+1}", "timestamp": stamp, "kind": kind, **data}))
    # Reproduces the published *counts* as a synthetic shape, not query/field
    # associations. Repeated category IDs intentionally stand for anonymous
    # placeholders, never actual outputs.
    emit("worker_started")
    for i in range(153):
        emit("query_observed", concept=concepts[i % len(concepts)].identifier)
    for i in range(136):
        emit("report_field_observed", concept=concepts[(i * 7) % len(concepts)].identifier)
    emit("outbound_metadata", channel="device_check")
    emit("response_metadata", channel="device_check", status_code=204)
    return result

"""Non-executing WebAssembly v1 structural inventory.

This validates framing and section ordering, not instruction semantics or
module safety. It does not instantiate a WASM engine or call host imports.
"""
from __future__ import annotations
from pathlib import Path
import hashlib

from .scanner import Audit, safe_open
from .indicators import HASHES, IOC_SOURCE

MAX_WASM = 64 * 1024**2
MAX_SECTIONS = 100_000
SECTION_ORDER = {i: i for i in range(1, 10)}
SECTION_ORDER.update({12: 10, 10: 11, 11: 12})
SECTION_NAMES = {0: "custom", 1: "type", 2: "import", 3: "function",
                 4: "table", 5: "memory", 6: "global", 7: "export",
                 8: "start", 9: "element", 10: "code", 11: "data", 12: "data_count"}


def unsigned_leb(data, offset, boundary):
    result = 0
    for i in range(5):
        if offset >= boundary:
            raise ValueError("truncated unsigned LEB128")
        value = data[offset]
        offset += 1
        if i == 4 and value & 0xF0:
            raise ValueError("unsigned LEB128 overflow")
        result |= (value & 0x7f) << (7 * i)
        if not value & 0x80:
            return result, offset
    raise ValueError("unsigned LEB128 overflow")


def inspect(data):
    if not isinstance(data, bytes) or not 8 <= len(data) <= MAX_WASM:
        raise ValueError("invalid module size")
    if data[:8] != b"\x00asm\x01\x00\x00\x00":
        raise ValueError("not WebAssembly v1")
    offset = 8
    sections = []
    counts = {}
    last_order = 0
    while offset < len(data):
        if len(sections) >= MAX_SECTIONS:
            raise ValueError("section budget")
        section_id = data[offset]
        offset += 1
        length, offset = unsigned_leb(data, offset, len(data))
        end = offset + length
        if end > len(data):
            raise ValueError("section outside file")
        if section_id not in SECTION_NAMES:
            raise ValueError("unsupported section identifier")
        if section_id:
            order = SECTION_ORDER[section_id]
            if order <= last_order:
                raise ValueError("duplicate or out-of-order standard section")
            last_order = order
        name = SECTION_NAMES[section_id]
        row = {"kind": name, "payload_bytes": length,
               "sha256": hashlib.sha256(memoryview(data)[offset:end]).hexdigest()}
        if section_id in (1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12):
            count, count_end = unsigned_leb(data, offset, end)
            if section_id != 12 and count > end - count_end:
                raise ValueError("vector count exceeds framing")
            if section_id == 12 and count_end != end:
                raise ValueError("invalid data count section")
            row["declared_count"] = count
            counts[name] = count
        elif section_id == 8:
            _, start_end = unsigned_leb(data, offset, end)
            if start_end != end:
                raise ValueError("invalid start framing")
        # Never disclose custom section names, data, or import names.
        sections.append(row)
        offset = end
    if counts.get("function", 0) != counts.get("code", 0):
        raise ValueError("function and code count mismatch")
    if "data_count" in counts and counts["data_count"] != counts.get("data", 0):
        raise ValueError("data count mismatch")
    digest = hashlib.sha256(data).hexdigest()
    sample = HASHES.get(digest)
    return {"schema": "umber-finch.wasm-inventory/v1", "sha256": digest, "bytes": len(data),
            "sections": sections, "declared_counts": counts,
            "known_sample": {"build": sample.build, "kind": sample.kind, "source": IOC_SOURCE}
            if sample and sample.size == len(data) else None,
            "validation": "framing_only; no execution or instruction validation"}


def inspect_file(path: Path):
    audit = Audit(byte_limit=MAX_WASM, file_limit=1)
    with safe_open(path, audit) as (stream, size):
        if size > MAX_WASM:
            raise ValueError("module exceeds size budget")
        data = audit.read(stream, size)
        if len(data) != size:
            raise ValueError("short module read")
        return inspect(data)

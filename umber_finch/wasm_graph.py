"""Conservative, non-executing WebAssembly MVP call-graph inventory.

No native host imports are resolved. Only function indices, instruction counts
and public marker category candidates are emitted. Unknown or unsupported
forms are coverage gaps, not proof of absence. Not a WASM validator.
"""
from collections import Counter, defaultdict, deque
from pathlib import Path
import hashlib

from .wasm import inspect, unsigned_leb, MAX_WASM
from .scanner import Audit, safe_open
from .taxonomy import static_candidates

MAX_FUNCS = 20000
MAX_INSTRUCTIONS = 1_000_000
MAX_EDGES = 100_000
MAX_LOCALS = 100_000
MAX_NAME = 4096
VALUES = {0x7f, 0x7e, 0x7d, 0x7c}
SIMPLE = {0x00, 0x01, 0x0f, 0x1a, 0x1b} | set(range(0x45, 0xc0))


class Reader:
    def __init__(self, data, start=0, end=None):
        self.data = data
        self.pos = start
        self.end = len(data) if end is None else end

    def byte(self):
        if self.pos >= self.end:
            raise ValueError("truncated instruction")
        value = self.data[self.pos]
        self.pos += 1
        return value

    def u32(self):
        value, self.pos = unsigned_leb(self.data, self.pos, self.end)
        return value

    def take(self, size):
        if not 0 <= size <= self.end - self.pos:
            raise ValueError("truncated payload")
        result = self.data[self.pos:self.pos+size]
        self.pos += size
        return result

    def signed(self, bits):
        result = 0
        max_bytes = (bits + 6)//7
        for i in range(max_bytes):
            v = self.byte()
            result |= (v & 0x7f) << (7*i)
            if not v & 0x80:
                if v & 0x40:
                    result -= 1 << (7*(i+1))
                if not -(1 << (bits-1)) <= result < (1 << (bits-1)):
                    raise ValueError("signed integer overflow")
                return result
        raise ValueError("signed LEB128 overflow")

    def name(self):
        length = self.u32()
        if length > MAX_NAME:
            raise ValueError("name budget")
        value = self.take(length)
        value.decode("utf-8")
        return value

    def limits(self):
        kind = self.u32()
        if kind not in (0, 1):
            raise ValueError("unsupported limits")
        lo = self.u32()
        if kind == 1 and self.u32() < lo:
            raise ValueError("invalid limits")

    def end_check(self):
        if self.pos != self.end:
            raise ValueError("unexpected trailing bytes")


def sections(data):
    r = Reader(data, 8)
    result = {}
    while r.pos < r.end:
        kind = r.byte()
        n = r.u32()
        start = r.pos
        if n > r.end - start:
            raise ValueError("section bounds")
        r.pos += n
        if kind:
            result[kind] = Reader(data, start, start+n)
    return result


def imports(reader):
    functions = []
    if reader is None:
        return functions
    count = reader.u32()
    if count > MAX_FUNCS:
        raise ValueError("import budget")
    for _ in range(count):
        module, name = reader.name(), reader.name()
        kind = reader.byte()
        if kind == 0:
            reader.u32()
            functions.append({"index": len(functions), "category_candidates": sorted(static_candidates(module+b"."+name))})
        elif kind == 1:
            if reader.byte() != 0x70:
                raise ValueError("unsupported table type")
            reader.limits()
        elif kind == 2:
            reader.limits()
        elif kind == 3:
            if reader.byte() not in VALUES or reader.byte() not in (0, 1):
                raise ValueError("unsupported global")
        else:
            raise ValueError("unsupported import kind")
    reader.end_check()
    return functions


def roots(reader, start, count):
    result = set()
    if reader is not None:
        n = reader.u32()
        if n > MAX_FUNCS:
            raise ValueError("export budget")
        for _ in range(n):
            reader.name()
            kind, index = reader.byte(), reader.u32()
            if kind not in (0, 1, 2, 3):
                raise ValueError("unsupported export")
            if kind == 0:
                if index >= count:
                    raise ValueError("export outside function index")
                result.add(index)
        reader.end_check()
    if start is not None:
        index = start.u32()
        start.end_check()
        if index >= count:
            raise ValueError("start outside function index")
        result.add(index)
    return sorted(result)


def body(reader, total_funcs, budget):
    locals_count = reader.u32()
    if locals_count > MAX_LOCALS:
        raise ValueError("local groups budget")
    local_slots = 0
    for _ in range(locals_count):
        local_slots += reader.u32()
        if local_slots > MAX_LOCALS or reader.byte() not in VALUES:
            raise ValueError("unsupported locals")
    stack = [(0xff, False)]
    calls = Counter()
    used = 0
    indirect = 0
    while stack:
        used += 1
        if used > budget:
            raise ValueError("instruction budget")
        op = reader.byte()
        if op == 0x0b:
            stack.pop()
        elif op in (0x02, 0x03, 0x04):
            if reader.byte() not in VALUES | {0x40}:
                raise ValueError("unsupported block type")
            if len(stack) >= 1024:
                raise ValueError("control depth")
            stack.append((op, False))
        elif op == 0x05:
            if stack[-1] != (0x04, False):
                raise ValueError("unexpected else")
            stack[-1] = (0x04, True)
        elif op in (0x0c, 0x0d):
            if reader.u32() >= len(stack):
                raise ValueError("branch depth")
        elif op == 0x0e:
            n = reader.u32()
            if n > MAX_LOCALS:
                raise ValueError("branch table budget")
            for _ in range(n+1):
                if reader.u32() >= len(stack):
                    raise ValueError("branch depth")
        elif op == 0x10:
            target = reader.u32()
            if target >= total_funcs:
                raise ValueError("call outside function index")
            calls[target] += 1
        elif op == 0x11:
            reader.u32()
            if reader.u32() != 0:
                raise ValueError("unsupported indirect table")
            indirect += 1
        elif op in (0x20, 0x21, 0x22, 0x23, 0x24):
            reader.u32()
        elif 0x28 <= op <= 0x3e:
            reader.u32()
            reader.u32()
        elif op in (0x3f, 0x40):
            if reader.u32() != 0:
                raise ValueError("unsupported memory index")
        elif op == 0x41:
            reader.signed(32)
        elif op == 0x42:
            reader.signed(64)
        elif op == 0x43:
            reader.take(4)
        elif op == 0x44:
            reader.take(8)
        elif op in SIMPLE:
            pass
        else:
            raise ValueError("unsupported opcode")
    reader.end_check()
    return calls, used, indirect


def analyze(data):
    inventory = inspect(data)
    secs = sections(data)
    coverage = []
    imported = imports(secs.get(2))
    count = inventory["declared_counts"].get("function", 0)
    total_funcs = len(imported)+count
    if total_funcs > MAX_FUNCS:
        raise ValueError("function budget")
    entry = roots(secs.get(7), secs.get(8), total_funcs)
    edges = []
    instructions = 0
    indirect = 0
    decoded = 0
    if count:
        code = secs[10]
        if code.u32() != count:
            raise ValueError("code count mismatch")
        for i in range(count):
            size = code.u32()
            if size > code.end-code.pos:
                raise ValueError("body bounds")
            start = code.pos
            code.pos += size
            index = len(imported)+i
            if instructions >= MAX_INSTRUCTIONS:
                coverage.append({"function": index, "reason": "instruction_budget"})
                continue
            try:
                calls, n, ind = body(Reader(data, start, start+size), total_funcs, MAX_INSTRUCTIONS-instructions)
            except ValueError:
                # Charge the body size as a conservative work bound after an
                # undecodable body, preventing repeated expensive failures.
                instructions = min(MAX_INSTRUCTIONS, instructions+size)
                coverage.append({"function": index, "reason": "unsupported_or_invalid_body"})
                continue
            instructions += n
            indirect += ind
            decoded += 1
            if len(edges)+len(calls) > MAX_EDGES:
                raise ValueError("edge budget")
            edges.extend({"from": index, "to": target, "call_sites": n} for target, n in sorted(calls.items()))
        code.end_check()
    adjacency = defaultdict(set)
    for edge in edges:
        adjacency[edge["from"]].add(edge["to"])
    reachable = set(entry)
    queue = deque(entry)
    while queue:
        for target in adjacency[queue.popleft()]:
            if target not in reachable:
                reachable.add(target)
                queue.append(target)
    return {"schema": "umber-finch.wasm-call-graph/v1", "sha256": inventory["sha256"],
            "function_count": total_funcs, "decoded_defined_functions": decoded,
            "work_budget_used": instructions, "indirect_call_sites": indirect, "direct_edges": edges,
            "entry_function_indices": entry, "reachable_import_candidates": [i for i in imported if i["index"] in reachable],
            "import_candidates": imported, "coverage": "partial" if coverage or indirect else "supported_instruction_subset",
            "gaps": coverage, "limitations": ["Direct calls are static possibilities, not executed traces.",
                                               "Indirect calls and unsupported bodies limit reachability.",
                                               "No opcode stack typing or full module validation; no raw names or code bytes emitted."]}


def analyze_file(path: Path):
    audit = Audit(byte_limit=MAX_WASM, file_limit=1)
    with safe_open(path, audit) as (stream, size):
        if size > MAX_WASM:
            raise ValueError("module size budget")
        data = audit.read(stream, size)
        if len(data) != size:
            raise ValueError("short module")
        return analyze(data)

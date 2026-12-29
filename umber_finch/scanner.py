"""Read-only, scoped scanner. Raw paths, log lines and record contents never leave it."""
from __future__ import annotations
from dataclasses import dataclass, field
from pathlib import Path
from contextlib import contextmanager
import hashlib
import json
import os
import re
import stat
import sys
from typing import BinaryIO

from .asar import ArchiveError, read_index
from .indicators import HASHES, MARKERS, RECORDS, STAGES, IOC_SOURCE, HISTORY_SOURCE
from .taxonomy import static_candidates, SOURCE

BLOCK = 128 * 1024
MAX_RECORD = 2 * 1024 * 1024
LOG_NAME = re.compile(r"^(?:main|claude|desktop)[^/]*\.(?:log|txt)(?:\.\d+)?$", re.I)
WORKER = re.compile(rb"^20\d\d-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?\s+(?:\[info\]\s+)?\[umber-finch\]\s+worker\s+forked\b", re.I)
TIME = re.compile(rb"\b(20\d\d-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)")
VERSION = re.compile(rb"\b(?:version|version:|version=|appVersion:)\s*[\x22']?(\d{2}\.\d{4,5}\.\d+)\b", re.I)


class Limit(ValueError):
    pass


@dataclass
class Audit:
    byte_limit: int = 2 * 1024**3
    file_limit: int = 20_000
    bytes_read: int = 0
    files: int = 0
    findings: list[dict] = field(default_factory=list)
    gaps: list[dict] = field(default_factory=list)
    sources: list[dict] = field(default_factory=list)
    versions: set[str] = field(default_factory=set)
    log_dates: set[str] = field(default_factory=set)
    capabilities: bool = False
    hashes: dict = field(default_factory=lambda: dict(HASHES))
    registry: dict | None = None
    fingerprints: list[dict] = field(default_factory=list)

    @property
    def sample_sizes(self):
        return frozenset(sample.size for sample in self.hashes.values())

    def gap(self, target: str, reason: str):
        item = {"target": target, "reason": reason}
        if item not in self.gaps:
            self.gaps.append(item)

    def read(self, stream: BinaryIO, amount: int) -> bytes:
        if amount > self.byte_limit - self.bytes_read:
            raise Limit("byte_budget")
        data = stream.read(amount)
        self.bytes_read += len(data)
        return data

    def add(self, target: str, kind: str, **details):
        item = {"target": target, "kind": kind, **details}
        if item not in self.findings:
            self.findings.append(item)

    def report(self) -> dict:
        stage = max((f.get("stage", "no_trace") for f in self.findings), key=STAGES.get, default="no_trace")
        presence = ("known_hash" if any(f["kind"] == "known_hash" for f in self.findings)
                    else "review" if any(f["kind"] in {"named_payload", "static_marker"} for f in self.findings)
                    else "no_match" if any(s["type"] == "artifact" for s in self.sources) else "not_scanned")
        return {"schema": "umber-finch.audit/v1", "presence": presence, "history_stage": stage,
                "coverage": "partial" if self.gaps or not self.sources else "inspected_scope_only",
                "counts": {"bytes_read": self.bytes_read, "files_opened": self.files},
                "findings": self.findings, "gaps": self.gaps, "sources": self.sources,
                "versions_observed": sorted(self.versions), "log_dates_observed": sorted(self.log_dates),
                "fingerprints": self.fingerprints, "registry": self.registry,
                "limitations": ["Presence is not execution.", "Local record semantics are build-dependent; stage hints are not authenticated server receipts.",
                                "No match does not establish absence; rotated records may be missing.",
                                "Static markers do not establish transmission or data contents."]}


@contextmanager
def safe_open(path: Path, audit: Audit):
    if audit.files >= audit.file_limit:
        raise Limit("file_budget")
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or path.is_symlink():
        raise OSError("not regular")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        actual = os.fstat(stream.fileno())
        if not stat.S_ISREG(actual.st_mode) or (before.st_dev, before.st_ino) != (actual.st_dev, actual.st_ino):
            raise OSError("changed input")
        audit.files += 1
        yield stream, actual.st_size
        after = os.fstat(stream.fileno())
        if (actual.st_size, actual.st_mtime_ns, actual.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise OSError("changed during read")


def scan_bytes(stream, size, target, audit, *, named=False, expected=None, markers=True):
    digest = hashlib.sha256()
    remaining = size
    overlap = b""
    hits = set()
    categories = set()
    while remaining:
        chunk = audit.read(stream, min(BLOCK, remaining))
        if not chunk:
            raise ArchiveError("short read")
        remaining -= len(chunk)
        digest.update(chunk)
        combined = overlap + chunk
        if markers:
            hits.update(label for pattern, label in MARKERS.items() if pattern in combined)
            if audit.capabilities:
                categories.update(static_candidates(combined))
        overlap = combined[-64:]
    sha = digest.hexdigest()
    if expected and expected != sha:
        audit.gap(target, "archive_integrity_mismatch")
    sample = audit.hashes.get(sha)
    if sample and sample.size == size:
        audit.add(target, "known_hash", sha256=sha, size=size, sample_build=sample.build, sample_kind=sample.kind, source=IOC_SOURCE if sha in HASHES else "operator_signed_registry")
    elif named:
        audit.add(target, "named_payload", sha256=sha, size=size)
    for hit in sorted(hits):
        audit.add(target, "static_marker", indicator=hit)
    for category in sorted(categories):
        audit.add(target, "capability_candidate", category=category, source=SOURCE)
    return sha


def scan_asar(path, stream, size, target, audit):
    # Charge header reads to the overall scan budget, including invalid archives.
    class Reader:
        def read(self, n):
            return audit.read(stream, n)
    members = list(read_index(Reader(), size))
    inventory = []
    sample_sizes = audit.sample_sizes
    for i, member in enumerate(members):
        leaf = member.path.rsplit("/", 1)[-1].lower()
        named = leaf == "umber-finch.bin"
        code = leaf.endswith((".js", ".cjs", ".mjs", ".node"))
        if not (named or code or member.size in sample_sizes):
            continue
        slot = f"{target}/member-{i}"
        try:
            if member.unpacked:
                root = Path(str(path) + ".unpacked")
                child = root.joinpath(*member.path.split("/"))
                # Refuse links anywhere between the neighboring unpacked root and member.
                if root.is_symlink() or any(p.is_symlink() for p in child.parents if p != root and root in p.parents):
                    raise OSError("linked member")
                with safe_open(child, audit) as (nested, actual):
                    if actual != member.size:
                        raise ArchiveError("unpacked size mismatch")
                    digest = scan_bytes(nested, actual, slot, audit, named=named, expected=member.integrity, markers=code)
            else:
                stream.seek(member.offset)
                digest = scan_bytes(stream, member.size, slot, audit, named=named, expected=member.integrity, markers=code)
            inventory.append((member.path, member.size, digest))
        except Limit:
            raise
        except (OSError, ArchiveError):
            audit.gap(slot, "member_unreadable")
    # Paths participate in the local digest but are not exposed in reports.
    digest = hashlib.sha256(json.dumps(sorted(inventory), separators=(",", ":")).encode()).hexdigest()
    return {"type": "asar_selected_member_inventory", "sha256": digest, "members": len(inventory)}


def artifact(path: Path, target: str, audit: Audit):
    try:
        with safe_open(path, audit) as (stream, size):
            if path.suffix.lower() == ".asar":
                fingerprint = scan_asar(path, stream, size, target, audit)
            elif path.suffix.lower() in (".zip", ".dmg", ".deb", ".exe", ".appimage", ".msix"):
                audit.gap(target, "installer_not_extracted")
                return
            else:
                digest = scan_bytes(stream, size, target, audit, named=path.name.lower() == "umber-finch.bin")
                fingerprint = {"type": "file_sha256", "sha256": digest, "size": size}
        audit.fingerprints.append({"target": target, **fingerprint})
        audit.sources.append({"target": target, "type": "artifact"})
    except Limit as exc:
        audit.gap(target, str(exc))
    except (OSError, ArchiveError, RecursionError):
        audit.gap(target, "artifact_unreadable_or_invalid")


def walk(root: Path, audit: Audit, target: str):
    if root.is_symlink():
        audit.gap(target, "linked_root")
        return
    if root.is_file():
        yield root
        return
    if not root.is_dir():
        audit.gap(target, "missing_root")
        return
    visited = 0
    def onerror(_):
        audit.gap(target, "directory_unreadable")
    for directory, dirs, files in os.walk(root, followlinks=False, onerror=onerror):
        visited += len(dirs) + 1
        if visited > audit.file_limit:
            audit.gap(target, "directory_entry_budget")
            return
        dirs[:] = sorted(d for d in dirs if not (Path(directory) / d).is_symlink())
        for name in sorted(files):
            visited += 1
            if visited > audit.file_limit:
                audit.gap(target, "directory_entry_budget")
                return
            yield Path(directory) / name


def scan_artifacts(root: Path, target: str, audit: Audit):
    matched = 0
    for path in walk(root, audit, target):
        suffixes = (".asar", ".wasm", ".node", ".js", ".mjs", ".cjs") if audit.capabilities else (".asar", ".wasm", ".node")
        if not root.is_file() and path.name.lower() != "umber-finch.bin" and path.suffix.lower() not in suffixes:
            continue
        artifact(path, f"{target}/artifact-{matched}", audit)
        matched += 1
        if audit.bytes_read >= audit.byte_limit or audit.files >= audit.file_limit:
            audit.gap(target, "scan_budget_exhausted")
            break
    if not matched:
        audit.gap(target, "no_supported_artifact")


def history(root: Path, target: str, audit: Audit):
    # Only the named record files and selected top-level application logs.
    if root.is_symlink() or not root.is_dir():
        audit.gap(target, "history_root_missing_or_linked")
        return
    for name, stage in RECORDS.items():
        path = root / name
        if not path.exists() and not path.is_symlink():
            continue
        slot = f"{target}/{name}"
        try:
            with safe_open(path, audit) as (stream, size):
                if size > MAX_RECORD:
                    raise Limit("record_size_limit")
                value = json.loads(audit.read(stream, size))
            # Only nonempty containers are interpretable, and only as local evidence.
            if isinstance(value, dict) and any(key != "__internal__" for key in value):
                audit.add(slot, "local_record", stage="record_present", reported_stage_hint=stage,
                          interpretation="build_dependent_unverified", source=HISTORY_SOURCE)
            else:
                audit.add(slot, "local_record", stage="record_present", source=HISTORY_SOURCE)
        except (OSError, ValueError, RecursionError):
            audit.gap(slot, "record_unreadable_or_invalid")
    logs = root / "logs"
    candidates = []
    for directory in [root, logs]:
        if directory.is_symlink():
            audit.gap(target, "linked_log_directory")
            continue
        if directory.is_dir():
            try:
                for i, path in enumerate(directory.iterdir()):
                    if i >= audit.file_limit:
                        audit.gap(target, "log_entry_budget")
                        break
                    if LOG_NAME.fullmatch(path.name):
                        candidates.append(path)
            except OSError:
                audit.gap(target, "log_directory_unreadable")
    if not candidates:
        audit.gap(target, "no_supported_logs")
    for i, path in enumerate(sorted(candidates)):
        slot = f"{target}/log-{i}"
        try:
            with safe_open(path, audit) as (stream, size):
                remaining = size
                pending = b""
                worker_count = 0
                dates = set()
                while remaining:
                    chunk = audit.read(stream, min(BLOCK, remaining))
                    if not chunk:
                        raise OSError("short read")
                    remaining -= len(chunk)
                    lines = (pending + chunk).split(b"\n")
                    pending = lines.pop() if remaining else b""
                    if len(pending) > MAX_RECORD:
                        raise Limit("log_line_limit")
                    for line in lines:
                        time = TIME.search(line)
                        timestamp = time.group(1).decode() if time else None
                        if timestamp:
                            audit.log_dates.add(timestamp)
                        match = VERSION.search(line)
                        if match:
                            audit.versions.add(match.group(1).decode())
                        if WORKER.search(line):
                            worker_count += 1
                            if timestamp:
                                dates.add(timestamp)
                if worker_count:
                    audit.add(slot, "worker_log", stage="activated", occurrences=worker_count, dates=sorted(dates), source=HISTORY_SOURCE)
            audit.sources.append({"target": slot, "type": "history_log"})
        except (OSError, Limit):
            audit.gap(slot, "log_unreadable_or_budget")
    audit.sources.append({"target": target, "type": "history_directory"})


def discover(profile="claude"):
    home = Path.home()
    if sys.platform == "darwin":
        apps = [Path("/Applications/Claude.app/Contents/Resources"), home / "Applications/Claude.app/Contents/Resources"]
        data = [home / "Library/Application Support/Claude"]
    elif sys.platform == "win32":
        local = Path(os.environ.get("LOCALAPPDATA") or home / "AppData/Local")
        roaming = Path(os.environ.get("APPDATA") or home / "AppData/Roaming")
        apps = [local / "AnthropicClaude", local / "Programs/Claude"]
        data = [local / "Claude-Data", roaming / "Claude"]
    else:
        apps = [Path("/usr/lib/claude-desktop"), Path("/opt/Claude"), Path("/opt/claude-desktop"), home / ".local/share/claude-desktop"]
        data = [home / ".config/Claude", home / ".config/claude-desktop"]
    if profile not in {"claude", "codex", "all"}:
        raise ValueError("unknown profile")
    if sys.platform == "darwin":
        codex = [Path("/Applications/Codex.app/Contents/Resources"), home / "Applications/Codex.app/Contents/Resources"]
    elif sys.platform == "win32":
        codex = [local / "Programs/Codex"]
    else:
        codex = [Path("/opt/Codex"), Path("/usr/lib/codex")]
    # Generic profile checks only app resources. It deliberately does not
    # inspect assistant conversations, CLI history, or private data directories.
    if profile == "codex":
        apps, data = codex, []
    elif profile == "all":
        apps += codex
    return [p for p in apps if p.exists()], [p for p in data if p.exists()]

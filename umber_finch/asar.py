"""Bounded Electron ASAR directory parser. Never extracts or executes members."""
from __future__ import annotations
from dataclasses import dataclass
import json
import struct
from typing import BinaryIO, Iterator

MAX_HEADER = 32 * 1024 * 1024
MAX_ENTRIES = 250_000
MAX_DEPTH = 64


class ArchiveError(ValueError):
    pass


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ArchiveError("duplicate JSON key")
        result[key] = value
    return result


@dataclass(frozen=True)
class Member:
    path: str
    offset: int
    size: int
    unpacked: bool
    integrity: str | None


def read_index(stream: BinaryIO, file_size: int) -> Iterator[Member]:
    prefix = stream.read(8)
    if len(prefix) != 8:
        raise ArchiveError("truncated prefix")
    pickle_size, header_size = struct.unpack("<II", prefix)
    if pickle_size != 4 or not 8 <= header_size <= MAX_HEADER or header_size + 8 > file_size:
        raise ArchiveError("invalid header size")
    raw = stream.read(header_size)
    if len(raw) != header_size:
        raise ArchiveError("truncated header")
    payload, length = struct.unpack_from("<II", raw)
    if payload != header_size - 4 or length > header_size - 8 or header_size - 8 - length > 3:
        raise ArchiveError("invalid pickle string")
    try:
        root = json.loads(raw[8:8 + length], object_pairs_hook=unique)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ArchiveError("invalid directory JSON") from exc
    if not isinstance(root, dict) or not isinstance(root.get("files"), dict):
        raise ArchiveError("no directory")
    base = 8 + header_size
    count = 0
    stack = [("", root["files"], 0)]
    while stack:
        prefix, entries, depth = stack.pop()
        if depth > MAX_DEPTH:
            raise ArchiveError("directory depth limit")
        for name, item in sorted(entries.items()):
            count += 1
            if count > MAX_ENTRIES:
                raise ArchiveError("entry limit")
            if not name or name in (".", "..") or any(c in name for c in "/\\:\x00"):
                raise ArchiveError("unsafe member name")
            if not isinstance(item, dict):
                raise ArchiveError("invalid member")
            path = prefix + name
            if "files" in item:
                if not isinstance(item["files"], dict):
                    raise ArchiveError("invalid directory")
                stack.append((path + "/", item["files"], depth + 1))
                continue
            if "link" in item:
                # No dereferencing: a link may point outside the archive.
                continue
            size = item.get("size")
            unpacked = item.get("unpacked", False)
            if type(size) is not int or size < 0 or type(unpacked) is not bool:
                raise ArchiveError("invalid member size/flags")
            offset = item.get("offset", "0" if unpacked else None)
            if not isinstance(offset, str) or not offset.isascii() or not offset.isdecimal() or len(offset) > 20:
                raise ArchiveError("invalid member offset")
            absolute = base + int(offset)
            if not unpacked and (absolute > file_size or size > file_size - absolute):
                raise ArchiveError("member outside archive")
            integrity = item.get("integrity")
            expected = None
            if isinstance(integrity, dict) and integrity.get("algorithm") == "SHA256":
                value = integrity.get("hash")
                if isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value):
                    expected = value.lower()
            yield Member(path, absolute, size, unpacked, expected)

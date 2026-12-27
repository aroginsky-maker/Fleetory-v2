"""Strict in-memory ZIP envelope reader for NuGet package signatures."""

from dataclasses import dataclass
import stat
import struct
import unicodedata
from typing import NamedTuple
import zlib

_SIGNATURE = ".signature.p7s"
_MAX_PACKAGE = 64 << 20
_MAX_EXPANDED = 256 << 20
_MAX_SIGNATURE = 1 << 20
_MAX_MEMBERS = 4096
_END = struct.Struct("<4s4H2IH")
_CENTRAL = struct.Struct("<4s6H3I5H2I")
_LOCAL = struct.Struct("<4s5H3I2H")
_DEVICES = frozenset(("con", "prn", "aux", "nul", "conin$", "conout$",
                      *(f"{prefix}{i}" for prefix in ("com", "lpt") for i in range(10))))


def _require(condition):
    if not condition:
        raise ValueError


class _Entry(NamedTuple):
    version: int
    flags: int
    method: int
    time: int
    date: int
    crc: int
    packed: int
    size: int
    name: bytes


@dataclass
class ExpansionBudget:
    """Share the expansion ceiling across the review, before any member is inflated."""
    remaining: int = 512 << 20

    def charge(self, size):
        _require(size <= self.remaining)
        self.remaining -= size


def _check_extra(extra):
    # Only the single modification-time field has a reviewed interpretation.
    if extra:
        _require(len(extra) == 9 and struct.unpack_from("<HHB", extra) == (0x5455, 5, 1))


def _path(raw, flags):
    name = raw.decode("utf-8" if flags & 0x800 else "ascii")
    _require(not any(unicodedata.category(c).startswith("C") for c in name))
    key = unicodedata.normalize("NFKC", name).casefold()
    _require(key.count("/") == name.count("/") <= 128 and "%" not in key)
    parts = key.removesuffix("/").split("/")
    for part in parts:
        _require(part and part == part.strip() and not part.endswith("."))
        _require(not any(c in '\\:*?"<>|' or unicodedata.category(c).startswith("C")
                         for c in part))
        _require(part.split(".")[0].rstrip() not in _DEVICES)
    if _SIGNATURE in parts:
        _require(name == _SIGNATURE)
    return "/".join(parts)


def _check_data(data, method, size, expected):
    if method == 0:
        _require(len(data) == size and zlib.crc32(data) == expected)
        return
    decoder = zlib.decompressobj(-zlib.MAX_WBITS)
    crc = 0
    remaining = size
    for offset in range(0, len(data), 65536):
        chunk = data[offset:offset + 65536]
        while chunk:
            block = decoder.decompress(chunk, min(65536, remaining + 1))
            remaining -= len(block)
            _require(remaining >= 0 and not decoder.unused_data)
            crc = zlib.crc32(block, crc)
            chunk = decoder.unconsumed_tail
    _require(decoder.eof and remaining == 0 and crc == expected)


def _central_entry(package, cursor, end, directory):
    (magic, _, version, flags, method, time, date, crc, packed, size,
     name_len, extra_len, comment_len, disk, _, attrs, offset) = _CENTRAL.unpack_from(package, cursor)
    _require(magic == b"PK\x01\x02" and disk == 0 and 10 <= version <= 20)
    _require(method in (0, 8) and not flags & ~0x80E and (method == 8 or not flags & 6))
    _require(0 < name_len <= 4096 and offset < directory)
    cursor += _CENTRAL.size
    raw = package[cursor:cursor + name_len]
    cursor += name_len
    _require(cursor + extra_len + comment_len <= end)
    _check_extra(package[cursor:cursor + extra_len])
    cursor += extra_len + comment_len
    path = _path(raw, flags)
    is_dir = raw.endswith(b"/")
    kind = stat.S_IFMT(attrs >> 16)
    _require(kind in (0, stat.S_IFDIR if is_dir else stat.S_IFREG))
    _require(not attrs & 0x400 and (is_dir or not attrs & 0x10))
    _require(not is_dir or size == 0)
    if path == _SIGNATURE:
        _require(method == 0 and 0 < size <= _MAX_SIGNATURE)
    return cursor, path, is_dir, offset, _Entry(version, flags, method, time, date, crc, packed, size, raw)


def _directory(package):
    _require(type(package) is bytes and _END.size <= len(package) <= _MAX_PACKAGE)
    end = len(package) - _END.size
    magic, disk, start, count, total, length, directory, comment = _END.unpack_from(package, end)
    _require(magic == b"PK\x05\x06" and disk == start == comment == 0)
    _require(0 < count == total <= _MAX_MEMBERS and directory + length == end)
    _require(package.find(b"PK\x05\x06", max(0, end - 65535), end) < 0)
    entries = {}
    paths = {}
    names_size = 0
    expanded = 0
    cursor = directory
    for _ in range(count):
        cursor, path, is_dir, offset, header = _central_entry(package, cursor, end, directory)
        _require(offset not in entries and path not in paths)
        paths[path] = is_dir
        expanded += header.size
        names_size += len(header.name)
        _require(expanded <= _MAX_EXPANDED and names_size <= 1 << 20)
        entries[offset] = header
    _require(cursor == end and _SIGNATURE in paths)
    for path in paths:
        parent = path
        while "/" in parent:
            parent = parent.rsplit("/", 1)[0]
            _require(paths.get(parent, True))

    return directory, entries, expanded


def _local_entry(view, cursor, directory, expected):
    version, flags, method, time, date, crc, packed, size, raw = expected
    header = _LOCAL.unpack_from(view, cursor)
    _require(header[:6] == (b"PK\x03\x04", version, flags, method, time, date))
    descriptor = flags & 8
    _require(header[6:9] == ((0, 0, 0) if descriptor else (crc, packed, size)))
    name_len, extra_len = header[9:]
    cursor += _LOCAL.size
    _require(name_len == len(raw) and view[cursor:cursor + name_len] == raw)
    cursor += name_len
    _require(cursor + extra_len + packed <= directory)
    _check_extra(view[cursor:cursor + extra_len])
    cursor += extra_len
    data = view[cursor:cursor + packed]
    cursor += packed
    if descriptor:
        _require(struct.unpack_from("<4sIII", view, cursor) ==
                 (b"PK\x07\x08", crc, packed, size))
        cursor += 16
    _check_data(data, method, size, crc)
    return cursor, data


def _extract(package, budget):
    directory, entries, expanded = _directory(package)
    budget.charge(expanded)
    view = memoryview(package)
    cursor = 0
    signature = None
    for offset in sorted(entries):
        _require(offset == cursor)
        cursor, data = _local_entry(view, cursor, directory, entries[offset])
        if entries[offset].name == _SIGNATURE.encode('ascii'):
            signature = data
    _require(cursor == directory and signature is not None)
    return bytearray(signature)


def extract_signature(package: bytes, *, budget=None) -> bytearray:
    """Return the stored root signature after validating the complete ZIP envelope."""
    try:
        return _extract(package, ExpansionBudget() if budget is None else budget)
    except Exception:
        pass
    raise ValueError("Package envelope refused") from None

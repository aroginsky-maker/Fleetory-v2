"""Generated fixture only. Requires exclusive custody and a trusted, stable temp parent.

Portable pathname checks cannot exclude concurrent swaps or inode reuse.
An error during removal can leave a partial tree. Never retry blindly.
"""

import os
from pathlib import Path
import re
import stat
import tempfile


def _require(condition):
    if not condition:
        raise ValueError("Generated package tree refused")


def layout(root, initial, archives):
    _require(type(archives) is dict and len(archives) == 35)
    children = {".": set()}
    folded = set()
    for key in archives:
        _require(type(key) is str and len(key) <= 765)
        package, version, name = key.split("/")
        for part in (package, version, name):
            _require(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,254}", part))
            _require(not part.endswith("."))
            _require(not re.fullmatch(r"con|prn|aux|nul|com[0-9]|lpt[0-9]",
                                      part.split(".")[0], re.IGNORECASE))
        _require(name == f"{package}.{version}.nupkg")
        _require(package.lower() not in folded)
        folded.add(package.lower())
        children["."].add(package)
        folder = f"{package}/{version}"
        children[package] = {version}
        children[folder] = {name}
    _require(len(children) == 71)
    _require(all(type(data) is bytes and data for data in archives.values()))
    _require(sum(map(len, archives.values())) <= 16 * 1024 * 1024)
    _require(type(root) is type(Path()) and root.is_absolute() and ".." not in root.parts)
    _require(re.fullmatch(r"fleetory-package-model-[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}", root.name))
    _require(type(initial) is os.stat_result)
    _require(str(root.parent) == str(Path(tempfile.gettempdir()).resolve(strict=True)))
    return children


def _identity(info, directory):
    _require(not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    _require(stat.S_ISDIR(info.st_mode) if directory else
             stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    _require(info.st_dev >= 0 and info.st_ino > 0)
    return [info.st_dev, info.st_ino]


def _check(root, key, identities, children, archives):
    # Verify every ancestor before accessing the next component.
    path = root
    relative = "."
    for part in Path(key).parts:
        _require(_identity(path.lstat(), True) == identities[relative])
        path /= part
        relative = part if relative == "." else f"{relative}/{part}"
    directory = key in children
    info = path.lstat()
    pair = _identity(info, directory)
    _require(pair == identities.setdefault(key, pair))
    if directory:
        remaining = children[key].copy()
        with os.scandir(path) as entries:
            for entry in entries:
                _require(entry.name in remaining)
                remaining.remove(entry.name)
        _require(not remaining)
    else:
        data = archives[key]
        _require(info.st_size == len(data))
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            _require(_identity(os.fstat(fd), False) == pair)
            _require(os.read(fd, len(data) + 1) == data)
            _require(_identity(os.fstat(fd), False) == pair)
        finally:
            os.close(fd)
    _require(_identity(path.lstat(), directory) == pair)
    return path


def snapshot(root: Path, initial: os.stat_result, archives: dict[str, bytes]) -> dict[str, list[int]]:
    children = layout(root, initial, archives)
    identities = {".": _identity(initial, True)}
    for key in (*children, *archives):
        _check(root, key, identities, children, archives)
    _require(len({tuple(pair) for pair in identities.values()}) == 106)
    return identities


def _match(observed, expected):
    _require(type(observed) is dict and all(type(k) is str for k in observed))
    _require(all(type(pair) is list and len(pair) == 2 and
                 all(type(n) is int for n in pair) for pair in observed.values()))
    _require(observed == expected)


def accept(root, initial, archives, reply):
    """The creator reports only file IDs and the root. Inspect directories independently."""
    observed = snapshot(root, initial, archives)
    _match(reply, {key: observed[key] for key in (".", *archives)})
    return observed


def erase(root: Path, initial: os.stat_result, archives: dict[str, bytes],
          accepted: dict[str, list[int]]) -> None:
    current = snapshot(root, initial, archives)
    _match(accepted, current)
    children = layout(root, initial, archives)
    for key in (*reversed(archives), *reversed(children)):
        parent, _, name = key.rpartition("/")
        if key != ".":
            _check(root, parent or ".", current, children, archives)
        path = _check(root, key, current, children, archives)
        if key in children:
            _require(not children[key])
            path.rmdir()
        else:
            path.unlink()
        if key != ".":
            children[parent or "."].remove(name)

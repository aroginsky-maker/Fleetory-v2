"""Bounded capture of generated package fixtures under the process temp directory."""

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import re
import tempfile

from audit_control_identity import DirectoryLease
import recovery_files as files
from public_build import intake
from . import inventory


def _require(condition):
    if not condition:
        raise ValueError('Generated package hold refused')


def _time(started_ns):
    _require(inventory._within_budget(started_ns))


def _absolute(raw):
    _require(type(raw) is str and 0 < len(raw) <= 4096 and '\x00' not in raw)
    path = Path(raw)
    _require(path.is_absolute() and str(path) == raw and '..' not in path.parts)
    if os.name == 'nt':
        _require(re.fullmatch(r'[A-Za-z]:', path.drive))
        _require(all(not part.endswith((' ', '.')) and ':' not in part for part in path.parts[1:]))
    return path


def _root(root):
    _require(type(root) in (str, type(Path())))
    path = _absolute(os.fspath(root))
    _require(re.fullmatch(r'fleetory-package-model-[0-9a-f]{32}', path.name))
    temp = _absolute(tempfile.gettempdir())
    if os.name == 'nt' and str(path.parent) != str(temp):
        # The process temp directory may itself use a Windows short name.
        temp = files.windows_long_root(temp)
    _require(path.parent == temp)
    return path


def _check_directory(entry):
    directory, _, state = entry
    directory.check()
    _require(files.file_state(directory.path.lstat()) == state)


def _exact_children(entry):
    # Enumerate only the held model tree, never the host temp directory.
    directory, names, _ = entry
    _check_directory(entry)
    expected = set(names)
    with os.scandir(directory.path) as entries:
        for item in entries:
            _require(item.name in expected)
            expected.remove(item.name)
    _require(not expected)
    _check_directory(entry)


def _lease(stack, leases, path, names, identity=None):
    files.ordinary_directory(path)
    state = files.file_state(path.lstat())
    _require(identity is None or state[:2] == identity)
    directory = stack.enter_context(DirectoryLease(path))
    leases[directory.path] = (directory, names, state)
    _require(directory.path.name == path.name)
    _exact_children(leases[directory.path])
    return directory


def _state(info):
    _require(files.regular_single_file(info))
    return files.file_state(info)


def _check_file(entry):
    path, fd, held, named = entry
    _require(not os.get_inheritable(fd))
    _require(_state(os.fstat(fd)) == held and _state(path.lstat()) == named)


def _check(leases, handles, started_ns):
    for entry in leases.values():
        _time(started_ns)
        _exact_children(entry)
    for entry in handles:
        _time(started_ns)
        _check_file(entry)
    _time(started_ns)


def _check_parents(leases, path):
    version = path.parent
    for directory in (version.parent.parent, version.parent, version):
        _check_directory(leases[directory])


def _capture(stack, root, pin, leases, handles, identity):
    relative = pin['path']
    path = root.path / relative
    _check_parents(leases, path)
    named = _state(path.lstat())
    _require(named[:2] == identity and named[2] == pin['bytes'])
    fd = files.relative_open(root.path, root.fd, relative)
    stack.callback(os.close, fd)
    os.set_inheritable(fd, False)
    held = _state(os.fstat(fd))
    # Windows can expose different ctime values for a descriptor and a path.
    _require(held[:4] == named[:4])
    handles.append((path, fd, held, named))
    _check_parents(leases, path)
    _check_file(handles[-1])
    data = os.read(fd, pin['bytes'] + 1)
    _check_parents(leases, path)
    _check_file(handles[-1])
    _require(len(data) == pin['bytes'] and inventory.digest(data) == pin['sha256'])
    return data


def _leases(stack, leases, path, pins, started_ns, creator):
    parts = [files.relative_parts(pin['path']) for pin in pins.values()]
    root = _lease(stack, leases, path, {package for package, _, _ in parts}, creator['.'])
    for package, version, name in parts:
        _time(started_ns)
        _check_directory(leases[root.path])
        package_dir = _lease(stack, leases, root.path / package, {version})
        _check_directory(leases[root.path])
        _check_directory(leases[package_dir.path])
        _lease(stack, leases, package_dir.path / version, {name})
    _require(len({lease.identity for lease, _, _ in leases.values()}) == len(leases))
    return root


def _identities(created, pins):
    # Supplied by the trusted fixture creator at exclusive creation, never from a ZIP or receipt.
    _require(type(created) is dict and len(created) == inventory._COUNT + 1)
    _require(all(type(key) is str for key in created))
    _require(created.keys() == {'.'} | {p['path'] for p in pins.values()})
    result = {}
    for key, pair in created.items():
        _require(type(pair) is list and len(pair) == 2)
        _require(all(type(item) is int and 0 <= item < 2**128 for item in pair) and pair[1] > 0)
        result[key] = tuple(pair)
    _require(len(set(result.values())) == len(created))
    return result


@contextmanager
def hold(root, packages, started_ns, *, created):
    """Read once per generated file. Keep every directory and file held through review."""
    _time(started_ns)
    path = _root(root)
    pins = intake._package_pins(packages)
    _require(len(pins) == len({pin['sha256'] for pin in pins.values()}) == inventory._COUNT)
    _require(sum(pin['bytes'] for pin in pins.values()) <= intake.policy.MAX_CONTEXT)
    creator = _identities(created, pins)
    leases, handles, data = {}, [], {}
    with ExitStack() as stack:
        model = _leases(stack, leases, path, pins, started_ns, creator)
        for pin in pins.values():
            _time(started_ns)
            relative = pin['path']
            data[relative] = _capture(stack, model, pin, leases, handles, creator[relative])
        _check(leases, handles, started_ns)
        snapshot = data.copy()
        try:
            yield data
            _require(all(type(key) is str for key in data) and data.keys() == snapshot.keys())
            _require(all(data[key] is value for key, value in snapshot.items()))
        finally:
            _check(leases, handles, started_ns)
    _time(started_ns)


def review_generated(root, created, started_ns, expected, readiness, window, observations):
    """A positive result cannot leave the worker until all file checks and closes succeed."""
    stage = 'deadline'
    try:
        _time(started_ns)
        stage = 'records'
        selected = inventory._records(expected, readiness, window)
        stage = 'files'
        with hold(root, selected, started_ns, created=created) as packages:
            result = inventory._evaluate(expected, selected, packages, observations, started_ns)
        return result
    except Exception:
        return dict(error=stage, processed=0)

"""Trusted public-input capture; no native entry point or data grant."""
from contextlib import ExitStack
from dataclasses import dataclass
import datetime as dt
import json
import os
from pathlib import Path
import re
import threading
import time
import weakref

from . import context as policy
from historical import retained_code_lease as code

files, control = code.files, code.control
_LIVE = weakref.WeakKeyDictionary()
LIFETIME = 420
SDK_START_MARGIN = 305
CI_SDK_PATH = 'eng/global.ci.json'
_SDK = {'version': '10.0.405', 'rollForward': 'disable'}
SDK_BYTES = (json.dumps({'sdk': _SDK}, separators=(',', ':')) + '\n').encode()
_CI_BYTES = (json.dumps({'sdk': dict(_SDK, allowPrerelease=False)}, indent=2) + '\n').encode()
_CRYPTO_PACKAGE = 'microsoft.bcl.cryptography/10.0.16'


@dataclass(frozen=True)
class TestedCheckout:
    revision: str
    tree: str
    snapshot_sha256: str


def require(value):
    if not value:
        raise ValueError('Public input capture refused')


def _pin(value, maximum, fields):
    require(type(value) is dict and value.keys() == fields)
    require(type(value['bytes']) is int and 0 < value['bytes'] <= maximum)
    require(type(value['sha256']) is str and re.fullmatch('[a-f0-9]{64}', value['sha256']))
    return {'bytes':value['bytes'], 'sha256':value['sha256']}


def _source_pins(sources):
    require(type(sources) is dict and 0 < len(sources) <= 768)
    require(set(policy.ROOTS).issubset(sources) and policy.PROJECT in sources and CI_SDK_PATH in sources)
    sp = {code._name(name): _pin(value, 1048576, {'bytes', 'sha256'}) for name, value in sources.items()}
    require(len({n.casefold() for n in sp}) == len(sp))
    require(sum(p['bytes'] for p in sp.values()) <= 8388608)
    require(sp['global.json'] == {'bytes': len(SDK_BYTES), 'sha256': policy.digest(SDK_BYTES)})
    # The checked-out SDK file may have Git's LF or Windows CRLF ending.
    require(any(sp[CI_SDK_PATH] == {'bytes': len(data), 'sha256': policy.digest(data)}
                for data in (_CI_BYTES, _CI_BYTES.replace(b'\n', b'\r\n'))))
    return sp


def _package_pins(packages):
    require(type(packages) is dict and 0 < len(packages) <= 64)
    pins, versions = {}, {}
    for name, value in packages.items():
        require(type(name) is str and re.fullmatch(r'[a-z0-9][a-z0-9_.+-]{0,180}\.nupkg', name))
        pin = _pin(value, policy.MAX_CONTEXT, {'path', 'bytes', 'sha256'})
        parts = files.relative_parts(value['path'])
        require(len(parts) == 3 and parts[-1] == name and name == parts[0]+'.'+parts[1]+'.nupkg')
        require(parts[0] not in versions)
        versions[parts[0]] = parts[1]
        pins[name] = dict(pin, path=value['path'])
    package, version = _CRYPTO_PACKAGE.split('/')
    require(versions.get(package) == version)
    return pins


def _plans(sources, packages, crls):
    sp, pp = _source_pins(sources), _package_pins(packages)
    policy.check_ustar_names(sp, pp)
    require(type(crls) is dict and 0 < len(crls) <= 32)
    now = dt.datetime.now(dt.timezone.utc)
    cp = {}
    for name, value in crls.items():
        require(type(name) is str and re.fullmatch(r'[a-f0-9]{8}\.[a-f0-9]{8}\.crl', name))
        pin = _pin(value, 4194304, {'bytes','sha256','thisUpdate','nextUpdate'})
        for key in ('thisUpdate','nextUpdate'):
            instant = value[key]
            require(type(instant) is dt.datetime and instant.utcoffset() is not None)
            pin[key] = instant.astimezone(dt.timezone.utc)
        require(pin['thisUpdate'] <= now and now+dt.timedelta(seconds=LIFETIME) < pin['nextUpdate'])
        cp[name] = pin
    total = sum(p['bytes'] for group in (sp,pp,cp) for p in group.values())
    require(total <= policy.MAX_CONTEXT-1048576-len(policy.DOCKERFILE)-len(policy.SCRIPT)-len(policy.trust.render()))
    return sp, pp, cp


def _snapshot(revision, pins):
    # Match Get-HistoricalAuditCodeSnapshot's ordinal ASCII paths and LF framing.
    rows = ['fleetory.historical.native-controller-code.v2', revision]
    for name, pin in sorted(pins.items()):
        rows.extend((name, str(pin['bytes']), pin['sha256']))
    return policy.digest(('\n'.join(rows) + '\n').encode('ascii'))


def _selection(checkout, sp, pp, cp):
    require(type(checkout) is TestedCheckout)
    for value in (checkout.revision, checkout.tree):
        require(type(value) is str and re.fullmatch('[a-f0-9]{40}', value))
    tested = dict(sp)
    tested['global.json'] = sp[CI_SDK_PATH]
    digest = _snapshot(checkout.revision, tested)
    require(type(checkout.snapshot_sha256) is str and digest == checkout.snapshot_sha256)
    source = dict(revision=checkout.revision, tree=checkout.tree, checkoutSnapshotSha256=digest,
                  offlineSnapshotSha256=_snapshot(checkout.revision, sp))
    windows = {name: dict(pin, thisUpdate=pin['thisUpdate'].isoformat(), nextUpdate=pin['nextUpdate'].isoformat())
               for name, pin in cp.items()}
    body = dict(schema='fleetory.public-input-selection.v1', source=source, project=policy.PROJECT,
                sdkImage=policy.SDK, dockerfile=policy.digest(policy.DOCKERFILE), script=policy.digest(policy.SCRIPT),
                trust=policy.digest(policy.trust.render()), packages=pp, crls=windows)
    return dict(source, selectionSha256=policy.digest(code.prep.canonical(body)))


def describe_selection(checkout, sources, packages, crls):
    """Measure for separate review. The result grants no authority to read or execute."""
    return _selection(checkout, *_plans(sources, packages, crls))


def _check_time(started_ns, margin_seconds=0):
    elapsed_ns = time.monotonic_ns()-started_ns
    require(0 <= elapsed_ns and elapsed_ns+margin_seconds*1_000_000_000 < LIFETIME*1_000_000_000)


class CapturedPublicInputs:
    __slots__ = ('__weakref__',)

    def _state(self):
        require(type(self) is CapturedPublicInputs and self in _LIVE)
        state = _LIVE[self]
        require(state['pid'] == os.getpid() and state['thread'] == threading.get_ident())
        _check_time(state['startedNs'])
        return state

    def take(self):
        state = self._state()
        require(not state['taken'])
        state['taken'] = True
        return state['archive']

    def check_before_sdk(self):
        state = self._state()
        require(state['taken'] and not state['sdkAttempted'])
        state['sdkAttempted'] = True
        _check_time(state['startedNs'],SDK_START_MARGIN)
        now = dt.datetime.now(dt.timezone.utc)
        require(all(p['thisUpdate'] <= now and now+dt.timedelta(seconds=SDK_START_MARGIN) < p['nextUpdate'] for p in state['crls'].values()))
        state['sdkAdmitted'] = True

    def report(self):
        state = self._state()
        return dict(state['selection'], contextSha256=policy.digest(state['archive']), contextBytes=len(state['archive']),
            taken=state['taken'],sdkAttempted=state['sdkAttempted'],sdkAdmitted=state['sdkAdmitted'],originalLifetimeSeconds=LIFETIME,
            nativeExecutionAuthorized=False,signatureVerificationPerformed=False,originalInputsRead=False,phase7Complete=False)


class _Dependency(code._HeldCode):
    """Keep package/CRL opens anchored to the original root, including nested paths."""
    def __init__(self, root, parent, reference):
        self.root = root
        super().__init__(parent, reference)

    def _open(self):
        return files.relative_open(self.root.path, self.root.fd, self.reference.path)


class _CaptureFiles:
    def __init__(self, stack, roots, started_ns):
        self.stack = stack
        self.started_ns = started_ns
        self.handles = []
        self.parents = {}
        self.roots = [self._directory(root) for root in roots]
        require(len({root.identity for root in self.roots}) == 3)

    def _directory(self, path):
        if path not in self.parents:
            self.parents[path] = self.stack.enter_context(control.DirectoryLease(path))
        return self.parents[path]

    def read(self, index, pins):
        root = self.roots[index]
        data = {}
        for name, pin in pins.items():
            _check_time(self.started_ns)
            if name == 'global.json':
                data[name] = SDK_BYTES
                continue
            relative = pin.get('path', name)
            parent = self._directory((root.path / relative).parent)
            reference = code.CodeReference(relative, pin['bytes'], pin['sha256'])
            handle = (code._HeldCode(parent, reference) if index == 0 else
                      _Dependency(root, parent, reference))
            self.stack.callback(handle.close)
            self.handles.append(handle)
            os.lseek(handle.fd, 0, os.SEEK_SET)
            with os.fdopen(os.dup(handle.fd), 'rb') as stream:
                raw = stream.read(pin['bytes'] + 1)
            require(len(raw) == pin['bytes'] and policy.digest(raw) == pin['sha256'])
            data[name] = raw
        return data

    def check(self):
        for handle in self.handles:
            _check_time(self.started_ns)
            handle.check()
        for parent in self.parents.values():
            parent.check()


def capture(trusted_roots, expected_sources, expected_packages, expected_crls, *, checkout, expected_selection_sha256):
    started_ns = time.monotonic_ns()
    sp, pp, cp = _plans(expected_sources, expected_packages, expected_crls)
    selection = _selection(checkout, sp, pp, cp)
    require(type(expected_selection_sha256) is str and selection['selectionSha256'] == expected_selection_sha256)
    require(type(trusted_roots) is tuple and len(trusted_roots) == 3)
    roots = tuple(Path(p).absolute() for p in trusted_roots)
    require(len(set(roots)) == 3)
    _check_time(started_ns)
    with ExitStack() as stack:
        held = _CaptureFiles(stack, roots, started_ns)
        source, packages, crls = (held.read(i, pins) for i, pins in enumerate((sp, pp, cp)))
        hashes = {name: {'bytes': pin['bytes'], 'sha256': pin['sha256']} for name, pin in pp.items()}
        archive = policy.prepare(source, sp, packages, hashes, crls, cp, dt.datetime.now(dt.timezone.utc))
        held.check()
    _check_time(started_ns)
    value = CapturedPublicInputs()
    _LIVE[value] = dict(pid=os.getpid(), thread=threading.get_ident(), startedNs=started_ns, archive=archive,
                        taken=False, sdkAttempted=False, sdkAdmitted=False, crls=cp, selection=selection)
    return value

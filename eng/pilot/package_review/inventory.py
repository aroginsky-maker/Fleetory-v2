"""Offline review of generated package and certificate shapes. No file or CMS reader."""
from dataclasses import dataclass
import datetime as dt
import json
import re
import time

from fresh_server_pair import digest, hex_value, keys, strict_json
from public_build import context, intake, trust
from . import envelope

_COUNT = 35
_RECORD_LIMIT = 1 << 20
_LIFETIME_NS = 300 * 1_000_000_000
_ZEROES = memoryview(bytes(1 << 20))
_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


@dataclass(frozen=True)
class Pins:
    """Independent review inputs. Hosts only constrain text that may appear in output."""
    revision: str
    tree: str
    readiness_sha256: str
    window_sha256: str
    crl_hosts: tuple[str, ...]


def _require(condition):
    if not condition:
        raise ValueError('Package review refused')


def _check_hosts(hosts):
    _require(type(hosts) is tuple and 0 < len(hosts) <= 32 and len(set(hosts)) == len(hosts))
    for host in hosts:
        _require(type(host) is str and len(host) <= 253)
        labels = host.split('.')
        _require(len(labels) >= 2 and all(_LABEL.fullmatch(label) for label in labels))
        _require(labels[-1] in ('com', 'org', 'net'))


def _records(expected, readiness, window):
    _require(type(expected) is Pins)
    for value in (expected.revision, expected.tree):
        _require(type(value) is str and re.fullmatch('[a-f0-9]{40}', value))
    _check_hosts(expected.crl_hosts)
    for data, pin in ((readiness, expected.readiness_sha256), (window, expected.window_sha256)):
        _require(type(data) is bytes and 0 < len(data) <= _RECORD_LIMIT and digest(data) == hex_value(pin))
    ready = strict_json(readiness, _RECORD_LIMIT)
    limits = strict_json(window, _RECORD_LIMIT)
    _require(ready['schema'] == 'fleetory.local-public-sdk-readiness.v1' and ready['sdk'] == '10.0.405')
    _require(ready['tree'] == expected.tree and ready['revision'] == limits['revision'] == expected.revision)
    _require(ready['subsetOnly'] is True and ready['executionAuthorized'] is False)
    _require(ready['verifiedPackageSignatures'] is False and ready['phase7Complete'] is False)
    # The saved path is provenance only. It is never a source for a file open.
    keys(limits['sourceReview'], 'path sha256')
    _require(limits['sourceReview']['sha256'] == expected.readiness_sha256)
    _require(limits['oldContextEligible'] is False and limits['phase7Complete'] is False)
    _require(type(limits['crlFilesOpened']) is int and limits['crlFilesOpened'] == 0)
    packages = intake._package_pins(ready['packages'])
    _require(len(packages) == _COUNT and len({p['sha256'] for p in packages.values()}) == _COUNT)
    _require(digest(json.dumps(packages, sort_keys=True).encode()) == ready['sha256PackageInventory'])
    total = ready['totalArchiveBytes']
    _require(type(total) is int and total == sum(p['bytes'] for p in packages.values()) <= context.MAX_CONTEXT)
    return packages


def _capture(packages, archives):
    _require(type(archives) is dict and len(archives) == _COUNT)
    frozen = archives.copy()
    _require(all(type(path) is str for path in frozen))
    _require(frozen.keys() == {p['path'] for p in packages.values()})
    selected = {}
    for name, pin in packages.items():
        data = frozen[pin['path']]
        _require(type(data) is bytes and len(data) == pin['bytes'] and digest(data) == pin['sha256'])
        selected[name] = data
    return selected


def _instant(value):
    _require(type(value) is str and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', value))
    return dt.datetime.fromisoformat(value[:-1] + '+00:00')


def _crl(url, hosts):
    _require(type(url) is str and len(url) <= 512)
    scheme, separator, location = url.partition('://')
    host, slash, path = location.partition('/')
    _require(separator and slash and scheme in ('http', 'https') and host in hosts)
    segments = path.split('/')
    _require(1 <= len(segments) <= 16 and path.endswith('.crl'))
    for part in segments:
        _require(re.fullmatch(r'[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,126}', part) and not part.endswith('.'))
    return url


def _certificate(item, hosts):
    keys(item, 'role sha256 notBefore notAfter crl')
    role = item['role']
    _require(role in ('repository', 'author', 'timestamp', 'issuer'))
    fingerprint = hex_value(item['sha256'], upper=True)
    _require(_instant(item['notBefore']) < _instant(item['notAfter']))
    addresses = item['crl']
    _require(type(addresses) is list and len(addresses) <= 8)
    urls = sorted(_crl(value, hosts) for value in addresses)
    _require(len(set(urls)) == len(urls))
    return dict(role=role, sha256=fingerprint, notBefore=item['notBefore'], notAfter=item['notAfter'],
                crl=urls, repositoryCandidate=role == 'repository' and fingerprint in trust.FINGERPRINTS)


def _metadata(observation, block_hash, hosts):
    keys(observation, 'blockSha256 certificates')
    _require(observation['blockSha256'] == block_hash)
    items = observation['certificates']
    _require(type(items) is list and 2 <= len(items) <= 16)
    rows = [_certificate(item, hosts) for item in items]
    _require(len({row['sha256'] for row in rows}) == len(rows))
    roles = [row['role'] for row in rows]
    _require(roles.count('repository') == 1 and roles.count('author') <= 1 and 'timestamp' in roles)
    return sorted(rows, key=lambda row: (row['role'], row['sha256']))


def _block_hash(data, budget):
    block = envelope.extract_signature(data, budget=budget)
    try:
        return digest(block)
    finally:
        block[:] = _ZEROES[:len(block)]


def _within_budget(started):
    return type(started) is int and started >= 0 and 0 <= time.monotonic_ns() - started < _LIFETIME_NS


def _evaluate(expected, packages, archives, observations, started):
    """Continue under the original timestamp after record and optional file checks."""
    output = {}
    stage = 'deadline'
    try:
        _require(_within_budget(started))
        stage = 'archives'
        captured = _capture(packages, archives)
        stage = 'metadata'
        candidates = strict_json(observations, _RECORD_LIMIT)
        _require(type(candidates) is dict and candidates.keys() == packages.keys())
        budget = envelope.ExpansionBudget()
        seen_blocks = set()
        fingerprints = {}
        for name in sorted(packages):
            stage = 'deadline'
            _require(_within_budget(started))
            stage = 'envelope'
            block_hash = _block_hash(captured[name], budget)
            stage = 'metadata'
            _require(block_hash not in seen_blocks)
            seen_blocks.add(block_hash)
            rows = _metadata(candidates[name], block_hash, expected.crl_hosts)
            for row in rows:
                _require(fingerprints.setdefault(row['sha256'], row) == row)
            stage = 'deadline'
            _require(_within_budget(started))
            output[name] = dict(sha256=packages[name]['sha256'], blockSha256=block_hash, certificates=rows)
        _require(_within_budget(started))
        return dict(packages=output, generatedOnly=True, verifiedPackageSignatures=False,
                    revocationChecked=False, executionAuthorized=False)
    except Exception:
        return dict(error=stage, processed=len(output))


def review(expected, readiness, window, archives, observations):
    """Join synthetic observations by exact block hash. Never grant trust or emit partial results."""
    stage = 'deadline'
    try:
        started = time.monotonic_ns()
        stage = 'records'
        packages = _records(expected, readiness, window)
    except Exception:
        return dict(error=stage, processed=0)
    return _evaluate(expected, packages, archives, observations, started)

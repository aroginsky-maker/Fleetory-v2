"""In-memory code loader. The trusted launcher fixes the entry and code digest."""
import sys
import os
import hashlib
import json
import base64
import re
import types
import importlib.abc
import importlib.util
import threading

MAX_FRAME = 12 * 1024 * 1024
SOURCE_MODULES = frozenset((
    'public_build.peer', 'public_build.context', 'public_build.trust', 'public_build.intake',
    'historical.retained_code_lease', 'audit_native_preparation', 'audit_control_identity',
    'audit_archive', 'audit_process_fence', 'audit_observation', 'fresh_server_pair',
    'historical_audit_observation', 'historical_audit_restore', 'recovery_files',
))


def require(value):
    if not value:
        raise ValueError('Publication code frame refused')


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def read_exact(length):
    require(type(length) is int and 0 < length <= MAX_FRAME)
    result = bytearray()
    while len(result) < length:
        part = os.read(0, min(65536, length - len(result)))
        require(part)
        result.extend(part)
    return bytes(result)


def _decode_modules(raw, expected, schema):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_FRAME)
    require(type(expected) is str and re.fullmatch('[a-f0-9]{64}', expected))
    require(hashlib.sha256(raw).hexdigest() == expected)
    value = json.loads(raw, object_pairs_hook=unique)
    require(type(value) is dict and set(value) == {'schema', 'modules'})
    require(value['schema'] == schema)
    entries = value['modules']
    require(type(entries) is dict and 0 < len(entries) <= 448)
    result, total = {}, 0
    for name, entry in entries.items():
        require(type(name) is str and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*', name))
        require(type(entry) is dict and set(entry) == {'source', 'sha256'})
        source = base64.b64decode(entry['source'], validate=True)
        require(0 < len(source) <= 1048576)
        require(hashlib.sha256(source).hexdigest() == entry['sha256'])
        total += len(source)
        require(total <= 8388608)
        result[name] = source
    return types.MappingProxyType(result)


def admitted_modules(raw, expected):
    modules = _decode_modules(raw, expected, 'fleetory.publication-code-frame.v1')
    require('public_build.publication_peer' in modules)
    return modules


def source_modules(raw, expected):
    modules = _decode_modules(raw, expected, 'fleetory.source-code-frame.v1')
    require(modules.keys() == SOURCE_MODULES)
    return modules


class MemorySource(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, modules):
        self.modules = modules
        self.packages = frozenset(name.rsplit('.', 1)[0] for name in modules if '.' in name)
        # Standard runtime modules were loaded before this boundary. Project sources
        # may not replace an already imported runtime module or its namespace.
        require(not (set(modules) | set(self.packages)) & set(sys.modules))

    def find_spec(self, fullname, path=None, target=None):
        if fullname in self.modules or fullname in self.packages:
            return importlib.util.spec_from_loader(fullname, self, is_package=fullname in self.packages)
        return None

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        name = module.__spec__.name
        if name in self.packages:
            module.__path__ = []
        if name in self.modules:
            origin = '<fleetory-reviewed-source>/' + name.replace('.', '/') + '.py'
            module.__file__ = origin
            module.__cached__ = None
            exec(compile(self.modules[name], origin, 'exec', dont_inherit=True), module.__dict__)


def _install(expected, admit, lifetime):
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
    # Independent upper bound, including a stalled code frame and loader startup.
    def expire():
        threading.Event().wait(lifetime)
        os._exit(37)
    threading.Thread(target=expire, daemon=True).start()
    length = int.from_bytes(read_exact(4), 'big')
    loader = MemorySource(admit(read_exact(length), expected))
    sys.meta_path.insert(0, loader)
    return loader


def main():
    require(len(sys.argv) == 4)
    expected, root, nonce = sys.argv[1:]
    _install(expected, admitted_modules, 60)
    # The entry and import namespace are fixed; neither wire input nor argv selects code.
    from public_build.publication_peer import serve
    serve(root, nonce)


def _capture(root, selection):
    import datetime as dt
    from pathlib import Path
    from public_build import intake

    directory = Path(root)
    require(directory.is_absolute() and directory.name.startswith('fleetory-public-intake-model-'))
    require(directory.resolve(strict=True) == directory)
    size = int.from_bytes(read_exact(4), 'big')
    require(0 < size <= 262144)
    plan = intake.code.packet.strict_json(read_exact(size), 262144)
    intake.code.packet.keys(plan, 'checkout sources packages crls')
    for pin in plan['crls'].values():
        for key in ('thisUpdate', 'nextUpdate'):
            pin[key] = dt.datetime.fromisoformat(pin[key])
    roots = tuple(directory / name for name in ('source', 'packages', 'crls'))
    return intake.capture(roots, plan['sources'], plan['packages'], plan['crls'],
                          checkout=intake.TestedCheckout(**plan['checkout']),
                          expected_selection_sha256=selection)


def _source():
    require(len(sys.argv) == 5 and sys.argv[0] == '-c')
    expected, selection, root, nonce = sys.argv[1:]
    require(re.fullmatch('[a-f0-9]{32}', nonce) and re.fullmatch('[a-f0-9]{64}', selection))
    argv = sys.orig_argv[1:]
    require(argv[:4] == ['-I', '-S', '-B', '-c'] and argv[5:] == sys.argv[1:])
    loader = _install(expected, source_modules, 420)
    from public_build.peer import serve_capture
    require(all(getattr(sys.modules.get(name), '__loader__', None) is loader for name in SOURCE_MODULES))
    # Bind readiness to the actual interpreter arguments, including the fixed
    # script, both pins and the fresh challenge. The descriptor is still withheld.
    proof = hashlib.sha256(b'\0'.join(word.encode('utf-8') for word in argv)).digest()
    require(os.write(1, b'FLTSRC01' + proof) == 40)
    serve_capture(_capture(root, selection), 0, 1)


def source_main():
    try:
        _source()
    except Exception:
        os.write(2, b'Public source launch refused.\n')
        sys.exit(37)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        sys.stderr.write('Publication code frame refused; no contents logged.\n')
        sys.exit(37)

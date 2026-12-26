"""Fixed retained entry points using filesystem source, never filesystem pyc."""
import sys
import _frozen_importlib_external as external


def _source_code(loader, fullname):
    path = loader.get_filename(fullname)
    return loader.source_to_code(loader.get_data(path), path)


def _refuse_sourceless(_loader, _fullname):
    raise ImportError('Sourceless Python code refused')


def main():
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise ValueError('Required interpreter isolation absent')
    targets = {'peer': 'historical/retained_service_peer.py',
               'catalog': 'historical/retained_code_catalog.py',
               'inventory': 'pg_inventory_v2.py',
               'observation': 'audit_observation.py',
               'historical-observation': 'historical_audit_observation.py'}
    if len(sys.argv) < 2 or sys.argv[1] not in targets:
        raise ValueError('Unknown fixed source entry')
    _execute(targets[sys.argv[1]], sys.argv[2:])


def direct(pins, mode, args):
    """One isolated CLI process. The trusted parent checks this bootstrap before exec."""
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise ValueError('Required interpreter isolation absent')
    if not isinstance(args, list):
        raise ValueError('Invalid arguments')
    bootstrap = 'historical/retained_source_bootstrap.py'
    files = {bootstrap, 'fresh_server_pair.py'}
    if mode == 'inventory':
        if not (len(args) == 3 and args[0] in ('sql', 'readback')
                and args[1] == '--database' and args[2] in ('fleetory', 'fleetory_signer')):
            raise ValueError('Invalid inventory operation')
        target = 'pg_inventory_v2.py'
        files.update(('audit_archive.py', 'identity_backup.py', 'retained_pair_review.py',
                      'recovery_composition.py', 'recovery_files.py'))
    elif mode == 'historical-observation' and args in (['build'], ['observe']):
        target = 'historical_audit_observation.py'
        files.add('audit_observation.py')
    elif mode == 'observation' and not args:
        target = 'audit_observation.py'
    else:
        raise ValueError('Invalid direct operation')
    files.add(target)
    if not isinstance(pins, dict) or pins.keys() != files or not all(
            isinstance(pin, str) and len(pin) == 64 and all(c in '0123456789abcdef' for c in pin)
            for pin in pins.values()):
        raise ValueError('Invalid source pins')

    _execute(target, args, pins=pins)


def _project_loader(pilot, relative, pins):
    """Load each project file from the exact buffer checked before target execution."""
    import hashlib
    from importlib.util import spec_from_loader
    from pathlib import Path

    if Path(__file__) != pilot / 'historical/retained_source_bootstrap.py' or any(
            Path(path).resolve().is_relative_to(pilot) for path in sys.path):
        raise ImportError('Unexpected project path')
    modules = {path[:-3]: path for path in pins if '/' not in path}
    if modules.keys() & sys.modules.keys():
        raise ImportError('Project module already loaded')
    sources = {}
    for path in modules.values():
        with (pilot / path).open('rb') as stream:
            raw = stream.read(1048577)
        if not 0 < len(raw) <= 1048576 or hashlib.sha256(raw).hexdigest() != pins[path]:
            raise ImportError('Direct source mismatch')
        sources[path] = raw

    class ProjectLoader(external.SourceFileLoader):
        def get_code(self, fullname):
            path = relative if fullname == '__main__' else modules[fullname]
            return self.source_to_code(sources[path], str(pilot / path))

    class ProjectFinder:
        @staticmethod
        def find_spec(fullname, path=None, target=None):
            if fullname in modules:
                loader = ProjectLoader(fullname, str(pilot / modules[fullname]))
                return spec_from_loader(fullname, loader)
            # Entry scripts may append their own directory. Keep that directory
            # out of ordinary filesystem lookup, including extension modules.
            paths = sys.path if path is None else path
            runtime = [p for p in paths if not Path(p).resolve().is_relative_to(pilot)]
            return external.PathFinder.find_spec(fullname, runtime, target)

    sys.meta_path[sys.meta_path.index(external.PathFinder)] = ProjectFinder
    return ProjectLoader('__main__', str(pilot / relative))


def _original_loader(pilot, target, sources):
    """Bind both original modules to the immutable buffers verified by the launcher."""
    from importlib.util import spec_from_loader

    peer, policy = sources
    name = 'historical.original_four_use'
    if name in sys.modules or 'historical' in sys.modules:
        raise ImportError('Original package already loaded')
    policy_path = pilot / 'historical/original_four_use.py'

    class OriginalLoader(external.SourceFileLoader):
        def get_code(self, fullname):
            if fullname == '__main__':
                return self.source_to_code(peer, str(target))
            if fullname == name:
                return self.source_to_code(policy, str(policy_path))
            raise ImportError('Unexpected original source')

    class PolicyFinder:
        @staticmethod
        def find_spec(fullname, path=None, target=None):
            if fullname == name:
                return spec_from_loader(name, OriginalLoader(name, str(policy_path)))
            return None

    sys.meta_path.insert(0, PolicyFinder)
    return OriginalLoader('__main__', str(target))


def _execute(relative, arguments, *, pins=None, original=None, measured=None):
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise ValueError('Required interpreter isolation absent')
    # Install before pathlib or any project import. Frozen/builtin and external
    # runtime/zip/native loaders are not authenticated by this source boundary.
    external.SourceFileLoader.get_code = _source_code
    external.SourcelessFileLoader.get_code = _refuse_sourceless
    from pathlib import Path
    pilot = Path(__file__).resolve().parent.parent
    target = pilot / relative
    sys.argv = [str(target), *arguments]
    if measured is not None:
        if (pins is not None or original is not None or
                relative not in ('historical/retained_code_catalog.py', 'historical/retained_service_peer.py') or
                type(measured) is not bytes or not 0 < len(measured) <= 1048576):
            raise ValueError('Invalid measured entry')
        loader = external.SourceFileLoader('__main__', str(target))
        loader.get_code = lambda name: loader.source_to_code(measured, str(target))
    elif original is not None:
        if pins is not None or relative != 'historical/original_four_peer.py':
            raise ValueError('Invalid original entry')
        loader = _original_loader(pilot, target, original)
        sys.path.insert(0, str(pilot))
    elif pins is None:
        sys.path.insert(0, str(pilot))
        loader = external.SourceFileLoader('__main__', str(target))
    else:
        loader = _project_loader(pilot, relative, pins)
    entry = type(sys)('__main__')
    entry.__dict__.update(__file__=str(target), __package__=None, __spec__=None, __cached__=None)
    if original is not None:
        import hashlib
        entry._loaded_policy_sha256 = hashlib.sha256(original[1]).hexdigest()
    sys.modules['__main__'] = entry
    entry.__loader__ = loader
    loader.exec_module(entry)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        sys.stderr.write('Retained source bootstrap refused; no contents logged.\n')
        sys.exit(1)

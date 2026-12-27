"""Separate fixed original-purpose entry; the legacy five CLI targets stay closed."""
import sys
import _frozen_importlib_external as external


def main(prepared=None):
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise ValueError('Required interpreter isolation absent')
    path = __file__.rsplit('/', 1)[0] if '/' in __file__ else __file__.rsplit('\\', 1)[0]
    path += '/retained_source_bootstrap.py'
    loader = external.SourceFileLoader('retained_source_bootstrap', path)
    module = type(sys)('retained_source_bootstrap')
    module.__file__ = path
    if prepared is None:
        # Direct CLI loads source before any project import or pyc lookup.
        loader.get_code = lambda fullname: loader.source_to_code(loader.get_data(path), path)
    else:
        if type(prepared) is not tuple or len(prepared) != 3 or not all(
                type(raw) is bytes and 0 < len(raw) <= 1048576 for raw in prepared):
            raise ValueError('Invalid prepared sources')
        if any(name in sys.modules for name in (
                'retained_source_bootstrap', 'historical.retained_source_bootstrap',
                'historical.original_four_peer', 'historical.original_four_use')):
            raise ImportError('Original module already loaded')
        loader.get_code = lambda fullname: loader.source_to_code(prepared[2], path)
    loader.exec_module(module)
    module._execute('historical/original_four_peer.py', sys.argv[1:],
                    original=None if prepared is None else prepared[:2])


if __name__ == '__main__':
    try:
        main()
    except Exception:
        sys.stderr.write('Original four source bootstrap refused; no contents logged.\n')
        sys.exit(1)

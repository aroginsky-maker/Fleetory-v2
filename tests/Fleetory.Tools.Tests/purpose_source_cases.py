"""Synthetic original-purpose sources for OriginalBootstrapTests."""
import ast
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def launcher_source():
    pilot = Path(__file__).resolve().parents[2] / 'eng/pilot'
    script = (pilot / 'PilotNativeProcess.ps1').read_text(encoding='utf-8-sig')
    function = script.split('function Get-PilotPurposeArguments', 1)[1]
    return function.split("$launcher=@'\n", 1)[1].split("\n'@", 1)[0]


def source_files(wrapper):
    return (wrapper, wrapper.with_name('original_four_peer.py'),
            wrapper.with_name('original_four_use.py'), wrapper.with_name('retained_source_bootstrap.py'))


def dependency_files(wrapper, launcher):
    tree = ast.parse(launcher)
    function = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == 'bind_dependencies')
    files = next(ast.literal_eval(node.value) for node in function.body
                 if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
                 and node.targets[0].id == 'files')
    if len(files) != 42 or len(set(files)) != 42:
        raise ValueError('Expected 42 distinct dependencies')
    return [wrapper.parent.parent / name for name in files]


def source_pins(wrapper, launcher):
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    return [*map(digest, source_files(wrapper)),
            ''.join(map(digest, dependency_files(wrapper, launcher)))]


def check_sources(case):
    launcher = launcher_source()
    root = case.model.root.resolve(strict=True)
    wrapper = case.wrapper.resolve(strict=True)
    paths = source_files(wrapper)
    dependencies = dependency_files(wrapper, launcher)
    pilot = wrapper.parent.parent
    marker = root / 'entered'
    unexpected = root / 'unexpected'
    trap = f'from pathlib import Path\nPath({str(unexpected)!r}).touch()\n'
    for path in (wrapper.with_name('__init__.py'), wrapper.with_name('unlisted.py'),
                 pilot / 'unlisted.py'):
        path.write_text(trap, encoding='utf-8')
    for index, path in enumerate(dependencies):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f'VALUE = {index}\n', encoding='utf-8')
    first = next(path for path in dependencies if path.parent == wrapper.parent)
    second = next(path for path in dependencies if path.parent == pilot)
    first.write_text(f"def deferred():\n    from {second.stem} import VALUE\n    return VALUE\n",
                     encoding='utf-8')
    second.write_text("VALUE = 'measured'\n", encoding='utf-8')
    originals = [path.read_bytes() for path in dependencies]
    expected_pack = ''.join(hashlib.sha256(raw).hexdigest() for raw in originals)
    prefix = f'from pathlib import Path\nPath({str(marker)!r}).touch()\n'.encode()
    peer = b"""import json, sys
from importlib import import_module
for name in ('historical.unlisted', 'unlisted'):
    try:
        import_module(name)
    except ImportError:
        pass
    else:
        raise AssertionError(name)
def deferred():
    from historical import FIRST
    return FIRST.deferred()

from historical import original_four_use
sys.stdout.buffer.write(json.dumps([sys.argv, original_four_use.VALUE,
    _loaded_policy_sha256, sys.stdin.buffer.read().hex(), deferred()]).encode())
""".replace(b"FIRST", first.stem.encode())
    wrapper_source = wrapper.read_bytes()
    sources = (prefix + wrapper_source, peer, b"VALUE='checked'\n", paths[3].read_bytes())
    prepare = ['--prepare']
    serve = ['--header-sha256', 'a' * 64, '--binding-sha256', 'b' * 64]
    frames = b'\x00\x00\x00\x03\x00\xff\x01\x00\x00\x00\x04head'
    refused = b'Original four source bootstrap refused; no contents logged.\n'

    def install(buffers):
        for path, raw in zip(paths, buffers, strict=True):
            path.write_bytes(raw)
        for path, raw in zip(dependencies, originals, strict=True):
            if not path.exists() or path.read_bytes() != raw:
                path.write_bytes(raw)
        return [hashlib.sha256(raw).hexdigest() for raw in buffers] + [expected_pack]

    def launch(pins, args, body, script=launcher):
        marker.unlink(missing_ok=True)
        return subprocess.run([sys.executable, '-I', '-S', '-B', '-c', script,
                               str(wrapper), *pins, *args], cwd=root, input=body,
                              capture_output=True, timeout=15)

    def reject(pins, operation=prepare):
        result = launch(pins, operation, b'{}')
        case.assertEqual(1, result.returncode)
        case.assertEqual(b'', result.stdout)
        case.assertEqual(refused, result.stderr.replace(b'\r\n', b'\n'))
        case.assertFalse(marker.exists())
        case.assertFalse(unexpected.exists())

    for index, path in enumerate(paths):
        for fault in ('changed', 'missing', 'empty', 'oversized', 'bad-pin', 'linked'):
            with case.subTest(source=path.name, fault=fault):
                pins = install(sources)
                if fault == 'changed':
                    path.write_bytes(sources[index] + b'\n# modified\n')
                elif fault == 'missing':
                    path.unlink()
                elif fault == 'linked':
                    alias = root / ('alias-' + path.name)
                    alias.hardlink_to(path)
                    try:
                        reject(pins)
                    finally:
                        alias.unlink()
                    continue
                elif fault == 'bad-pin':
                    pins[index] = '0' * 64
                else:
                    # Match the digest so the size check alone must reject.
                    raw = b'' if fault == 'empty' else sources[index].ljust(1048577, b' ')
                    path.write_bytes(raw)
                    pins[index] = hashlib.sha256(raw).hexdigest()
                reject(pins)

    pins = install(sources)
    dependencies[-1].unlink()
    reject(pins)
    dependencies[-1].write_bytes(originals[-1] + b'# changed')
    reject(pins)
    # Matching pins cannot authorize a set over 8 MiB. Include the four
    # entry files in the sum, even though each file fits individually.
    for path in dependencies[:8]:
        path.write_bytes(b' ' * 1048400)
    reject(source_pins(wrapper, launcher))
    pins = install(sources)
    packed = pins[-1]
    for invalid in ('', packed[:-1], packed + '0', 'A' + packed[1:], 'g' + packed[1:],
                    packed[64:128] + packed[:64] + packed[128:]):
        with case.subTest(length=len(invalid), prefix=invalid[:4]):
            reject([*pins[:-1], invalid])
    reject(pins[:-1])

    # Exercise every position through launch() in one isolated interpreter.
    # Each bad vector must raise before the wrapper runs or a finder is installed.
    batch = launcher.rsplit('\ntry:\n', 1)[0] + """
packed = sys.argv[6]
finders = tuple(sys.meta_path)
for offset in range(0, len(packed), 64):
    sys.argv[6] = packed[:offset] + '0' * 64 + packed[offset+64:]
    try:
        launch()
    except ImportError:
        if tuple(sys.meta_path) != finders:
            raise AssertionError(offset)
        continue
    raise AssertionError(offset)
"""
    result = launch(pins, prepare, b'{}', batch)
    case.assertEqual(0, result.returncode, result.stderr)
    case.assertEqual(b'', result.stdout)
    case.assertFalse(marker.exists())
    case.assertFalse(unexpected.exists())

    for name in ('historical', 'historical.unlisted', 'historical.' + first.stem,
                 first.stem, second.stem, 'historical.original_four_use', 'original_four_peer',
                 'retained_source_bootstrap'):
        with case.subTest(preloaded=name):
            preload = f'import sys\nsys.modules[{name!r}] = type(sys)({name!r})\n'
            result = launch(pins, prepare, b'{}', preload + launcher)
            case.assertEqual(1, result.returncode)
            case.assertEqual(refused, result.stderr.replace(b'\r\n', b'\n'))
            case.assertEqual(b'', result.stdout)
            case.assertFalse(marker.exists())
            case.assertFalse(unexpected.exists())

    for operation in ([], ['--prepare', 'extra'], ['--select'], serve[2:] + serve[:2],
                      serve[:2], [serve[0], 'A' * 64, *serve[2:]], [*serve[:3], 'b' * 63]):
        with case.subTest(operation=operation):
            reject(pins, operation)

    # The first executed source replaces every other file before its import.
    replacement = b"raise RuntimeError('unexpected second file read')\n"
    replaced = (*paths[1:], *dependencies)
    overwrite = ''.join(f'Path({str(path)!r}).write_bytes({replacement!r})\n'
                        for path in replaced)
    swapped = (prefix + overwrite.encode() + wrapper_source, *sources[1:])
    for args, body in ((prepare, b'{}'), (serve, frames)):
        for buffers in (sources, swapped):
            with case.subTest(mode=args[0], replaced=buffers is swapped):
                pins = install(buffers)
                result = launch(pins, args, body)
                case.assertEqual(0, result.returncode, result.stderr)
                case.assertEqual(b'', result.stderr)
                case.assertTrue(marker.exists())
                case.assertFalse(unexpected.exists())
                case.assertEqual([[str(paths[1]), *args], 'checked', pins[2], body.hex(), 'measured'],
                                 json.loads(result.stdout))
                if buffers is swapped:
                    for path in replaced:
                        case.assertEqual(replacement, path.read_bytes())

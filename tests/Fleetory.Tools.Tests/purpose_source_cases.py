"""Synthetic original-purpose sources for OriginalBootstrapTests."""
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


def check_sources(case):
    launcher = launcher_source()
    root = case.model.root.resolve(strict=True)
    wrapper = case.wrapper.resolve(strict=True)
    paths = source_files(wrapper)
    marker = root / 'entered'
    prefix = f'from pathlib import Path\nPath({str(marker)!r}).touch()\n'.encode()
    peer = b"""import json, sys
from historical import original_four_use
sys.stdout.buffer.write(json.dumps([sys.argv, original_four_use.VALUE,
    _loaded_policy_sha256, sys.stdin.buffer.read().hex()]).encode())
"""
    wrapper_source = wrapper.read_bytes()
    sources = (prefix + wrapper_source, peer, b"VALUE='checked'\n", paths[3].read_bytes())
    prepare = ['--prepare']
    serve = ['--header-sha256', 'a' * 64, '--binding-sha256', 'b' * 64]
    frames = b'\x00\x00\x00\x03\x00\xff\x01\x00\x00\x00\x04head'
    refused = b'Original four source bootstrap refused; no contents logged.\n'

    def install(buffers):
        for path, raw in zip(paths, buffers):
            path.write_bytes(raw)
        return [hashlib.sha256(raw).hexdigest() for raw in buffers]

    def launch(pins, args, body):
        marker.unlink(missing_ok=True)
        return subprocess.run([sys.executable, '-I', '-S', '-B', '-c', launcher,
                               str(wrapper), *pins, *args], cwd=root, input=body,
                              capture_output=True, timeout=15)

    def reject(pins, operation=prepare):
        result = launch(pins, operation, b'{}')
        case.assertEqual(1, result.returncode)
        case.assertEqual(b'', result.stdout)
        case.assertEqual(refused, result.stderr.replace(b'\r\n', b'\n'))
        case.assertFalse(marker.exists())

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
    for operation in ([], ['--prepare', 'extra'], ['--select'], serve[2:] + serve[:2],
                      serve[:2], [serve[0], 'A' * 64, *serve[2:]], [*serve[:3], 'b' * 63]):
        with case.subTest(operation=operation):
            reject(pins, operation)

    # The first executed source replaces every other file before its import.
    replacement = b"raise RuntimeError('unexpected second file read')\n"
    overwrite = ''.join(f'Path({str(path)!r}).write_bytes({replacement!r})\n' for path in paths[1:])
    swapped = (prefix + overwrite.encode() + wrapper_source, *sources[1:])
    for args, body in ((prepare, b'{}'), (serve, frames)):
        for buffers in (sources, swapped):
            with case.subTest(mode=args[0], replaced=buffers is swapped):
                pins = install(buffers)
                result = launch(pins, args, body)
                case.assertEqual(0, result.returncode, result.stderr)
                case.assertEqual(b'', result.stderr)
                case.assertTrue(marker.exists())
                case.assertEqual([[str(paths[1]), *args], 'checked', pins[2], body.hex()],
                                 json.loads(result.stdout))
                if buffers is swapped:
                    for path in paths[1:]:
                        case.assertEqual(replacement, path.read_bytes())

"""Exercise the fixed bootstrap with real generated source and stale caches."""
from pathlib import Path
import hashlib
import json
import os
import py_compile
import subprocess
import sys
import tempfile
import unittest

PILOT = Path(__file__).resolve().parents[2]/'eng/pilot'
BOOTSTRAP = PILOT/'historical/retained_source_bootstrap.py'
TARGETS = {'peer':'historical/retained_service_peer.py',
           'catalog':'historical/retained_code_catalog.py',
           'inventory':'pg_inventory_v2.py', 'observation':'audit_observation.py',
           'historical-observation':'historical_audit_observation.py'}


class SourceBootstrapTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='fleetory-source-bootstrap-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.pilot = self.root/'eng/pilot'
        self.wrapper = self.pilot/'historical/retained_source_bootstrap.py'
        self.wrapper.parent.mkdir(parents=True)
        self.wrapper.write_bytes(BOOTSTRAP.read_bytes())
        for relative in TARGETS.values():
            target = self.pilot/relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text('from public_cache_probe import VALUE\nprint(VALUE)\n')

    def cached(self, relative='public_cache_probe.py', kind='TIMESTAMP'):
        source = self.pilot/relative
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(b"VALUE='cachedx'\n")
        stamp = source.stat()
        cache = Path(py_compile.compile(str(source), doraise=True,
                     invalidation_mode=getattr(py_compile.PycInvalidationMode,kind)))
        source.write_bytes(b"VALUE='sourcex'\n")
        os.utime(source, ns=(stamp.st_atime_ns,stamp.st_mtime_ns))
        return source,cache

    def run_entry(self, key='catalog', *args, isolated=True):
        return subprocess.run([sys.executable,*(['-I','-S','-B'] if isolated else ['-B']),
                               str(self.wrapper),key,*args],capture_output=True,
                              cwd=self.root,timeout=15)

    def source_only(self, kind):
        self.cached(kind=kind)
        result=self.run_entry()
        self.assertEqual(0,result.returncode,result.stderr)
        self.assertEqual(b'sourcex',result.stdout.strip())

    def test_timestamp_valid_cache(self):self.source_only('TIMESTAMP')
    def test_checked_hash_cache(self):self.source_only('CHECKED_HASH')
    def test_unchecked_hash_cache(self):self.source_only('UNCHECKED_HASH')

    def test_control_proves_isolation_flags_still_consume_cache(self):
        self.cached()
        command='import sys;sys.path.insert(0,sys.argv[1]);import public_cache_probe;print(public_cache_probe.VALUE)'
        result=subprocess.run([sys.executable,'-I','-S','-B','-c',command,str(self.pilot)],
                              capture_output=True,timeout=15)
        self.assertEqual(0,result.returncode,result.stderr)
        self.assertEqual(b'cachedx',result.stdout.strip())

    def test_all_five_literal_entries_compile_source(self):
        self.cached()
        for key in TARGETS:
            with self.subTest(key=key):
                result=self.run_entry(key)
                self.assertEqual(0,result.returncode,result.stderr)
                self.assertEqual(b'sourcex',result.stdout.strip())

    def test_package_relative_import_ignores_cache(self):
        self.cached('public_cache_probe/leaf.py')
        (self.pilot/'public_cache_probe/__init__.py').write_text('from .leaf import VALUE\n')
        result=self.run_entry()
        self.assertEqual(0,result.returncode,result.stderr)
        self.assertEqual(b'sourcex',result.stdout.strip())

    def test_sourceless_legacy_cache_refused(self):
        source,cache=self.cached()
        source.with_suffix('.pyc').write_bytes(cache.read_bytes())
        source.unlink()
        result=self.run_entry()
        self.assertEqual(1,result.returncode)
        self.assertEqual(b'',result.stdout)
        self.assertEqual(b'Retained source bootstrap refused; no contents logged.',result.stderr.strip())

    def test_entry_cannot_select_arbitrary_path(self):
        for key in ('../other.py',str(self.root/'other.py'),'catalog/../peer',''):
            with self.subTest(key=key):
                result=self.run_entry(key)
                self.assertEqual(1,result.returncode)
                self.assertEqual(b'',result.stdout)

    def test_missing_isolation_refused(self):
        self.cached()
        result=self.run_entry(isolated=False)
        self.assertEqual(1,result.returncode)
        self.assertEqual(b'',result.stdout)

    def test_entry_has_real_main_module_identity(self):
        (self.pilot/TARGETS['catalog']).write_text('import sys\nprint(sys.modules[__name__].__dict__ is globals())\n')
        result=self.run_entry()
        self.assertEqual(0,result.returncode,result.stderr)
        self.assertEqual(b'True',result.stdout.strip())

    def test_actual_inventory_entry_works(self):
        result=subprocess.run([sys.executable,'-I','-S','-B',str(BOOTSTRAP),
                               'inventory','sql','--database','fleetory'],
                              capture_output=True,timeout=15)
        self.assertEqual(0,result.returncode,result.stderr)
        self.assertGreater(len(result.stdout),100)
        self.assertEqual(b'',result.stderr)


class DirectSourceTests(unittest.TestCase):
    common = ('historical/retained_source_bootstrap.py', 'fresh_server_pair.py')
    sources = {
        'inventory': common + ('pg_inventory_v2.py', 'audit_archive.py', 'identity_backup.py',
                               'retained_pair_review.py', 'recovery_composition.py', 'recovery_files.py'),
        'observation': common + ('audit_observation.py',),
        'historical-observation': common + ('historical_audit_observation.py', 'audit_observation.py'),
    }
    inventory_args = ('sql', '--database', 'fleetory')

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='fleetory-direct-')
        self.addCleanup(temp.cleanup)
        # Windows TEMP can use an 8.3 alias. Build the launcher and expected argv
        # from the same canonical directory as the verified bootstrap.
        self.root = Path(temp.name).resolve(strict=True)
        self.pilot = self.root / 'eng/pilot'
        self.wrapper = self.pilot / self.common[0]
        self.wrapper.parent.mkdir(parents=True)
        self.wrapper.write_bytes(BOOTSTRAP.read_bytes())
        script = (PILOT / 'HistoricalAuditInputPins.ps1').read_text(encoding='utf-8-sig')
        self.launcher = script.split('function Get-RetainedDirectArguments', 1)[1].split(
            "$launcher=@'\n", 1)[1].split("\n'@", 1)[0]
        self.entry = """import json, sys
print('entered', flush=True)
from fresh_server_pair import VALUE
print(json.dumps([__file__, sys.argv, VALUE]))
"""
        for name in self.sources['inventory'][1:]:
            (self.pilot / name).write_text("VALUE = 'original'\n")
        for mode in self.sources:
            (self.pilot / TARGETS[mode]).write_text(self.entry)

    def manifest(self, mode):
        def pin(name):
            return hashlib.sha256((self.pilot / name).read_bytes()).hexdigest()
        return ','.join(f'{name}={pin(name)}' for name in self.sources[mode])

    def launch(self, mode, args, manifest, body=b'\x01'):
        return subprocess.run([sys.executable, '-I', '-S', '-B', '-c', self.launcher,
                               str(self.wrapper), manifest, mode, *args],
                              cwd=self.root, input=body, capture_output=True, timeout=15)

    def refused(self, mode, args, manifest, body=b'\x01'):
        result = self.launch(mode, args, manifest, body=body)
        self.assertEqual(1, result.returncode)
        self.assertEqual(b'', result.stdout)
        self.assertEqual(b'Direct source entry refused.', result.stderr.strip())

    def success(self, mode, args):
        result = self.launch(mode, args, self.manifest(mode))
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(b'', result.stderr)
        marker, output = result.stdout.splitlines()
        self.assertEqual(b'entered', marker)
        target = str(self.pilot / TARGETS[mode])
        self.assertEqual([target, [target, *args], 'original'], json.loads(output))

    def test_direct_refuses_missing_or_replaced_marker_before_bootstrap(self):
        with self.wrapper.open('ab') as stream:
            stream.write(b"\nprint('bootstrap entered', flush=True)\n")
        manifest = self.manifest('observation')
        for body in (b'', b'\x00\x01{}', b'\xff{}'):
            with self.subTest(body=body):
                self.refused('observation', (), manifest, body=body)
        result = self.launch('observation', (), manifest)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(b'bootstrap entered', result.stdout.splitlines()[0])

    def test_direct_consumes_only_marker_before_binary_payload(self):
        (self.pilot / TARGETS['observation']).write_text(
            'import sys\nsys.stdout.buffer.write(sys.stdin.buffer.read())\n')
        manifest = self.manifest('observation')
        for packet in (b'', b'\x01\x00\r\n\xff' * 2048):
            with self.subTest(size=len(packet)):
                result = self.launch('observation', (), manifest, body=b'\x01' + packet)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual(packet, result.stdout)

    def test_direct_modes(self):
        for mode, args in [('inventory', self.inventory_args), ('observation', ()),
                           ('historical-observation', ('build',))]:
            with self.subTest(mode=mode):
                self.success(mode, args)

    def test_direct_rejects_noncanonical_bootstrap_path(self):
        # The alias opens the exact same bytes but cannot stand in for the canonical entry.
        alias = self.pilot / 'historical/../historical' / self.wrapper.name
        self.assertTrue(alias.samefile(self.wrapper))
        self.assertNotEqual(alias, self.wrapper)
        self.wrapper = alias
        self.refused('observation', (), self.manifest('observation'))

    def test_direct_rejects_unsupported_operations(self):
        for mode, args in [('peer', ()), ('inventory', ('restore', '--database', 'fleetory')),
                           ('inventory', ('sql', '--database', 'other')),
                           ('observation', ('extra',)), ('historical-observation', ('build', 'extra'))]:
            with self.subTest(mode=mode, args=args):
                self.refused(mode, args, self.manifest(mode if mode in self.sources else 'observation'))

    def test_direct_rejects_malformed_manifest(self):
        valid = self.manifest('observation')
        first, rest = valid.split(',', 1)
        for invalid in ('', valid + ',' + first, valid + ',extra.py=' + '0' * 64,
                        first + ',broken', first + ',' + rest[:-1] + 'Z',
                        first + ',' + rest.split(',', 1)[1]):
            with self.subTest(manifest=invalid):
                self.refused('observation', (), invalid)

    def test_direct_checks_every_source_before_execution(self):
        manifest = self.manifest('inventory')
        for name in (self.common[0], TARGETS['inventory'], 'recovery_files.py'):
            with self.subTest(name=name):
                path = self.pilot / name
                original = path.read_bytes()
                path.write_bytes(b"print('changed')\n" + original)
                self.refused('inventory', self.inventory_args, manifest)
                path.write_bytes(original)
        (self.pilot / 'recovery_files.py').unlink()
        self.refused('inventory', self.inventory_args, manifest)

    def test_direct_import_uses_verified_bytes_after_replacement(self):
        target = self.pilot / TARGETS['observation']
        target.write_text("""from pathlib import Path
source = Path(__file__).with_name('fresh_server_pair.py')
replacement = source.with_suffix('.tmp')
replacement.write_text("VALUE = 'changed'\\n")
replacement.replace(source)
""" + self.entry)
        self.success('observation', ())
        self.assertEqual("VALUE = 'changed'\n", (self.pilot / 'fresh_server_pair.py').read_text())


if __name__=='__main__':unittest.main()

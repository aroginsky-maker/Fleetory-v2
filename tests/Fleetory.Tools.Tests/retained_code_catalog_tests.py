"""Fixed namespace metadata to held-code plans; no native work or original inputs."""
import base64
import copy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import call, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'eng/pilot'))
from historical import retained_code_catalog as catalog
from historical import retained_service_peer as peer

C,H=catalog.C,catalog.H
REFUSALS=(ValueError,OSError,KeyError,TypeError,catalog.lease.files.archive.ArchiveError)


class CheckoutCatalogTests(unittest.TestCase):
    def test_checked_out_operator_namespace_fits_closed_catalog_before_native_work(self):
        # Exercise the actual checkout too. Artificial catalogs alone missed new file types
        # and a combined file count above the native lease limit.
        with patch.object(Path, 'read_bytes') as read, patch.object(catalog.lease, '_HeldCode') as held:
            names = catalog.names(catalog.REPO)
            self.assertIn('eng/pilot/historical/retained_code_catalog.py', names)
            self.assertIn('src/Fleetory.Server/Fleetory.Server.csproj', names)
            self.assertEqual(len(names), len({name.casefold() for name in names}))
            self.assertLessEqual(len(names), catalog.lease.MAX_FILES)
            read.assert_not_called()
            held.assert_not_called()


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='fleetory-code-catalog-')
        self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        names=(*catalog.lease.prep.ROOTS,*('tests/Fleetory.Tools.Tests/'+n for n in catalog.HELPERS),
               'eng/pilot/helper.py','eng/pilot/.gitattributes','eng/pilot/public_build/context.py',
               'eng/pilot/public_build/trust.py','src/Product/Product.csproj','src/Product/Code.cs')
        self.snapshot=dict(schema='fleetory.historical-code-snapshot.v2',revision='1'*40,sourcePins={})
        for name in names:
            path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True)
            data=('public '+name).encode('ascii');path.write_bytes(data)
            self.snapshot['sourcePins'][name]=dict(bytes=len(data),sha256=H(data))
        self.nonce='12345678-1234-4123-8123-123456789abc'

    def test_catalog_reuses_complete_supplied_pins_and_holds_hidden_source_attributes(self):
        plan=catalog.build(self.root,self.snapshot,self.nonce)
        names=catalog.names(self.root)
        with catalog.lease.hold(self.root,plan,H(plan),names) as lease:
            self.assertEqual(len(names),lease.report()['files'])
            self.assertFalse(lease.report()['originalDataUseAuthorized'])

    def test_unsupported_source_basename_is_refused_before_content_or_lease_open(self):
        path=self.root/'eng/pilot/public_build/__init__.py'
        path.write_bytes(b'generated namespace marker')
        with patch.object(Path,'read_bytes') as read,patch.object(catalog.lease,'_HeldCode') as held:
            with self.assertRaises(REFUSALS):catalog.names(self.root)
            read.assert_not_called();held.assert_not_called()

    def test_unlisted_filesystem_code_cannot_enter_a_git_snapshot_plan(self):
        unexpected=self.root/'src/Product/unlisted.json';unexpected.write_bytes(b'generated-canary')
        with patch.object(Path,'read_bytes') as read:
            with self.assertRaises(REFUSALS):
                catalog.build(self.root,self.snapshot,self.nonce)
            read.assert_not_called()

    def test_unrelated_snapshot_paths_do_not_expand_the_fixed_runtime_namespace(self):
        value=copy.deepcopy(self.snapshot)
        value['sourcePins']['provider/private.key']=dict(bytes=1,sha256='a'*64)
        plan=catalog.build(self.root,value,self.nonce)
        decoded=catalog.packet.strict_json(plan,catalog.lease.MAX_PLAN)
        self.assertNotIn('provider/private.key',decoded['sourcePins'])

    def test_build_and_cache_outputs_are_not_promoted_to_source_authority(self):
        before=catalog.names(self.root)
        for directory in ('obj','bin','__pycache__'):
            path=self.root/'src/Product'/directory;path.mkdir()
            (path/'not-a-source.bin').write_bytes(b'generated')
        self.assertEqual(before,catalog.names(self.root))

    def test_missing_pins_and_invalid_scope_are_closed(self):
        for key in ('eng/pilot/helper.py','.editorconfig'):
            value=copy.deepcopy(self.snapshot);del value['sourcePins'][key]
            with self.assertRaises(REFUSALS):catalog.build(self.root,value,self.nonce)
        value=copy.deepcopy(self.snapshot);value['schema']='other'
        with self.assertRaises(REFUSALS):catalog.build(self.root,value,self.nonce)
        with self.assertRaises(REFUSALS):catalog.build(self.root,self.snapshot,'bad-nonce')

    def test_metadata_only_catalog_never_reads_source_contents(self):
        with patch.object(Path,'read_bytes') as read,patch('builtins.open') as opened:
            catalog.build(self.root,self.snapshot,self.nonce)
            read.assert_not_called();opened.assert_not_called()


class PeerPreparationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='fleetory-peer-pins-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.nonce = '12345678-1234-4123-8123-123456789abc'
        self.snapshot = dict(schema='fleetory.historical-code-snapshot.v2', revision='1'*40, sourcePins={})
        for name in (*catalog.lease.prep.ROOTS, *('tests/Fleetory.Tools.Tests/'+n for n in catalog.HELPERS),
                     *('eng/pilot/'+n for n in (*peer.use.SOURCES, *peer.EXTRA))):
            path = self.root/name
            path.parent.mkdir(parents=True, exist_ok=True)
            data = ('public '+name).encode('ascii')
            path.write_bytes(data)
            self.snapshot['sourcePins'][name] = dict(bytes=len(data), sha256=H(data))
        self.runtime = self.root/'runtime'
        self.runtime.write_bytes(b'synthetic runtime')
        for target, name, value in ((peer, 'REPO', self.root), (peer.sys, 'executable', str(self.runtime))):
            override = patch.object(target, name, value)
            override.start()
            self.addCleanup(override.stop)

    def request(self, snapshot):
        plan = catalog.build(self.root, snapshot, self.nonce)
        encoded = base64.b64encode(plan).decode('ascii')
        metadata = {name:'YQ==' for name in ('selection', 'manifest', 'checkpoint', 'ci', 'local')}
        return C(dict(metadata=metadata, nonce=self.nonce, revision='2'*40, imageId='synthetic',
                      probeSha256='a'*64, configurationSha256='b'*64, mode='normal',
                      codePlan=encoded, codePlanSha256=H(plan)))

    def test_preparation_uses_catalog_pins_for_both_groups_with_independent_revision(self):
        raw = self.request(self.snapshot)
        with patch.object(peer.use, '_admit') as admit, patch.object(peer, '_parent_path', return_value=self.runtime), \
                patch.object(peer.identity.process, 'PinnedFile'), patch.object(peer, '_parent_identity', return_value={}):
            result = peer.prepare(raw)
        header = catalog.packet.strict_json(base64.b64decode(result['header']), peer.MAX_CONTROL)
        frozen = base64.b64decode(header['plan'])
        plan = catalog.packet.strict_json(frozen, peer.use.MAX_PLAN)
        self.assertEqual(frozen, admit.call_args.args[0])
        self.assertEqual('2'*40, plan['revision'])
        for names, pins in ((peer.use.SOURCES, plan['sourcePins']), (peer.EXTRA, header['sources'])):
            expected = {name:self.snapshot['sourcePins']['eng/pilot/'+name]['sha256'] for name in names}
            self.assertEqual(expected, pins)

    def test_missing_catalog_reference_refuses_even_with_consistent_plan(self):
        for name in (peer.use.SOURCES[0], peer.EXTRA[0]):
            with self.subTest(name=name):
                path = self.root/'eng/pilot'/name
                original = path.read_bytes()
                path.unlink()
                try:
                    raw = self.request(self.snapshot)
                    with patch.object(peer.use, '_admit') as admit, patch.object(peer, '_parent_path') as parent:
                        with self.assertRaises(ValueError):
                            peer.prepare(raw)
                        admit.assert_not_called()
                        parent.assert_not_called()
                finally:
                    path.write_bytes(original)

    def test_drift_in_either_group_refuses_before_metadata_or_runtime(self):
        raw = self.request(self.snapshot)
        for name in (*peer.use.SOURCES, *peer.EXTRA):
            path = self.root/'eng/pilot'/name
            original = path.read_bytes()
            for change in ('content', 'length', 'missing', 'declared length'):
                with self.subTest(name=name, change=change):
                    request = raw
                    if change == 'content':
                        path.write_bytes(b'X'+original[1:])
                    elif change == 'length':
                        path.write_bytes(original+b'X')
                    elif change == 'missing':
                        path.unlink()
                    else:
                        snapshot = copy.deepcopy(self.snapshot)
                        snapshot['sourcePins']['eng/pilot/'+name]['bytes'] += 1
                        request = self.request(snapshot)
                    try:
                        with patch.object(peer.use, '_admit') as admit, patch.object(peer, '_parent_path') as parent, \
                                patch.object(Path, 'read_bytes', autospec=True, side_effect=Path.read_bytes) as read:
                            with self.assertRaises((ValueError, FileNotFoundError)):
                                peer.prepare(request)
                            admit.assert_not_called()
                            parent.assert_not_called()
                            self.assertNotIn(call(self.runtime), read.call_args_list)
                    finally:
                        path.write_bytes(original)


if __name__=='__main__':unittest.main()

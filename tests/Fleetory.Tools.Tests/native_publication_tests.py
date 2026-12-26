"""Contracts for the fixed public publisher; generated files only."""
import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch

from audit_probe_image_tests import public_files,measure
from historical_audit_restore_tests import fixture
from native_audit_preparation import claim_plan
import audit_native_publication as policy

B=lambda b:base64.b64encode(b).decode('ascii')
C=policy.prep.canonical
H=policy.packet.digest


class NativePublicationContracts(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='fleetory-native-publication-contract-')
        self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name).resolve()
        self.repo=self.root/'repository';self.repo.mkdir();(self.repo/'artifacts').mkdir()
        source=self.root/'public';public_files(source);self.manifest=C(measure(source))
        measured,entries=policy.ns.bundle.manifest(self.manifest,H(self.manifest))
        plan,_=fixture();plan.update(nonce=str(uuid.uuid4()),probeBundleSha256=measured['sha256'],
            probeSha256=entries['ServerBackendProbe.dll']['sha256'])
        self.plan=plan;self.raw,claimed=claim_plan(self.root,plan,Path(sys.executable),Path(sys.executable))
        self.session=self.enterContext(claimed)
        self.value=policy._NativePublicationPumps.make_header(self.raw,self.session.report(),self.session,
            {n:'e'*64 for n in policy.SOURCES},'a'*64,dotnet_sha256='d'*64,manifest=self.manifest)
        self.pin=H(self.raw)

    def header(self,**updates):
        return C({**self.value,**updates})

    def test_header_matches_plan_manifest_and_selected_intent(self):
        value,info,intent,manifest=policy.inputs(self.header(),self.pin)
        self.assertEqual(info['headerSha256'],H(self.header()))
        self.assertEqual(manifest,self.manifest);self.assertEqual(value['sdkVersion'],'10.0.405')
        self.assertEqual(policy.ns.admit(intent,H(intent))['manifestSha256'],H(manifest))

    def test_header_schema_and_field_set_closed(self):
        for updates in ({'schema':policy.prep.SCHEMA},{'root':'/host'},{'command':'restore'},{'archiveBase64':'CANARY'}):
            with self.subTest(updates=updates),self.assertRaises(ValueError):policy.header(self.header(**updates),self.pin)

    def test_sdk_and_tool_pin_closed(self):
        for updates in ({'sdkVersion':'10.0.401'},{'sdkVersion':'10.0.402'},{'dotnetSha256':True},{'gitSha256':'A'*64}):
            with self.subTest(updates=updates),self.assertRaises(ValueError):policy.header(self.header(**updates),self.pin)

    def test_manifest_pin_and_bound_enforced(self):
        for raw in (self.manifest+b' ',b'x'*(policy.MAX_MANIFEST+1)):
            with self.assertRaises(ValueError):policy.header(self.header(manifestBase64=B(raw)),self.pin)

    def test_manifest_bundle_and_primary_assembly_must_match_plan(self):
        for key in ('probeBundleSha256','probeSha256'):
            plan={**self.plan,key:'f'*64};raw=C(plan)
            with self.subTest(key=key),self.assertRaises(ValueError):
                policy.header(self.header(planBase64=B(raw)),H(raw))

    def test_namespace_nonce_and_control_identity_closed(self):
        value,_,intent,_=policy.inputs(self.header(),self.pin);declared=json.loads(intent)
        for key,bad in (('nonce',str(uuid.uuid4())),('controlSha256','0'*64),('path','/host')):
            with self.subTest(key=key),self.assertRaises(ValueError):
                policy.header(self.header(namespaceBase64=B(C({**declared,key:bad}))),self.pin)

    def test_delegation_only_current_direct_parent(self):
        intent=policy.inputs(self.header(),self.pin)[2]
        for pid in (True,0,os.getppid()+1,os.getpid()):
            with self.subTest(pid=pid),self.assertRaises(ValueError):
                policy.ns.OwnedPublication(self.repo,intent,H(intent),native_owner_pid=pid)
        self.assertEqual(list((self.repo/'artifacts').iterdir()),[])

    def test_delegated_marker_and_ready_identify_native_parent(self):
        intent=policy.inputs(self.header(),self.pin)[2]
        with policy.ns.OwnedPublication(self.repo,intent,H(intent),native_owner_pid=os.getppid()) as owned:
            self.assertEqual(owned.ready()['pid'],os.getppid())
            marker=json.loads((owned.directory.path/policy.ns.MARKER).read_bytes())
            self.assertEqual(marker['ownerPid'],os.getppid())
            with policy._RecordedPublication(self.repo,intent,owned.ready(),os.getppid()) as reopened:
                self.assertEqual(owned.ready(),reopened.ready())

    def test_recorded_namespace_rejects_replaced_ready_owner(self):
        intent=policy.inputs(self.header(),self.pin)[2]
        with policy.ns.OwnedPublication(self.repo,intent,H(intent),native_owner_pid=os.getppid()) as owned:
            for key,bad in (('pid',os.getpid()),('ownerSha256','0'*64),('outputDirectorySha256','0'*64),('privateInputsAccepted',0)):
                with self.subTest(key=key),self.assertRaises(ValueError):
                    policy._RecordedPublication(self.repo,intent,{**owned.ready(),key:bad},os.getppid())

    def test_authorization_closed_to_three_fixed_decisions(self):
        info=policy.header(self.header(),self.pin);ready={'pinned':'public'}
        self.assertIsNone(policy.authorize(info,'a'*64,'reserve')['namespaceReadySha256'])
        for args in (('restore',None,None),('publish',None,None),('close',ready,None),('reserve',ready,None),('publish',ready,'f'*64)):
            with self.subTest(args=args),self.assertRaises(ValueError):
                policy.authorize(info,'a'*64,*args)

    def test_reopen_never_adopts_wrong_marker(self):
        intent=policy.inputs(self.header(),self.pin)[2]
        with policy.ns.OwnedPublication(self.repo,intent,H(intent),native_owner_pid=os.getppid()) as owned:
            bad={**owned.ready(),'namespaceDirectorySha256':'f'*64}
            with self.assertRaises(ValueError):policy._RecordedPublication(self.repo,intent,bad,os.getppid())
            self.assertTrue((owned.directory.path/policy.ns.MARKER).is_file())

    def test_fixed_source_inventory_preserves_old_profiles_and_limits(self):
        import audit_native_probe_create as creator
        self.assertEqual(len(policy.SOURCES),36);self.assertEqual(len(set(policy.SOURCES)),36)
        self.assertEqual((len(policy.prep.SOURCES),len(creator.SOURCES)),(32,46))
        self.assertNotIn('eng/pilot/audit_native_publication.py',creator.SOURCES)
        source=(Path(policy.__file__).parent/'HistoricalPublicPublication.ps1').read_text()
        self.assertIn("'--no-restore','--disable-build-servers','-p:UseAppHost=false'",source)
        self.assertIn("$null 20",source)
        self.assertNotIn('Start-Process',source);self.assertNotIn('docker',source.lower())


    def test_public_restore_names_the_package_feed_without_disabling_audit(self):
        import native_publication as fixture
        from types import SimpleNamespace
        with patch.object(fixture.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=b'',stderr=b'')) as run:
            fixture.restore_public(Path(sys.executable))
        args=run.call_args.args[0]
        self.assertEqual(args[args.index('--source')+1],'https://api.nuget.org/v3/index.json')
        self.assertEqual(args[args.index('--configfile')+1],str(fixture.REPO/'NuGet.Config'))
        self.assertFalse(any('Audit=false' in a or 'ignore-failed' in a for a in args))

    def test_public_restore_failure_is_not_accepted_and_has_bounded_error_codes(self):
        import native_publication as fixture
        from types import SimpleNamespace
        for result in (SimpleNamespace(returncode=1,stdout=b'error NU1100: public package missing',stderr=b''),
                SimpleNamespace(returncode=0,stdout=b'',stderr=b'x'*4097)):
            with self.subTest(code=result.returncode),patch.object(fixture.subprocess,'run',return_value=result):
                with self.assertRaises((ValueError,RuntimeError)):fixture.restore_public(Path(sys.executable))


    def test_private_sdk_replica_keeps_shared_permissions_and_selects_only_the_pinned_sdk(self):
        from private_runtime_fixture import _copy_dotnet
        source=self.root/'installed-sdk';source.mkdir()
        executable=source/'dotnet';executable.write_bytes(b'public muxer')
        source.chmod(0o775);original=source.stat().st_mode
        for name in ('sdk/10.0.405','sdk/10.0.402','host/fxr/10.0.16','shared/runtime','packs/reference'):
            path=source/name;path.mkdir(parents=True);(path/'public.txt').write_bytes(b'public fixture')
        destination=self.root/'private';destination.mkdir()
        copied=_copy_dotnet(executable,destination)
        self.assertEqual(copied.read_bytes(),executable.read_bytes())
        self.assertEqual(source.stat().st_mode,original)
        self.assertEqual(set(p.name for p in (copied.parent/'sdk').iterdir()),{'10.0.405'})
        self.assertTrue((copied.parent/'host/fxr/10.0.16/public.txt').is_file())
        if os.name=='posix':
            self.assertTrue(all(path.stat().st_mode&0o777==0o700 for path in [copied.parent,*[p for p in copied.parent.rglob('*') if p.is_dir()]]))

    def test_private_sdk_environment_restores_previous_values(self):
        import native_publication as fixture
        before={key:os.environ.get(key) for key in ('PATH','DOTNET_ROOT','DOTNET_ROOT_X64','DOTNET_MULTILEVEL_LOOKUP')}
        with fixture.public_sdk_environment(Path(sys.executable)):
            self.assertEqual(os.environ['DOTNET_ROOT'],str(Path(sys.executable).parent))
            self.assertEqual(os.environ['DOTNET_MULTILEVEL_LOOKUP'],'0')
        self.assertEqual({key:os.environ.get(key) for key in before},before)


    def test_invisible_or_out_of_range_parent_refused_before_namespace_creation(self):
        intent=policy.inputs(self.header(),self.pin)[2]
        for pid in (0,0x100000000):
            with self.subTest(pid=pid),patch.object(policy.ns.os,'getppid',return_value=pid):
                with self.assertRaises(ValueError):
                    policy.ns.OwnedPublication(self.repo,intent,H(intent),native_owner_pid=pid)
                with self.assertRaises(ValueError):
                    policy.native_action(b'',self.pin,'a'*64,pid,'reserve')
            self.assertEqual(list((self.repo/'artifacts').iterdir()),[])


if __name__=='__main__':unittest.main()

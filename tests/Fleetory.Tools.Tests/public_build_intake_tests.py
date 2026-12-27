from pathlib import Path
import copy
import io
import tarfile
import json
import hashlib
from dataclasses import replace
import datetime as dt
import os
import sys
import tempfile
import threading
import types
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'eng/pilot'))
from public_build import context as policy
from public_build import intake


def pin(data):return {'bytes':len(data),'sha256':policy.digest(data)}


CRYPTO = 'microsoft.bcl.cryptography'
CRYPTO_NAME = CRYPTO+'.10.0.16.nupkg'


def tested_checkout(pins, revision='1'*40):
    # Independent fixture for the native controller's active global.json receipt.
    lines = 'fleetory.historical.native-controller-code.v2\n'+revision+'\n'
    for name in sorted(pins):
        item = pins['eng/global.ci.json' if name == 'global.json' else name]
        lines += name+'\n'+str(item['bytes'])+'\n'+item['sha256']+'\n'
    return intake.TestedCheckout(revision, '2'*40, hashlib.sha256(lines.encode()).hexdigest())


class IntakeTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='fleetory-public-intake-model-')
        self.addCleanup(self.temp.cleanup)
        self.roots=tuple(Path(self.temp.name)/n for n in ('source','packages','crls'))
        for root in self.roots:root.mkdir()
        self.sources={n:('generated '+n).encode() for n in (*policy.ROOTS,policy.PROJECT)}
        self.sources['global.json']=intake.SDK_BYTES
        self.sources['eng/global.ci.json']=(Path(__file__).resolve().parents[2]/'eng/global.ci.json').read_bytes()
        self.sources['src/Example.cs']=b'// generated'
        for name,data in self.sources.items():
            if name=='global.json':continue
            p=self.roots[0]/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
        self.sp={n:pin(v) for n,v in self.sources.items()}
        self.package=b'generated unsigned package model'
        p=self.roots[1]/'p/1/p.1.nupkg';p.parent.mkdir(parents=True);p.write_bytes(self.package)
        self.pp={'p.1.nupkg':dict(pin(self.package),path='p/1/p.1.nupkg')}
        self.crypto=b'generated package placeholder'
        path=CRYPTO+'/10.0.16/'+CRYPTO_NAME
        p=self.roots[1]/path;p.parent.mkdir(parents=True);p.write_bytes(self.crypto)
        self.pp[CRYPTO_NAME]=dict(pin(self.crypto),path=path)
        self.crl=b'generated CRL model, no cryptographic signature proof'
        (self.roots[2]/'12345678.abcdef01.crl').write_bytes(self.crl)
        now=dt.datetime.now(dt.timezone.utc)
        self.cp={'12345678.abcdef01.crl':dict(pin(self.crl),thisUpdate=now-dt.timedelta(days=1),nextUpdate=now+dt.timedelta(days=1))}

        self.checkout=tested_checkout(self.sp)
        self.selection=intake.describe_selection(self.checkout,self.sp,self.pp,self.cp)['selectionSha256']

    def capture(self):
        return intake.capture(self.roots,self.sp,self.pp,self.cp,checkout=self.checkout,
                              expected_selection_sha256=self.selection)

    def refuse_before_open(self, **changes):
        inputs=dict(trusted_roots=self.roots, expected_sources=self.sp, expected_packages=self.pp,
                    expected_crls=self.cp, checkout=self.checkout, expected_selection_sha256=self.selection)
        with patch.object(intake.control,'DirectoryLease') as opened:
            with self.assertRaises((ValueError,intake.files.archive.ArchiveError)):
                intake.capture(**{**inputs,**changes})
            opened.assert_not_called()

    def ustar_cases(self, accepted):
        limit = 100 if accepted else 101
        for group in ('source', 'packages'):
            sources, packages = self.sp.copy(), self.pp.copy()
            if group == 'source':
                name = 'a'*(limit-3) + '.cs'
                path = 'src/' + name
                sources[path] = pin(b'x')
                self.assertEqual(path, intake.code._name(path))
            else:
                package = 'p'*(limit-8)
                name = package + '.1.nupkg'
                path = package + '/1/' + name
                packages[name] = dict(pin(b'x'), path=path)
                self.assertEqual([package, '1', name], list(intake.files.relative_parts(path)))
            self.assertEqual(limit, len(name.encode('ascii')))
            member = 'source/' + path if group == 'source' else 'packages/' + name
            yield member, sources, packages

        # The source policy caps the relative path at 240 bytes.
        prefix = 'src/' + 'a'*71 + '/' + 'b'*(72 if accepted else 73)
        name = 'c'*(88 if accepted else 80) + '.cs'
        path = prefix + '/' + name
        member = ('source/' + path).encode('ascii')
        self.assertEqual(155 if accepted else 156, member.rindex(b'/'))
        self.assertEqual(91 if accepted else 83, len(name.encode('ascii')))
        self.assertEqual(240 if accepted else 233, len(path.encode('ascii')))
        if not accepted:
            self.assertEqual(240, len(member))
            self.assertTrue(all(len(member)-i-1 > 100 for i, byte in enumerate(member)
                                if byte == ord('/') and i <= 155))
        self.assertEqual(path, intake.code._name(path))
        yield 'source/' + path, {**self.sp, path: pin(b'x')}, self.pp.copy()
        if accepted:
            # The last slash is too late. An earlier slash still gives a legal split.
            nested = prefix + '/d/' + 'c'*86 + '.cs'
            member = 'source/' + nested
            self.assertEqual((240, 157, 91), (len(nested), member.rindex('/'), len(member[156:])))
            yield member, {**self.sp, nested: pin(b'x')}, self.pp.copy()

    def assert_preflight_refusal(self, sources, packages, check):
        checkout = tested_checkout(sources)
        # Bind the actual candidate, so a stale digest cannot explain the refusal.
        pp = intake._package_pins(packages)
        digest = intake._selection(checkout, sources, pp, self.cp)['selectionSha256']
        with patch.object(policy, check, wraps=getattr(policy, check)) as checked, \
             patch.object(intake, '_selection', wraps=intake._selection) as select, \
             patch.object(intake.control, 'DirectoryLease', side_effect=AssertionError) as opened:
            with self.assertRaises(ValueError):
                intake.describe_selection(checkout, sources, packages, self.cp)
            with self.assertRaises(ValueError):
                intake.capture(self.roots, sources, packages, self.cp, checkout=checkout,
                               expected_selection_sha256=digest)
            self.assertEqual(2, checked.call_count)
            select.assert_not_called()
            opened.assert_not_called()

    def test_unrepresentable_ustar_paths_refused_before_selection_or_open(self):
        for label, sources, packages in self.ustar_cases(False):
            with self.subTest(case=label):
                self.assertEqual(sources, intake._source_pins(sources))
                self.assert_preflight_refusal(sources, packages, 'check_ustar_names')

    def test_file_and_directory_collisions_refused_before_selection_or_open(self):
        # The intervening name separates the conflicting pair in sorted order.
        for child in ('src/Example.cs/Nested.cs', 'src/example.CS/sub/Nested.cs'):
            pins = {**self.sp, 'src/Example.cs-extra.cs': pin(b'x'), child: pin(b'y')}
            self.assertEqual(child, intake.code._name(child))
            for sources in (pins, dict(reversed(pins.items()))):
                with self.subTest(child=child, child_first=next(iter(sources)) == child):
                    self.assert_preflight_refusal(sources, self.pp, 'check_file_paths')

    def test_similar_components_and_repeated_basenames_are_distinct(self):
        names = ('src/Example.csExtra/Nested.cs', 'src/Example.cs2.cs', 'src/other/Example.cs/Nested.cs')
        sources = self.sp.copy()
        for name in names:
            path = self.roots[0] / name
            path.parent.mkdir(parents=True, exist_ok=True)
            data = name.encode('ascii')
            path.write_bytes(data)
            sources[name] = pin(data)
        checkout = tested_checkout(sources)
        selection = intake.describe_selection(checkout, sources, self.pp, self.cp)
        value = intake.capture(self.roots, sources, self.pp, self.cp, checkout=checkout,
                               expected_selection_sha256=selection['selectionSha256'])
        with tarfile.open(fileobj=io.BytesIO(value.take()), mode='r:') as archive:
            for name in names:
                self.assertEqual(name.encode('ascii'), archive.extractfile('source/' + name).read())

    def test_exact_ustar_field_limits_reach_open_and_round_trip(self):
        for member, sources, packages in self.ustar_cases(True):
            with self.subTest(case=member):
                checkout = tested_checkout(sources)
                digest = intake.describe_selection(checkout, sources, packages, self.cp)['selectionSha256']
                with patch.object(intake.control, 'DirectoryLease', side_effect=StopIteration) as opened:
                    with self.assertRaises(StopIteration):
                        intake.capture(self.roots, sources, packages, self.cp, checkout=checkout,
                                       expected_selection_sha256=digest)
                    opened.assert_called_once()

                files = {path: self.sources.get(path, b'x') for path in sources}
                data = {n: b'x' for n in packages}
                data.update({'p.1.nupkg': self.package, CRYPTO_NAME: self.crypto})
                raw = policy.prepare(files, sources, data, {n: pin(v) for n, v in data.items()},
                                     {n: self.crl for n in self.cp}, self.cp, dt.datetime.now(dt.timezone.utc))
                with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as bundle:
                    self.assertEqual(b'x', bundle.extractfile(member).read())

    def global_variants(self):
        ci = self.sources['eng/global.ci.json'].replace(b'\r\n', b'\n')
        for ending, data in (('LF', ci), ('CRLF', ci.replace(b'\n', b'\r\n'))):
            sources = {**self.sp, 'eng/global.ci.json': pin(data)}
            checkout = tested_checkout(sources)
            selection = intake.describe_selection(checkout, sources, self.pp, self.cp)
            yield ending, data, sources, checkout, selection

    def test_global_snapshots_and_archive_ignore_ambient_global_json(self):
        offline = b'{"sdk":{"version":"10.0.405","rollForward":"disable"}}\n'
        ambient = self.roots[0] / 'global.json'
        for ending, ci, sources, checkout, selection in self.global_variants():
            files = {**self.sources, 'global.json': offline, 'eng/global.ci.json': ci}
            rows = ['fleetory.historical.native-controller-code.v2', checkout.revision]
            for name, data in sorted(files.items()):
                rows.extend((name, str(len(data)), hashlib.sha256(data).hexdigest()))
            offline_hash = hashlib.sha256(('\n'.join(rows) + '\n').encode('ascii')).hexdigest()
            (self.roots[0] / 'eng/global.ci.json').write_bytes(ci)
            for decoy in (False, True):
                with self.subTest(ending=ending, decoy=decoy):
                    if decoy:
                        ambient.write_bytes(b'{"sdk":{"version":"0.0.0"}}')
                    else:
                        ambient.unlink(missing_ok=True)
                    value = intake.capture(self.roots, sources, self.pp, self.cp, checkout=checkout,
                                           expected_selection_sha256=selection['selectionSha256'])
                    for result in (selection, value.report()):
                        self.assertEqual(checkout.snapshot_sha256, result['checkoutSnapshotSha256'])
                        self.assertEqual(offline_hash, result['offlineSnapshotSha256'])
                    with tarfile.open(fileobj=io.BytesIO(value.take()), mode='r:') as archive:
                        self.assertEqual(offline, archive.extractfile('source/global.json').read())
                        self.assertEqual(ci, archive.extractfile('source/eng/global.ci.json').read())

    def test_ci_line_ending_change_rejects_previous_selection_before_open(self):
        lf, crlf = self.global_variants()
        lf_pin = lf[-1]['selectionSha256']
        crlf_pin = crlf[-1]['selectionSha256']
        for stale, current in ((lf_pin, crlf), (crlf_pin, lf)):
            ending, ci, sources, checkout, selection = current
            with self.subTest(ending=ending):
                (self.roots[0] / 'eng/global.ci.json').write_bytes(ci)
                self.assertNotEqual(stale, selection['selectionSha256'])
                self.refuse_before_open(expected_sources=sources, checkout=checkout,
                                        expected_selection_sha256=stale)

    def test_checkout_and_offline_snapshots_keep_distinct_global_bytes(self):
        report=self.capture().report()
        self.assertEqual(self.checkout.snapshot_sha256,report['checkoutSnapshotSha256'])
        self.assertNotEqual(report['offlineSnapshotSha256'],report['checkoutSnapshotSha256'])
        self.assertEqual(self.selection,report['selectionSha256'])
        self.assertEqual(self.checkout.tree,report['tree'])
        self.assertFalse(report['signatureVerificationPerformed'])
        self.assertFalse(report['nativeExecutionAuthorized'])
        ordered=dict(reversed(list(self.sp.items())))
        self.assertEqual(self.selection,intake.describe_selection(self.checkout,ordered,self.pp,self.cp)['selectionSha256'])

    def test_changed_checkout_or_delivery_pin_refused_before_any_open(self):
        for altered in (replace(self.checkout,revision='f'*40), replace(self.checkout,tree='e'*40),
                        replace(self.checkout,snapshot_sha256='d'*64), replace(self.checkout,tree='F'*40),
                        replace(self.checkout,revision='1'*39), vars(self.checkout), None):
            with self.subTest(altered=altered):
                self.refuse_before_open(checkout=altered)
        for changed in ('0'*64, None, True):
            with self.subTest(changed=changed):
                self.refuse_before_open(expected_selection_sha256=changed)

    def test_extra_missing_renamed_or_repinned_source_refused(self):
        name='src/Example.cs'
        fewer={key:val for key,val in self.sp.items() if key!=name}
        for pins in (fewer, {**fewer,'src/example.cs':self.sp[name]},
                     {**self.sp,'src/Extra.cs':self.sp[name]}, {**self.sp,name:pin(b'replaced')}):
            with self.subTest(paths=sorted(pins)):
                self.refuse_before_open(expected_sources=pins)
                self.refuse_before_open(expected_sources=pins,checkout=tested_checkout(pins))

    def test_review_binds_current_sdk_runtime_and_build_controls(self):
        for name in ('SDK','DOCKERFILE','SCRIPT'):
            with self.subTest(name=name), patch.object(policy,name,'other' if name=='SDK' else b'other'):
                self.refuse_before_open()
        with patch.object(policy.trust,'render',return_value=b'other'):
            self.refuse_before_open()
        for data in (b'{}',self.sources['eng/global.ci.json'].replace(b'10.0.405',b'10.0.402')):
            bad={**self.sp,'eng/global.ci.json':pin(data)}
            with self.assertRaises(ValueError):
                intake.describe_selection(tested_checkout(bad),bad,self.pp,self.cp)

    def test_unreviewed_package_versions_or_revocation_windows_refused(self):
        revised=dict(pin(b'replaced'),path=self.pp['p.1.nupkg']['path'])
        self.refuse_before_open(expected_packages={**self.pp,'p.1.nupkg':revised})
        moved={'p.2.nupkg':dict(pin(self.package),path='p/2/p.2.nupkg')}
        self.refuse_before_open(expected_packages={CRYPTO_NAME:self.pp[CRYPTO_NAME],**moved})
        other=copy.deepcopy(self.cp)
        record=next(iter(other.values()))
        record['nextUpdate']+=dt.timedelta(seconds=1)
        self.refuse_before_open(expected_crls=other)
        record['nextUpdate']=record['nextUpdate'].replace(tzinfo=None)
        self.refuse_before_open(expected_crls=other)
        stale=CRYPTO+'.10.0.2.nupkg'
        old={stale:dict(pin(self.crypto),path=CRYPTO+'/10.0.2/'+stale)}
        for packages in (old, {**self.pp,**old}, {**self.pp,**moved}, {'p.1.nupkg':self.pp['p.1.nupkg']}):
            with self.assertRaises(ValueError):
                intake.describe_selection(self.checkout,self.sp,packages,self.cp)

    def test_all_selected_files_held_until_packaging_then_closed(self):
        opened=[]
        constructor=intake.code._HeldCode.__init__
        prepare=policy.prepare

        def observe(handle,*args):
            constructor(handle,*args)
            opened.append(handle)

        def verify(*args):
            self.assertEqual(len(self.sp)-1+len(self.pp)+len(self.cp),len(opened))
            self.assertTrue(all(h.fd is not None and not os.get_inheritable(h.fd) for h in opened))
            self.assertNotIn('global.json',[h.reference.path for h in opened])
            return prepare(*args)

        with patch.object(intake.code._HeldCode,'__init__',observe),patch.object(policy,'prepare',verify):
            value=self.capture()
        self.assertTrue(all(h.fd is None for h in opened))
        self.assertTrue(value.take())

    def test_replacement_during_packaging_or_late_failure_never_returns_capture(self):
        prepare=policy.prepare
        paths=(self.roots[0]/'src/Example.cs',self.roots[1]/'p/1/p.1.nupkg',self.roots[2]/next(iter(self.cp)))
        for path in paths:
            with self.subTest(path=path.name):
                data=path.read_bytes()
                reached=[]
                def replace_input(*args):
                    raw=prepare(*args)
                    reached.append(True)
                    # Identical bytes at a different identity must still be refused.
                    other=path.with_suffix('.next')
                    other.write_bytes(data)
                    os.replace(other,path)
                    return raw
                with patch.object(policy,'prepare',replace_input):
                    with self.assertRaises((ValueError,OSError,intake.files.archive.ArchiveError)):
                        self.capture()
                self.assertEqual([True],reached)
                path.write_bytes(data)
                path.with_suffix('.next').unlink(missing_ok=True)

    def test_capture_budget_includes_final_held_file_check(self):
        with patch.object(intake.time,'monotonic_ns',return_value=1) as clock:
            prepare=policy.prepare
            def delayed(*args):
                raw=prepare(*args)
                clock.return_value+=420_000_000_000
                return raw
            with patch.object(policy,'prepare',delayed),self.assertRaises(ValueError):
                self.capture()

    def test_generated_sdk_bytes_match_the_pinned_native_context(self):
        self.assertEqual(55,len(intake.SDK_BYTES))
        self.assertEqual('9cbb87231f2538fc7e1dc9f7f6d112c522db995c55a86583dc499be3fdf519f4',policy.digest(intake.SDK_BYTES))

        repo=Path(__file__).resolve().parents[2]
        ci=json.loads((repo/'eng/global.ci.json').read_bytes())['sdk']
        self.assertIs(ci.pop('allowPrerelease'),False)
        self.assertEqual(json.loads(intake.SDK_BYTES),{'sdk':ci})
        self.assertEqual(policy.DOCKERFILE.splitlines()[0],b'FROM '+policy.SDK.encode('ascii'))
        transaction=(repo/'eng/pilot/PublicBuildImageTransaction.ps1').read_text(encoding='utf-8')
        self.assertIn("SdkImage='"+policy.SDK+"'",transaction)

    def test_previous_sdk_refused_even_with_matching_supplied_pin(self):
        previous=intake.SDK_BYTES.replace(b'10.0.405',b'10.0.402')
        self.sp['global.json']=pin(previous)
        with self.assertRaises(ValueError):self.capture()

    def test_actual_frozen_capture_remains_original_after_paths_and_metadata_change(self):
        value=self.capture()
        self.assertFalse((self.roots[0]/'global.json').exists())
        for p in (self.roots[0]/policy.PROJECT,self.roots[1]/'p/1/p.1.nupkg',self.roots[2]/'12345678.abcdef01.crl'):
            p.write_bytes(b'replaced after capture')
        self.sp[policy.PROJECT]['sha256']='0'*64
        raw=value.take()
        expected=policy.prepare(self.sources,{n:pin(v) for n,v in self.sources.items()},
            {'p.1.nupkg':self.package,CRYPTO_NAME:self.crypto},
            {'p.1.nupkg':pin(self.package),CRYPTO_NAME:pin(self.crypto)},
            {'12345678.abcdef01.crl':self.crl},self.cp,dt.datetime.now(dt.timezone.utc))
        self.assertEqual(expected,raw)
        value.check_before_sdk()
        self.assertTrue(value.report()['sdkAdmitted'])
        with self.assertRaises(ValueError):value.take()
        with self.assertRaises(ValueError):value.check_before_sdk()
        self.assertFalse(value.report()['nativeExecutionAuthorized'])

    def test_unsupported_source_name_is_refused_before_any_directory_open(self):
        self.sp['eng/pilot/public_build/__init__.py']=pin(b'generated marker')
        with patch.object(intake.control,'DirectoryLease') as opened:
            with self.assertRaises((ValueError,intake.files.archive.ArchiveError)):self.capture()
            opened.assert_not_called()

    def test_bad_metadata_is_refused_before_any_directory_open(self):
        self.pp['p.1.nupkg']['path']='../foreign/p.1.nupkg'
        with patch.object(intake.control,'DirectoryLease') as opened:
            with self.assertRaises((ValueError,intake.files.archive.ArchiveError)):self.capture()
            opened.assert_not_called()

    def test_source_replacement_or_package_hardlink_is_refused(self):
        p=self.roots[0]/policy.PROJECT;p.write_bytes(b'changed')
        with self.assertRaises((ValueError,intake.files.archive.ArchiveError)):self.capture()
        p.write_bytes(self.sources[policy.PROJECT])
        os.link(self.roots[1]/'p/1/p.1.nupkg',Path(self.temp.name)/'package-alias')
        with self.assertRaises((ValueError,intake.files.archive.ArchiveError)):self.capture()

    def test_copied_fabricated_and_cross_thread_capsules_are_refused(self):
        value=self.capture()
        for other in (copy.copy(value),intake.CapturedPublicInputs()):
            with self.assertRaises(ValueError):other.take()
        errors=[]
        def read():
            try:value.report()
            except ValueError:errors.append('refused')
        thread=threading.Thread(target=read);thread.start();thread.join(5)
        self.assertFalse(thread.is_alive());self.assertEqual(['refused'],errors)

    def test_original_expiry_and_sdk_budget_are_not_renewed(self):
        value=self.capture();started=intake._LIVE[value]['startedNs'];value.take()
        with patch.object(intake.time,'monotonic_ns',return_value=started+115_000_000_000):
            with self.assertRaises(ValueError):value.check_before_sdk()
        self.assertTrue(value.report()['sdkAttempted']);self.assertFalse(value.report()['sdkAdmitted'])
        with self.assertRaises(ValueError):value.check_before_sdk()
        with patch.object(intake.time,'monotonic_ns',return_value=started+420_000_000_000):
            with self.assertRaises(ValueError):value.report()

    def test_integer_nanosecond_deadline_boundaries_and_backwards_clock(self):
        for boundary,action in ((420_000_000_000,'report'),(115_000_000_000,'check_before_sdk')):
            for delta in (-1,0,1):
                with self.subTest(boundary=boundary,delta=delta):
                    value=self.capture();value.take();started=intake._LIVE[value]['startedNs']
                    self.assertIs(type(started),int)
                    with patch.object(intake.time,'monotonic_ns',return_value=started+boundary+delta):
                        if delta<0:getattr(value,action)()
                        else:
                            with self.assertRaises(ValueError):getattr(value,action)()
                    self.assertEqual(started,intake._LIVE[value]['startedNs'])
        value=self.capture();started=intake._LIVE[value]['startedNs']
        with patch.object(intake.time,'monotonic_ns',return_value=started-1):
            with self.assertRaises(ValueError):value.report()

    def test_crl_freshness_is_rechecked_immediately_before_sdk(self):
        value=self.capture();value.take();limit=self.cp['12345678.abcdef01.crl']['nextUpdate']
        class Clock:
            @staticmethod
            def now(_zone):return limit-dt.timedelta(seconds=305)
        clock=types.SimpleNamespace(datetime=Clock,timezone=dt.timezone,timedelta=dt.timedelta)
        with patch.object(intake,'dt',clock):
            with self.assertRaises(ValueError):value.check_before_sdk()
        with self.assertRaises(ValueError):value.check_before_sdk()
        self.assertFalse(value.report()['sdkAdmitted'])


if __name__=='__main__':unittest.main()

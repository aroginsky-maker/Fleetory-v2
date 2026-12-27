"""An invalid controller request must close its pipe and await the actual child."""
import hashlib
import io
import json
from pathlib import Path
import tempfile
import time
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

import native_controller_loss as fixture
import private_runtime_fixture as runtime


class ControllerFailureTests(unittest.TestCase):
    def test_controller_sources_are_complete_and_unique(self):
        expected = {
            'eng/pilot/PilotNativeProcess.ps1',
            'eng/pilot/PilotNativeExecutableLease.ps1',
            'eng/pilot/NativePairFailure.ps1',
            'eng/pilot/historical/RetainedControllerPipe.ps1',
            'eng/pilot/historical/RetainedInFlightSql.ps1',
            'eng/pilot/historical/RetainedPostgresTarget.ps1',
            'eng/pilot/historical/RetainedDataStageHost.ps1',
            'eng/pilot/historical/RetainedNativeClient.ps1',
            'tests/Fleetory.Tools.Tests/NativeRetainedServiceUseWorkflow.ps1',
            'eng/pilot/AuditDataResourceOwnership.ps1',
            'tests/Fleetory.Tools.Tests/NativeJournalFixture.ps1',
            'tests/Fleetory.Tools.Tests/NativeStoreFixture.ps1',
            'tests/Fleetory.Tools.Tests/NativeAuditDataFixture.ps1',
            'tests/Fleetory.Tools.Tests/NativeAuditFixture.ps1',
            'tests/Fleetory.Tools.Tests/NativePairFixture.ps1',
            'tests/Fleetory.Tools.Tests/NativeServerPair.Tests.ps1',
            'tests/Fleetory.Tools.Tests/private_runtime_fixture.py',
        }
        self.assertEqual(set(fixture.SOURCES), expected)
        self.assertEqual(len(fixture.SOURCES), len(expected))

    def observation_inputs(self):
        cleanup = dict(fixture='12345678-1234-4123-8123-123456789abc', cleanupVerified=True,
                       originalInputsRead=False, ids=[digit * 64 for digit in '1234'],
                       image='fleetory-native-pair-12345678123441238123123456789abc:fixture',
                       aliases=['fleetory-native-audit-' + digit * 32 + ':fixture' for digit in 'ab'],
                       imageId='sha256:' + '7' * 64)
        native = dict(containerId='5' * 64, auditContainerId='6' * 64, baseImageId='sha256:' + '9' * 64)
        return cleanup, native, 'sha256:' + '8' * 64

    def test_observer_checks_eleven_distinct_targets_and_preserves_base(self):
        cleanup, native, measured = self.observation_inputs()
        observed = []

        def inspect(args, *, capture_output, timeout, check):
            self.assertTrue(capture_output)
            self.assertFalse(check)
            self.assertTrue(0 < timeout <= 15)
            if '--format' in args:
                self.assertEqual(args[-5:], ['image', 'inspect', '--format', '{{.Id}}', native['baseImageId']])
                return subprocess.CompletedProcess(args, 0, native['baseImageId'].encode() + b'\n', b'')
            kind, operation, target = args[-3:]
            self.assertEqual(operation, 'inspect')
            observed.append((kind, target))
            return subprocess.CompletedProcess(args, 1, b'[]\n', f'Error: no such {kind}: {target}\n'.encode())

        with (tempfile.TemporaryDirectory() as root, patch.object(fixture, 'REPO', Path(root)),
              patch.object(fixture.subprocess, 'run', side_effect=inspect) as run):
            self.assertEqual(fixture.absence_checks(cleanup, native, measured, time.monotonic() + 30), 11)
            self.assertEqual(run.call_count, 12)
        self.assertCountEqual(observed, [('container', value) for value in cleanup['ids'] + ['5' * 64, '6' * 64]]
                              + [('image', value) for value in
                                 [cleanup['imageId'], measured, cleanup['image'], *cleanup['aliases']]])

    def test_observer_rejects_invalid_inventory_before_dispatch(self):
        cleanup, native, measured = self.observation_inputs()
        invalid = [
            dict(fixture='../outside'), dict(fixture=cleanup['fixture'].upper()),
            dict(image=cleanup['image'].replace('12345678', 'abcdef01')),
            dict(aliases=[cleanup['aliases'][0]] * 2), dict(aliases=[cleanup['image'], cleanup['aliases'][1]]),
            dict(aliases=cleanup['aliases'][:1]), dict(aliases=cleanup['aliases'] + ['foreign']),
            dict(ids=cleanup['ids'][:3]), dict(ids=cleanup['ids'] + ['5' * 64]),
            dict(ids=['1' * 64] * 4), dict(ids=cleanup['ids'][:3] + [native['containerId']]),
            dict(imageId=measured), dict(imageId=native['baseImageId']), dict(imageId='sha256:' + '1' * 64),
            dict(imageId='7' * 64), dict(imageId='sha256:' + '7' * 63), dict(imageId=None),
            dict(cleanupVerified=1), dict(originalInputsRead=True),
        ]
        with patch.object(fixture.subprocess, 'run') as run:
            for change in invalid:
                with self.subTest(change=change), self.assertRaises(ValueError):
                    fixture.absence_checks(cleanup | change, native, measured, time.monotonic() + 30)
            missing = cleanup.copy()
            del missing['imageId']
            with self.assertRaises(ValueError):
                fixture.absence_checks(missing, native, measured, time.monotonic() + 30)
            for field, value in [('containerId', 'short'), ('auditContainerId', native['containerId']),
                                 ('baseImageId', measured)]:
                with self.subTest(field=field), self.assertRaises(ValueError):
                    fixture.absence_checks(cleanup, native | {field: value}, measured, time.monotonic() + 30)
            run.assert_not_called()

    def test_observer_requires_exact_absence_for_untagged_pair_image(self):
        cleanup, native, measured = self.observation_inputs()
        absent = ('Error: no such image: ' + cleanup['imageId'] + '\n').encode()
        for code, stdout, stderr in [
            (0, b'', absent), (2, b'', absent), (1, b'[{}]\n', absent), (1, b'', b'no such image\n'),
            (1, b'', absent.replace(b'image', b'container')), (1, b'', absent + b'warning\n'),
            (1, b'', b'warning\n' + absent), (1, b'', absent.replace(b'7', b'8')),
            (1, b'', absent[:-2] + b'\n'),
        ]:
            def inspect(args, **kwargs):
                if args[-1] == cleanup['imageId']:
                    return subprocess.CompletedProcess(args, code, stdout, stderr)
                error = ('Error: no such object: ' + args[-1] + '\n').encode()
                return subprocess.CompletedProcess(args, 1, b'', error)

            with (self.subTest(code=code, stdout=stdout, stderr=stderr),
                  patch.object(fixture.subprocess, 'run', side_effect=inspect) as run,
                  self.assertRaisesRegex(ValueError, 'absence not independently observed')):
                fixture.absence_checks(cleanup, native, measured, time.monotonic() + 30)
            self.assertEqual(run.call_args.args[0][-3:], ['image', 'inspect', cleanup['imageId']])

    def test_invalid_request_waits_for_real_child_eof_cleanup_instead_of_killing_it(self):
        original = subprocess.Popen
        children = []

        def launch(*_args, **_kwargs):
            child = original([sys.executable, '-I', '-S', '-B', '-c',
                'import sys,time;sys.stdin.buffer.read();time.sleep(.1);print("OWN CLEANUP COMPLETED",flush=True)'],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            children.append(child)
            return child

        incoming = io.TextIOWrapper(io.BytesIO(b'x'), encoding='ascii')
        try:
            with patch.object(fixture.subprocess, 'Popen', side_effect=launch), patch.object(fixture.sys, 'stdin', incoming):
                with self.assertRaisesRegex(ValueError, 'Unexpected fixed fault request'):
                    fixture.controller('unused-fixed-test-runtime')
            self.assertEqual(len(children), 1)
            child = children[0]
            self.assertEqual(child.poll(), 0)
            self.assertEqual(child.stdout.read().splitlines(), [b'OWN CLEANUP COMPLETED'])
            self.assertEqual(child.stderr.read(), b'')
        finally:
            incoming.close()
            for child in children:
                # Only the test's own actual non-Docker probe can be cancelled on failure.
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)
                if child.stdin is not None and not child.stdin.closed:
                    child.stdin.close()
                child.stdout.close()
                child.stderr.close()


    def test_owner_exit_between_read_and_poll_gets_one_final_frame_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'proof'
            path.write_bytes(b'')
            expected = {'schema':'owner', 'done':True}

            def exit_with_frame():
                path.write_text(json.dumps(expected)+'\n', encoding='ascii')
                return True

            with (patch.object(fixture.time, 'sleep', side_effect=AssertionError),
                  patch.object(fixture, 'owner_refusal', side_effect=AssertionError)):
                self.assertEqual(fixture.wait_frame(path, 'owner', exit_with_frame, time.monotonic()+5), expected)

    def test_exited_owner_without_proof_refuses_immediately_without_output_contents(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'proof'
            for present in (True, False):
                data = {'schema':'fleetory.native-pair-cleanup.v1' if present else 'other', 'marker':'not-for-output'}
                path.write_text(json.dumps(data), encoding='ascii')
                with patch.object(fixture.time, 'sleep', side_effect=AssertionError):
                    with self.assertRaisesRegex(RuntimeError, f'cleanup frame present={present}') as error:
                        fixture.wait_frame(path, 'owner', lambda: True, time.monotonic()+5)
                self.assertNotIn(data['marker'], str(error.exception))

    def test_only_complete_known_owner_refusals_are_public_after_missing_proof(self):
        def line(label):
            return (b'Native pair failed at retained-service-open; line=3; source=unknown; '
                    b'cause=powershell; lease=unknown; refusal=' + label +
                    b'; exit=-1; class=unclassified. No rows, packet, SQL or credential logged.\n')

        known = b'controller-active-sql-client-cancelled'
        good = line(known)
        for label in fixture._OWNER_REFUSALS:
            self.assertEqual(fixture.owner_refusal(io.BytesIO(line(label.encode()))), label)
        with tempfile.TemporaryDirectory() as tmp:
            proof = Path(tmp)/'proof'
            proof.write_bytes(b'{"schema":"fleetory.native-pair-cleanup.v1"}\n')
            with (Path(tmp)/'errors').open('x+b') as errors:
                errors.write(good.replace(b'\n', b'\r\n') + b'private-marker')
                with self.assertRaises(RuntimeError) as caught:
                    fixture.wait_frame(proof, 'owner', lambda: True, time.monotonic()+5, errors=errors)
            self.assertEqual(str(caught.exception), 'Observed process exited without required frame '
                             '(cleanup frame present=True, refusal=controller-active-sql-client-cancelled)')
            self.assertEqual(fixture.owner_refusal(errors), 'unknown')
        for bad in (good[:-1], good+good, b'private-marker'+good, line(b'private-marker'),
                    line(known+b'-suffix'), line(known.upper()), good+b'x'*8193,
                    good.replace(b'cause=powershell', b'cause=private-marker'), good.replace(b'line=3', b'line=private-marker'),
                    good.replace(b'retained-service-open', b'stores'), good.replace(b'source=unknown', b'source=private-marker')):
            self.assertEqual(fixture.owner_refusal(io.BytesIO(bad)), 'unknown')

    def test_controller_refusal_formatter_crosses_the_actual_error_pipe(self):
        # The root must recognize real PowerShell throw sites on both runners.
        command = '''
$ErrorActionPreference='Stop'
. ./eng/pilot/NativePairFailure.ps1
. ./eng/pilot/ImmuDataRoundtripPolicy.ps1
. ./tests/Fleetory.Tools.Tests/NativePairFixture.ps1
foreach($name in ([Console]::In.ReadToEnd() | ConvertFrom-Json)){
    try{
        if($name.StartsWith('observed-client-',[StringComparison]::Ordinal)){Assert-Pair $false $name}
        else{Assert-ImmuData $false $name}
    }catch{
        [Console]::Error.WriteLine((Format-NativePairFailure $_ 'retained-service-open' 1 'unclassified'))
    }
}
'''
        labels = fixture._OWNER_REFUSALS
        rejected = ('private-marker', labels[0].upper(), labels[0]+'-private-marker')
        reply = subprocess.run([shutil.which('pwsh'), '-NoProfile', '-NoLogo', '-NonInteractive', '-Command', command],
                               input=json.dumps(labels+rejected).encode('ascii'), capture_output=True,
                               timeout=15, check=False, cwd=fixture.REPO)
        self.assertEqual(reply.returncode, 0)
        self.assertFalse(reply.stdout)
        self.assertFalse(b'private-marker' in reply.stderr.lower())
        results = [fixture.owner_refusal(io.BytesIO(line)) for line in reply.stderr.splitlines(keepends=True)]
        self.assertEqual(results, [*labels, *(['unknown']*len(rejected))])

    def test_expired_observation_never_reads_or_accepts_existing_frame(self):
        with patch.object(fixture, 'frames', side_effect=AssertionError):
            with self.assertRaises(TimeoutError):
                fixture.wait_frame(None, 'owner', lambda: False, time.monotonic())

    def test_duplicate_partial_or_oversized_proof_never_counts_as_terminal(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'proof'
            valid = b'{"schema":"owner"}\n'
            for packet, error in ((valid*2, ValueError), (valid[:8], RuntimeError), (valid+b' '*8388608, ValueError)):
                path.write_bytes(packet)
                with self.assertRaises(error):
                    fixture.wait_frame(path, 'owner', lambda: True, time.monotonic()+5)

    def test_held_executable_description_cannot_upgrade_authority_or_choose_io(self):
        import copy
        valid=dict(schema='fleetory.native-docker-executable-binding.v1',
            path=str(Path.cwd()/'generated-public-client'),sha256='a'*64,bytes=4096,
            originAuthenticated=False,cleanupAuthorized=False,fullRuntimeInventoryVerified=False)
        record = {key: valid[key] for key in ('path', 'bytes', 'sha256')}
        with patch.object(Path,'open') as opened, patch.object(fixture.subprocess,'run') as native:
            fixture.require_executable_binding(valid, True, record)
            fixture.require_executable_binding(None, False, record)
            for key,value in [('schema','other'),('path','relative'),('sha256','a'*63),('bytes',True),
                    ('bytes',0),('bytes',67108865),('originAuthenticated',True),('cleanupAuthorized',0),
                    ('fullRuntimeInventoryVerified',True),('unlisted',False)]:
                changed=copy.deepcopy(valid);changed[key]=value
                with self.subTest(key=key,value=value),self.assertRaises(ValueError):
                    fixture.require_executable_binding(changed, True, record)
            with self.assertRaises(ValueError):fixture.require_executable_binding(valid, False, record)
            with self.assertRaises(ValueError):fixture.require_executable_binding(None, True, record)
            for change in (dict(path=str(Path.cwd()/'other')), dict(sha256='b'*64), dict(bytes=1)):
                with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'differs'):
                    fixture.require_executable_binding(valid, True, record | change)
            for bad in (None, {}, record | dict(bytes=True), record | dict(extra=False)):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    fixture.require_executable_binding(None, False, bad)
            opened.assert_not_called();native.assert_not_called()

    def test_candidate_is_measured_once_without_launch_and_rejects_unsafe_sizes(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(subprocess, 'Popen') as launch:
            candidate = Path(directory) / 'inert.exe'
            data = b'generated-only'
            candidate.write_bytes(data)
            self.assertEqual(runtime.measure_docker_candidate(candidate), dict(path=str(candidate.resolve()),
                sha256=hashlib.sha256(data).hexdigest(), bytes=len(data)))
            with self.assertRaises(ValueError):
                runtime.measure_docker_candidate(directory)
            for size in (0, 67108865):
                with candidate.open('wb') as stream:
                    stream.truncate(size)
                with self.subTest(size=size), self.assertRaises(ValueError):
                    runtime.measure_docker_candidate(candidate)
            launch.assert_not_called()

    def test_candidate_drift_at_open_and_during_read_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / 'inert'
            candidate.write_bytes(b'first')
            other = Path(directory) / 'other'
            other.write_bytes(b'other')
            with candidate.open('rb') as stream:
                held = runtime.os.fstat(stream.fileno())
            for sequence in ([other.stat()], [held, other.stat()]):
                with self.subTest(length=len(sequence)), patch.object(runtime.os, 'fstat', side_effect=sequence):
                    with self.assertRaisesRegex(ValueError, 'changed'):
                        runtime.measure_docker_candidate(candidate)

    def test_measurement_cli_rejects_caller_selected_executable(self):
        result = subprocess.run([sys.executable, '-I', '-S', '-B', runtime.__file__,
            '--docker-commitment', sys.executable], capture_output=True, timeout=10, check=False)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b''))

    def test_sql_fault_cannot_enter_non_generated_or_unbound_profiles(self):
        powershell=shutil.which('pwsh')
        self.assertIsNotNone(powershell)
        entry=fixture.REPO/'tests/Fleetory.Tools.Tests/NativeServerPair.Tests.ps1'
        common=[powershell,'-NoLogo','-NoProfile','-NonInteractive','-File',str(entry),'-ControllerFaultPoint','active-sql']
        for arguments,message in (([], 'External SQL fault requires the generated controller owner.'),
                (['-ControllerLossRehearsal'], 'Controller loss is restricted'),
                (['-ControllerLossRehearsal','-OriginalPurpose','-Profile','v2'], 'Controller loss is restricted')):
            with self.subTest(arguments=arguments):
                result=subprocess.run(common+arguments,capture_output=True,timeout=10,check=False)
                self.assertNotEqual(result.returncode,0)
                self.assertIn(message.encode(),result.stderr)
                self.assertNotIn(b'fleetory.native-pair-cleanup',result.stdout)
                self.assertNotIn(b'fleetory.native-owner-controller-arm',result.stdout)


if __name__ == '__main__':
    unittest.main()

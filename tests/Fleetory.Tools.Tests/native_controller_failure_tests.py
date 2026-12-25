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
            'tests/Fleetory.Tools.Tests/NativeServerPair.Tests.ps1',
            'tests/Fleetory.Tools.Tests/private_runtime_fixture.py',
        }
        self.assertEqual(set(fixture.SOURCES), expected)
        self.assertEqual(len(fixture.SOURCES), len(expected))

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

            with patch.object(fixture.time, 'sleep', side_effect=AssertionError):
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

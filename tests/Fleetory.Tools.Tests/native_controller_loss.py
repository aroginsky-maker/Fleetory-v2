"""Generated controller loss; surviving native owner alone retains Docker custody."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import select
import shutil
import subprocess
import sys
import tempfile
import threading
import time

from private_runtime_fixture import private_powershell

REPO = Path(__file__).resolve().parents[2]
SOURCES = ('eng/pilot/PilotNativeProcess.ps1', 'eng/pilot/PilotNativeExecutableLease.ps1',
           'eng/pilot/historical/RetainedControllerPipe.ps1',
           'tests/Fleetory.Tools.Tests/private_runtime_fixture.py',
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
           'eng/pilot/NativePairFailure.ps1')


def require_client_record(value):
    if (type(value) is not dict or set(value) != {'path', 'sha256', 'bytes'}
            or type(value['path']) is not str or not 0 < len(value['path']) <= 32768
            or not Path(value['path']).is_absolute() or '..' in Path(value['path']).parts
            or any(c in value['path'] for c in ('\0', '\r', '\n'))
            or type(value['sha256']) is not str or re.fullmatch('[a-f0-9]{64}', value['sha256']) is None
            or type(value['bytes']) is not int or not 0 < value['bytes'] <= 67108864):
        raise ValueError('Invalid generated Docker client record')


def require_executable_binding(value, active_sql, expected):
    """Compare descriptions only. A pre-work measurement never proves execution."""
    require_client_record(expected)
    if not active_sql:
        if value is not None:
            raise ValueError('Pre-work fault unexpectedly described an executed client')
        return
    flags = ('originAuthenticated', 'cleanupAuthorized', 'fullRuntimeInventoryVerified')
    if (type(value) is not dict or set(value) != {'schema', *expected, *flags}
            or value['schema'] != 'fleetory.native-docker-executable-binding.v1'
            or any(value[k] is not False for k in flags)):
        raise ValueError('Held executable byte description exceeded its scope')
    observed = {key: value[key] for key in expected}
    require_client_record(observed)
    if observed != expected:
        raise ValueError('Observed client differs from generated commitment')


def remaining(deadline, cap):
    seconds=min(cap, deadline-time.monotonic())
    if seconds <= 0:
        raise TimeoutError('Original 660-second worker deadline expired')
    return seconds


def frames(path):
    with path.open("rb") as stream:
        data = stream.read(8388609)
    if len(data) > 8388608:
        raise ValueError('Public fixture output exceeded its bound')
    result = {}
    for line in data.splitlines():
        if not line.startswith(b'{'):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if type(item) is dict and 'schema' in item:
            if item['schema'] in result:
                raise ValueError('Duplicate owner frame')
            result[item['schema']] = item
    return result


# Recognise only fixed markers on the original owner error stream. A
# diagnostic must never become the proof, or publish any field from the log.
_OWNER_LINE = re.compile(
    rb'Native pair failed at retained-service-open; line=[0-9]{1,10}; '
    rb'source=(?:audit-policy|pair-fixture|unknown); cause=powershell; lease=unknown; '
    rb'refusal=([a-z-]{1,64}); exit=-?[0-9]{1,10}; class=[a-z-]{1,32}\. '
    rb'No rows, packet, SQL or credential logged\.\r?\n'
)
_OWNER_REFUSALS = (
    'external-loss-before-native-client-exit', 'controller-original-work-window',
    'controller-target-loss-observed', 'controller-active-sql-client-cancelled',
    'controller-target-late-work-refused', 'controller-host-no-late-native-work',
    'controller-host-active-sql-cancellation', 'controller-final-snapshot-requires-loss',
    'retained-work-window', 'retained-work-window-after-status', 'retained-pg-cleanup',
    'service-peer-exit-unverified', 'service-peer-original-expiry-exit',
    'controller-parent-birth', 'inflight-native-stat', 'inflight-native-live',
    'retained-client-dispatches', 'retained-client-controller-checks', 'retained-host-native-result',
    'retained-host-own-image-removed', 'observed-client-terminal-proof', 'observed-client-terminal-controller',
)


def owner_refusal(errors):
    if errors is None:
        return 'unknown'
    try:
        errors.seek(0)
        raw = errors.read(8193)
    except (OSError, ValueError):
        return 'unknown'
    if len(raw) > 8192 or raw.count(b'Native pair failed at ') != 1:
        return 'unknown'
    match = _OWNER_LINE.match(raw)
    if match:
        for label in _OWNER_REFUSALS:
            if match[1] == label.encode('ascii'):
                return label
    return 'unknown'


def wait_frame(path, schema, has_exited, deadline, *, errors=None):
    while time.monotonic() < deadline:
        found = frames(path).get(schema)
        if found is not None:
            return found
        if has_exited():
            # The owner can flush its proof between the read and exit observation.
            terminal = frames(path)
            if schema in terminal:
                return terminal[schema]
            cleanup = 'fleetory.native-pair-cleanup.v1' in terminal
            raise RuntimeError('Observed process exited without required frame '
                               f'(cleanup frame present={cleanup}, refusal={owner_refusal(errors)})')
        time.sleep(min(.1, max(0, deadline - time.monotonic())))
    raise TimeoutError('Bounded native owner observation expired')


class ExitObservation:
    """Read-only OS handle, never a signal or cleanup authority."""
    def __init__(self, identifier, expected_birth):
        self.handle = None
        if os.name == 'nt':
            self.api = ctypes.WinDLL('kernel32', use_last_error=True)
            self.api.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
            self.api.OpenProcess.restype = ctypes.c_void_p
            self.api.CloseHandle.argtypes = [ctypes.c_void_p]
            self.api.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
            self.api.GetProcessTimes.argtypes = [ctypes.c_void_p] + [ctypes.POINTER(ctypes.c_ulonglong)] * 4
            self.handle = self.api.OpenProcess(0x100000 | 0x1000, False, identifier)
            if not self.handle:
                raise OSError('Owner observation handle unavailable')
            times = [ctypes.c_ulonglong() for _ in range(4)]
            if not self.api.GetProcessTimes(self.handle, *(ctypes.byref(t) for t in times)):
                self.close()
                raise OSError('Owner birth observation unavailable')
            birth = dict(kind='windows-filetime', token=str(times[0].value))
        else:
            self.handle = os.pidfd_open(identifier)
            try:
                data = Path(f'/proc/{identifier}/stat').read_bytes()
                if not 0 < len(data) <= 4096:
                    raise ValueError('Owner stat bound')
                fields = data[data.rindex(b')') + 1:].split()
                if fields[0] in (b'Z', b'X'):
                    raise ValueError('Owner already exited at arm')
                birth = dict(kind='linux-proc-start-ticks', token=fields[19].decode('ascii'))
            except BaseException:
                self.close()
                raise
        if birth != expected_birth:
            self.close()
            raise ValueError('Owner birth differs from arm')
        self.require_live()

    def exited(self, milliseconds=0):
        if self.handle is None:
            raise ValueError('Closed process observation')
        if os.name == 'nt':
            status = self.api.WaitForSingleObject(self.handle, milliseconds)
            if status not in (0, 258):  # WAIT_OBJECT_0 or WAIT_TIMEOUT
                raise OSError('Process wait failed')
            return status == 0
        poll = select.poll()
        poll.register(self.handle, select.POLLIN)
        events = poll.poll(milliseconds)
        if not events:
            return False
        if len(events) != 1 or events[0][0] != self.handle or not (events[0][1] & select.POLLIN):
            raise OSError('Process observation failed')
        return True

    def require_live(self):
        if self.exited():
            self.close()
            raise ValueError('Observed process exited before fault injection')

    def wait(self, seconds):
        if not self.exited(int(seconds * 1000)):
            raise TimeoutError('Owner did not exit')

    def close(self):
        if self.handle is not None:
            if os.name == 'nt':
                self.api.CloseHandle(self.handle)
            else:
                os.close(self.handle)
            self.handle = None


def controller(runtime, active_sql=False):
    child = subprocess.Popen([runtime, '-NoLogo', '-NoProfile', '-NonInteractive', '-File',
        str(REPO/'tests/Fleetory.Tools.Tests/NativeServerPair.Tests.ps1'), '-Python', sys.executable,
        '-Profile', 'v2-retained-service-use', '-PrivateRuntimeChild', '-OriginalPurpose', '-ControllerLossRehearsal',
        *(['-ControllerFaultPoint','active-sql'] if active_sql else [])],
        stdin=subprocess.PIPE, cwd=REPO)
    try:
        requests = queue.Queue()
        threading.Thread(target=lambda: requests.put(sys.stdin.buffer.read(1)), daemon=True).start()
        while child.poll() is None:
            try:
                request = requests.get(timeout=.1)
                break
            except queue.Empty:
                continue
        else:
            return child.returncode
        if request != b'e':
            raise ValueError('Unexpected fixed fault request')
        child.stdin.close()
        child.stdin = None
        return child.wait(timeout=180)
    finally:
        if child.stdin is not None:
            child.stdin.close()
        # Revocation gives the original owner time to run its own finally.
        # Never turn a harness failure into death of the Docker resource creator.
        if child.poll() is None:
            child.wait(timeout=180)


def absence_checks(cleanup, native, image_id, deadline):
    if (type(cleanup) is not dict or type(native) is not dict
            or cleanup.get('cleanupVerified') is not True or cleanup.get('originalInputsRead') is not False):
        raise ValueError('Invalid cleanup evidence')
    fixture = cleanup.get('fixture')
    if type(fixture) is not str or not re.fullmatch(
            r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}', fixture):
        raise ValueError('Invalid fixture identity')
    pair = 'fleetory-native-pair-' + fixture.replace('-', '') + ':fixture'
    aliases = cleanup.get('aliases')
    if (cleanup.get('image') != pair or type(aliases) is not list or len(aliases) != 2
            or any(type(alias) is not str or not re.fullmatch(r'fleetory-native-audit-[a-f0-9]{32}:fixture', alias)
                   for alias in aliases)):
        raise ValueError('Invalid reserved image names')
    ids = cleanup.get('ids')
    if type(ids) is not list or len(ids) != 4:
        raise ValueError('Invalid pair container inventory')
    containers = ids + [native.get('containerId'), native.get('auditContainerId')]
    images = [cleanup.get('imageId'), image_id]
    base_id = native.get('baseImageId')
    if (any(type(value) is not str or not re.fullmatch(r'[a-f0-9]{64}', value) for value in containers)
            or any(type(value) is not str or not re.fullmatch(r'sha256:[a-f0-9]{64}', value)
                   for value in images + [base_id])):
        raise ValueError('Invalid observation target')
    targets = containers + images + [pair] + aliases
    if len(set(targets)) != 11 or len(set(containers + [value[7:] for value in images + [base_id]])) != 9:
        raise ValueError('Unexpected own-resource observation set')

    prefix = ['docker'] + ([] if os.name == 'posix' else ['--context', 'desktop-linux'])
    for kind, names in (('container', containers), ('image', images + [pair] + aliases)):
        for target in names:
            reply = subprocess.run(prefix + [kind, 'inspect', target], capture_output=True,
                                   timeout=remaining(deadline, 15), check=False)
            diagnostic = (rb'(?:Error response from daemon: |Error: )?no such (?:object|' + kind.encode('ascii')
                          + rb'): ' + re.escape(target.encode('ascii')) + rb'\r?\n?')
            if (reply.returncode != 1 or reply.stdout not in (b'', b'[]\n', b'[]\r\n')
                    or not re.fullmatch(diagnostic, reply.stderr, re.IGNORECASE)):
                raise ValueError('Own-resource absence not independently observed')
    base = subprocess.run(prefix + ['image', 'inspect', '--format', '{{.Id}}', native['baseImageId']],
                          capture_output=True, timeout=remaining(deadline,15), check=False)
    if base.returncode or base.stdout.strip().decode('ascii') != native['baseImageId']:
        raise ValueError('Shared base image was not preserved')
    if (REPO/'artifacts'/('native-pair-' + cleanup['fixture'])).exists():
        raise ValueError('Own fixture payload remains')
    return len(targets)


def rehearse(runtime, case, record, deadline):
    pins = {name: hashlib.sha256((REPO/name).read_bytes()).hexdigest() for name in SOURCES}
    proc = None
    observer = None
    client_observer = None
    control = None
    active_sql = case == 'sql-death'
    output_path = record/'stdout.log'
    try:
        control = subprocess.Popen([sys.executable,'-I','-S','-B','-c','import time;time.sleep(660)'],
            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        with output_path.open('xb') as output, (record/'stderr.log').open('x+b') as errors:
            proc = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), '--controller',
                '--powershell', str(runtime), '--case', case], stdin=subprocess.PIPE,
                stdout=output, stderr=errors, cwd=REPO)
            arm = wait_frame(output_path, 'fleetory.native-owner-controller-arm.v1',
                             lambda: proc.poll() is not None, min(deadline, time.monotonic() + 590))
            if arm['controllerPid'] != proc.pid or arm['ownerPid'] == proc.pid or arm['cleanupAuthorized']:
                raise ValueError('Actual controller/owner arm mismatch')
            if arm['controllerImageSha256'] != hashlib.sha256(Path(sys.executable).resolve().read_bytes()).hexdigest():
                raise ValueError('Actual controller image mismatch')
            expected_point='active-sql' if active_sql else 'after-targets'
            if arm['faultPoint'] != expected_point:
                raise ValueError('Fault point differs from the sealed owner context')
            observer = ExitObservation(arm['ownerPid'], arm['ownerBirth'])
            if active_sql:
                if arm['nativeClientPid'] in (arm['ownerPid'],arm['controllerPid']):
                    raise ValueError('Native client identity aliases an owner/controller')
                client_observer = ExitObservation(arm['nativeClientPid'],arm['nativeClientBirth'])
            elif arm['nativeClientPid'] != 0 or arm['nativeClientBirth'] is not None:
                raise ValueError('Pre-work arm unexpectedly carried a native client')
            observer.require_live()
            if client_observer is not None:
                client_observer.require_live()
            if proc.poll() is not None:
                raise ValueError('Actual controller exited before fault injection')
            if case != 'eof':
                proc.kill()
                if proc.wait(timeout=remaining(deadline,10)) == 0:
                    raise ValueError('Killed controller did not report a failure exit')
            else:
                proc.stdin.write(b'e')
                proc.stdin.flush()
            # The killed controller cannot tell us when its surviving owner has finished.
            proof_schema = 'fleetory.native-original-four-service-use-stage.v1'
            proof = wait_frame(output_path, proof_schema, observer.exited,
                               min(deadline, time.monotonic() + 180), errors=errors)
            if client_observer is not None:
                client_observer.wait(remaining(deadline,10))
            observer.wait(remaining(deadline,10))
            if case == 'eof' and proc.wait(timeout=remaining(deadline,10)) != 0:
                raise ValueError('Native owner returned failure')
        terminal = frames(output_path)
        if terminal.get(proof_schema) != proof:
            raise ValueError('Native owner proof changed at exit')
        cleanup = terminal['fleetory.native-pair-cleanup.v1']
        require_executable_binding(proof['nativeDockerExecutable'], active_sql, proof['generatedDockerCommitment'])
        native = proof['case']
        observation = native['externalControllerObservation']
        checks=dict(hostCleanup=proof['cleanupVerified'], externalLoss=proof['externalControllerLossVerified'],
            targetCleanup=native['cleanupVerified'], postgresRemoval=native['ownRemovalCalls']==1,
            auditRemoval=native['ownedAuditRemovalCalls']==1, workScope=(native['nativeWorkDispatches']>0 if active_sql else native['nativeWorkDispatches']==0),
            restores=native['nativePgRestores']==(2 if active_sql else 0), lateRefusal=native['externalControllerLateWorkRefusals']==1,
            lossObserved=observation['lossObserved'], finalParentExit=(case=='eof' or observation['parentExited']))
        failed=[name for name,passed in checks.items() if not passed]
        if failed:
            # Fixed boolean names only; never dump packets, SQL or configuration values.
            raise ValueError('Native fault/cleanup result mismatch: '+','.join(failed))
        if (native['nativeAuditRestored'] != active_sql or native['serverStarted'] or native['independentCreatorDeathCleanupVerified']
                or native['unknownCreateOutcomeRecoveryVerified'] or proof['sourceOriginalFilesRead']
                or proof['fullRuntimeCommandResourceInventoryVerified']):
            raise ValueError('Fault proof exceeded its scope')
        if active_sql:
            flight=native['inFlightSql']
            if not (proof['externalControllerActiveSqlVerified'] and native['externalControllerActiveSqlVerified']
                    and flight['actualQueryActive'] and flight['nativeClientExitVerified'] and native['nativeClientAliveAtExternalLoss']
                    and flight['observationCalls']==flight['lateNativeWorkRefusals']==1
                    and flight['nativeClientPid']==arm['nativeClientPid'] and flight['nativeClientBirth']==arm['nativeClientBirth']
                    and not flight['coordinatorLost'] and not native['postLossDatabaseComparisonVerified']):
                raise ValueError('Actual active SQL/cancelled original client evidence mismatch')
        if control.poll() is not None:
            raise ValueError('Unrelated original control process was not preserved')
        checks = absence_checks(cleanup, native, proof['measuredImageId'], deadline)
        for name, pin in pins.items():
            if hashlib.sha256((REPO/name).read_bytes()).hexdigest() != pin:
                raise ValueError('Measured source changed during fixture')
        result = dict(schema='fleetory.generated-native-controller-rehearsal.v1', case=case, verified=True,
            sourceSha256=pins, arm=arm, ownerProof=proof, cleanup=cleanup, ownerExitObserved=True,
            independentAbsenceChecks=checks, sharedBasePreserved=True, originalInputsOpened=False,
            actualControllerExitCode=proc.returncode, actualControllerExitObserved=(proc.poll() is not None),
            actualActiveSqlObserved=active_sql,originalNativeClientExitObserved=(client_observer is not None),
            unrelatedControlProcessPreserved=True,postLossDatabaseComparisonVerified=False,
            creatorDeathCleanupVerified=False, fullExecutionInventoryVerified=False, phase7Complete=False)

        encoded=json.dumps(result)
        if len(encoded.encode('utf-8'))>32768:
            raise ValueError('Generated controller evidence exceeded its output bound')
        (record/'verified.json').write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')
        print(encoded)
    finally:
        if client_observer is not None:
            client_observer.close()
        if control is not None and control.poll() is None:
            control.kill();control.wait(timeout=10)
        if observer is not None:
            observer.close()
        if proc is not None:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
            proc.stdin.close()


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--powershell', required=True)
    parser.add_argument('--case', choices=('eof', 'death', 'sql-death'), required=True)
    parser.add_argument('--controller', action='store_true')
    parser.add_argument('--record', type=Path)
    args = parser.parse_args()
    if args.controller:
        return controller(args.powershell,active_sql=args.case=='sql-death')
    deadline=time.monotonic()+660
    root = Path(tempfile.mkdtemp(prefix='fleetory-controller-owner-')).resolve(strict=True)
    parent = Path(tempfile.gettempdir()).resolve(strict=True)
    identity = root.stat()
    try:
        runtime = private_powershell(args.powershell, root)
        record = root
        if args.record is not None:
            args.record.mkdir(exist_ok=False)
            record = args.record
        rehearse(runtime, args.case, record, deadline)
    except BaseException:
        # The owner may still be unwinding. Do not delete its selected runtime.
        print('PUBLIC CONTROLLER FAILURE LEDGER RETAINED: '+str(root), file=sys.stderr)
        raise
    current = root.stat()
    if (root.parent != parent or root.is_symlink() or not root.name.startswith('fleetory-controller-owner-')
            or (current.st_dev, current.st_ino) != (identity.st_dev, identity.st_ino)):
        raise ValueError('Own public runtime cleanup identity changed')
    shutil.rmtree(root)
    return 0


if __name__ == '__main__':
    sys.exit(main())

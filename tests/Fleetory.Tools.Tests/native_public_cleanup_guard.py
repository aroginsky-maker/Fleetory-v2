"""Actual Docker expiry/death/foreign-ID/restart cases for fixed public workers only."""
from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import sys
import tempfile
import time
import uuid
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'eng/pilot'))
import audit_public_cleanup_guard as guard
from native_creator_loss import creator_loss

ROOT=Path(__file__).resolve().parents[2]


def absent(docker,identifier):
    return docker._call(['container','ls','-a','--no-trunc','--filter','id='+guard._identifier(identifier),'--format','{{.ID}}'])==b''


def await_absent(docker,identifier,deadline):
    while not absent(docker,identifier):
        guard.packet.require(time.monotonic()<deadline);time.sleep(0.1)


def run():
    outcomes=[]
    python=Path(sys.executable).resolve(strict=True);docker_path=Path(shutil.which('docker') or '').resolve(strict=True)
    pins={name:guard.H((ROOT/name).read_bytes()) for name in guard.SOURCES}
    with tempfile.TemporaryDirectory(prefix='fleetory-public-guard-') as temp,ExitStack() as held:
        executable=held.enter_context(guard.process.PinnedFile(python,guard.H(python.read_bytes()),True))
        docker_pin=held.enter_context(guard.process.PinnedFile(docker_path,guard.H(docker_path.read_bytes()),True))
        docker=guard.native._Docker(docker_pin)
        def owner():
            nonce=str(uuid.uuid4());root=Path(temp)/nonce;root.mkdir(mode=0o700)
            value=guard.PublicCleanupGuard(ROOT,root,nonce,python,executable.digest,docker_path,docker_pin.digest,pins)
            return value,root,nonce
        for case in ('lease-expired','controller-exited'):
            value,root,nonce=owner()
            with value:
                receipt=value.create()
                if case=='controller-exited':value._controller.fence.terminate()
                result=value.cleanup()
                guard.packet.require(result['reason']==case and result['actualCleanupExecuted'] and absent(docker,receipt['containerId']))
                try:value.cleanup()
                except OSError:pass
                else:raise ValueError('Cleanup replay unexpectedly accepted.')
            before={p.name:guard.H(p.read_bytes()) for p in root.iterdir()}
            try:guard.PublicCleanupGuard(ROOT,root,nonce,python,executable.digest,docker_path,docker_pin.digest,pins)
            except OSError:pass
            else:raise ValueError('Start replay unexpectedly accepted.')
            guard.packet.require(before=={p.name:guard.H(p.read_bytes()) for p in root.iterdir()})
            outcomes.append(dict(case=case,result=result,restartAndCleanupReplayRefused=True))
        victim,_,_=owner();sentinel,_,_=owner()
        with victim,sentinel:
            victim_receipt=victim.create();foreign=sentinel.create()
            foreign_raw=docker._call(['container','inspect','--format',guard.FORMAT,foreign['containerId']])
            call=victim._docker._call;removals=[]
            def substituted(args):
                if args[:2]==['container','inspect']:return foreign_raw
                if args[:2]==['container','rm']:removals.append(args)
                return call(args)
            with patch.object(victim._docker,'_call',side_effect=substituted):
                try:victim.cleanup()
                except ValueError:pass
                else:raise ValueError('Foreign observation accepted.')
            guard.packet.require(not removals)
            try:victim.cleanup()
            except OSError:pass
            else:raise ValueError('Failed cleanup retried.')
            after=docker._call(['container','inspect','--format',guard.FORMAT,foreign['containerId']])
            guard.packet.require(after==foreign_raw and not absent(docker,victim_receipt['containerId']))
            sentinel.cleanup()
            outcomes.append(dict(case='foreign-observation',foreignContainerUntouched=True,cleanupCalls=0,failedAttemptConsumed=True))
        outcomes.append(creator_loss(docker,executable,pins))
        await_absent(docker,victim_receipt['containerId'],time.monotonic()+40)
        guard.packet.require(all((ROOT/name).is_file() and guard.H((ROOT/name).read_bytes())==digest for name,digest in pins.items()))
    return dict(schema='fleetory.actual-fixed-public-cleanup-proof.v1',verified=True,cases=outcomes,sourcePins=pins,
        sourcePinsSha256=guard.H(guard.C(pins)),allOwnedTestContainersAbsent=True,originalInputsRead=False,
        originalPrivatePkiUsed=False,sourceVpsAccessed=False,retainedPublicationIntegrationVerified=False,
        dockerDaemonFailureCleanupVerified=False,fullSystemRecoveryVerified=False,phase7Complete=False)


if __name__=='__main__':print('ACTUAL PUBLIC GUARD PASS: '+json.dumps(run(),sort_keys=True))

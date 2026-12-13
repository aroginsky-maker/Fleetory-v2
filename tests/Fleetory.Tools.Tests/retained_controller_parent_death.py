from pathlib import Path
import argparse,json,queue,subprocess,sys,threading
from native_controller_loss import ExitObservation

parser=argparse.ArgumentParser(allow_abbrev=False)
parser.add_argument('--repository',required=True)
parser.add_argument('--powershell',required=True)
parser.add_argument('--parent',action='store_true')
points=('natural','before-read','after-read')
parser.add_argument('--point', choices=points)
args=parser.parse_args()
if args.parent:
    child=subprocess.Popen([args.powershell,'-NoProfile','-NonInteractive','-File',str(Path(__file__).with_name('RetainedControllerParentProbe.ps1')),
        '-Repository',args.repository,'-Python',str(Path(sys.executable).resolve()),'-Point',args.point],stdin=subprocess.PIPE)
    # Root kills this actual process; owner stdout remains connected directly to root.
    sys.stdin.buffer.read(1)
    raise RuntimeError('Unexpected live parent input')


def observe(point):
    parent=subprocess.Popen([sys.executable,str(Path(__file__).resolve()),'--parent','--repository',args.repository,'--powershell',args.powershell,'--point',point],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        lines=queue.Queue(maxsize=4)
        def read_results():
            with parent.stdout as stream:
                for line in stream:
                    lines.put_nowait(line)
            lines.put_nowait(b'')
        reader=threading.Thread(target=read_results,daemon=True)
        reader.start()
        arm=json.loads(lines.get(timeout=20))
        assert arm['controllerPid']==parent.pid and arm['ownerPid']!=parent.pid
        if point!='natural':
            assert lines.get(timeout=5).strip()==b'in-birth-read'
        assert parent.poll() is None
        observer=ExitObservation(parent.pid,arm['controllerBirth'])
        try:
            observer.require_live()
            parent.kill();parent.wait(timeout=5)
            observer.wait(1)
            assert observer.exited()
        finally:
            observer.close()
        assert parent.returncode!=0
        payload=lines.get(timeout=10)
        if not payload:
            diagnostic=parent.stderr.read(4096)
            category='live-birth-refusal' if b'inflight-native-live' in diagnostic else 'missing-proof'
            raise RuntimeError(f'Parent probe {point} exited without evidence ({category})')
        result=json.loads(payload)
        assert lines.get(timeout=5)==b''
        reader.join(timeout=1)
        assert not reader.is_alive()
        assert result['point']==point and result['liveErrorsPreserved'] and result['lateWorkRefused']
        assert result['schema']=='fleetory.parent-death-observation-diagnostic.v1'
        assert result['early']['lossObserved'] and result['late']['lossObserved']
        assert result['heldParentWaitReturned'] and result['late']['parentExited']
        assert result['early']['lossKind']==result['late']['lossKind']
        assert not result['nativeResourcesCreated']
        print(json.dumps(dict(actualParentExitCode=parent.returncode,diagnostic=result)))
        assert not parent.stderr.read(), 'Unexpected child diagnostics'
    finally:
        if parent.poll() is None:parent.kill();parent.wait(timeout=5)
        parent.stdin.close();parent.stderr.close()


for mode in points:
    observe(mode)

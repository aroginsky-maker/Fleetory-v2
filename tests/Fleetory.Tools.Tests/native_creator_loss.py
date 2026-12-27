"""Observe fixed public creator exits. Only the sentinel retains an explicit removal path."""
from contextlib import ExitStack
import ctypes
import os
from pathlib import Path
import sys
import time
from types import SimpleNamespace
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'eng/pilot'))
import audit_public_cleanup_guard as guard
from creator_loss_fault import FAULTS
from native_audit_resource_binding import NativeBinding

require = guard.packet.require
SOURCE_FILES = ('native_creator_loss.py', 'creator_loss_fault.py', 'native_public_cleanup_guard.py',
                'native_audit_resource_binding.py', 'audit_backend_binding_tests.py', 'recovery_isolation_tests.py')
EVENT_FORMAT = ('{"action":{{json .Action}},"id":{{json .Actor.ID}},"ns":{{.TimeNano}},'
                '"nonce":{{json (index .Actor.Attributes "fleetory.public.guard.nonce")}},'
                '"name":{{json (index .Actor.Attributes "name")}},"exit":{{json (index .Actor.Attributes "exitCode")}}}')


def check_events(raw, nonce, identifier, opened, killed, closed):
    """Validate the entire observed lifecycle, including clean exit after creator death."""
    name = guard._name(nonce)
    require(all(type(t) is int for t in (opened, killed, closed)))
    require(0 < opened < killed < closed and closed - opened <= 75_000_000_000)
    require(type(raw) is bytes and len(raw) <= 8192)
    if identifier is None:
        require(raw == b'')
        return []
    guard._identifier(identifier)
    lines = raw.split(b'\n')
    require(len(lines) == 5 and not lines[-1] and b'\r' not in raw)
    stamps = []
    for line, action in zip(lines, ('create', 'start', 'die', 'destroy')):
        item = guard.packet.strict_json(line, 2048)
        require(type(item) is dict and type(item.get('ns')) is int)
        stamp = item['ns']
        require(item == dict(id=identifier, nonce=nonce, name=name, ns=stamp,
                             exit='0' if action == 'die' else '', action=action))
        stamps.append(stamp)
    created, started, died, destroyed = stamps
    require(opened <= created < started < killed < died < destroyed <= closed)
    require(died - started >= 29_000_000_000)
    return stamps


class Observer:
    """Only filtered reads of this rehearsal. An observed ID never enters a removal list."""
    def __init__(self, client, deadline):
        self._client = client
        self.deadline = deadline
        self.reads = 0

    def _read(self, args):
        left = int(self.deadline - time.monotonic())
        require(left > 0)
        self.reads += 1
        data = self._client._execute(args, b'', min(8, left), 8192)
        require(time.monotonic() < self.deadline)
        return data

    def listed(self, nonce):
        return self._inventory('label=fleetory.public.guard.nonce=' + guard.packet.identity(nonce))

    def _inventory(self, selector):
        return self._read(['container', 'ls', '-a', '--no-trunc', '--filter', selector, '--format', '{{.ID}}'])

    def absent(self, identifier):
        return self._inventory('id=' + guard._identifier(identifier)) == b''

    def observe(self, receipt):
        raw = self._read(['container', 'inspect', '--format', guard.FORMAT, guard._identifier(receipt['containerId'])])
        return guard._observation(raw, receipt)

    def events(self, nonce, opened, closed):
        return self._read(['events', '--since', str(opened // 10**9), '--until', str(closed // 10**9 + 1),
                           '--filter', 'type=container', '--filter', 'label=fleetory.public.guard.nonce=' +
                           guard.packet.identity(nonce), '--format', EVENT_FORMAT])


def check_frame(frame, stage, nonce, creator, digest):
    require(stage in (*FAULTS, 'ready'))
    if stage == 'ready':
        guard.packet.keys(frame, 'schema nonce containerId name imageId labels createReplySha256 createStartedNs '
                                 'createFinishedNs controller supervisor sourcePinsSha256')
    else:
        guard.packet.keys(frame, 'nonce stage supervisor controller sourcePinsSha256 receipt')
        require(frame['stage'] == stage)
    guard.identity.protocol._identity(frame['controller'])
    guard.identity.protocol._identity(frame['supervisor'])
    require(frame['nonce'] == nonce and frame['sourcePinsSha256'] == digest and frame['supervisor'] == creator)
    require(frame['controller']['pid'] not in (creator['pid'], os.getpid()))
    if stage in ('pre-dispatch', 'lost-reply'):
        require(frame['receipt'] is None)


def check_target(observer, frame, stage, image, opened):
    nonce = frame['nonce']
    selection = observer.listed(nonce)
    if stage == 'pre-dispatch':
        require(selection == b'')
        return None
    identifier = guard._identifier(selection[:64].decode('ascii'))
    require(selection == identifier.encode('ascii') + b'\n')
    labels = {'fleetory.public.guard.nonce': nonce, 'fleetory.public.guard.profile': guard.PURPOSE,
              'fleetory.public.guard.source': frame['sourcePinsSha256'],
              'fleetory.public.guard.controller': guard.H(guard.C(frame['controller'])),
              'fleetory.public.guard.supervisor': guard.H(guard.C(frame['supervisor']))}
    observed = dict(containerId=identifier, name=guard._name(nonce), imageId=image, labels=labels,
                    createStartedNs=opened, createFinishedNs=time.time_ns())
    if stage != 'lost-reply':
        receipt = frame if stage == 'ready' else frame['receipt']
        require(type(receipt) is dict)
        start, end = receipt.get('createStartedNs'), receipt.get('createFinishedNs')
        require(type(start) is int and type(end) is int and opened <= start <= end <= observed['createFinishedNs'])
        observed.update(createStartedNs=start, createFinishedNs=end)
        expected = dict(observed, schema='fleetory.fixed-public-guard-receipt.v1', nonce=nonce,
                        createReplySha256=guard.H(selection), controller=frame['controller'],
                        supervisor=frame['supervisor'], sourcePinsSha256=frame['sourcePinsSha256'])
        if stage == 'before-ready':
            expires = receipt.get('leaseExpiresNs')
            require(type(expires) is int and end <= expires - guard.LEASE_NS <= time.time_ns())
            expected.update(status='OWN_CREATE_RECEIPT_RECORDED', leaseExpiresNs=expires)
        require(receipt == expected)
    observer.observe(observed)
    return observed


def records(frame, stage, *, live=False):
    nonce = frame['nonce']
    root = ROOT / 'artifacts' / ('public-cleanup-' + nonce)
    require(root.resolve(strict=True) == root)
    expected = {'start': dict(schema='fleetory.fixed-public-guard-start.v1', nonce=nonce, purpose=guard.PURPOSE,
                              status='START_CONSUMED', supervisor=frame['supervisor'], sourcePinsSha256=frame['sourcePinsSha256'])}
    if stage == 'ready':
        expected['ready'] = dict(frame, status='OWN_CREATE_RECEIPT_RECORDED')
    require({p.name for p in root.iterdir()} == {guard._ledger(k, nonce) for k in expected})
    hashes = {}
    for name, fields in expected.items():
        path = root / guard._ledger(name, nonce)
        info = path.lstat()
        require(guard.process.files.regular_single_file(info) and 0 < info.st_size <= 8192)
        # Windows keeps the live claim exclusively open. Preserve that sharing
        # policy, compare file identity and read exact contents only after exit.
        hashes[name] = (info.st_dev, info.st_ino, info.st_size)
        if live:
            continue
        with path.open('rb') as stream:
            raw = stream.read(8193)
        actual = guard.packet.strict_json(raw, 8192)
        if name == 'ready':
            expires = actual.pop('leaseExpiresNs', None)
            require(type(expires) is int and fields['createFinishedNs'] <= expires - guard.LEASE_NS <= time.time_ns())
        require(actual == fields)
        hashes[name] += (guard.H(raw),)
    return hashes


def read_frame(pumps, deadline):
    while b'\n' not in pumps.stdout:
        require(time.monotonic() < deadline and not pumps.errors and not pumps.stderr)
        time.sleep(0.01)
    raw = bytes(pumps.stdout)
    require(raw.endswith(b'\n') and raw.count(b'\n') == 1)
    frame = guard.packet.strict_json(raw, 8192)
    require(raw in (guard.C(frame) + b'\n', guard.C(frame) + b'\r\n'))
    return frame, raw


def check_peer(peer, creator, fence):
    if os.name == 'nt':
        member = peer.api.BOOL()
        query = peer.kernel.IsProcessInJob
        query.argtypes = [peer.api.HANDLE, peer.api.HANDLE, ctypes.POINTER(peer.api.BOOL)]
        query.restype = peer.api.BOOL
        require(query(peer.handle, fence.handle, ctypes.byref(member)) and member.value)
    else:
        info = peer.platform.process_fields(peer.pid)
        require(info['parent'] == creator['pid'] and info['session'] == info['group'] == peer.pid)


def interrupt(stage, observer, executable, cli, digest, image):
    deadline = observer.deadline
    nonce = str(uuid.uuid4())
    require(observer.listed(nonce) == b'')
    if stage == 'ready':
        args = (str(ROOT / 'eng/pilot/Run-PublicCleanupGuard.py'), nonce)
    else:
        require(stage in FAULTS)
        args = (str(Path(__file__).with_name('creator_loss_fault.py')), nonce, stage)
    command = SimpleNamespace(executable=executable, arguments=('-I', '-B', *args), directory=ROOT,
                              env=guard.process.environment(executable, (cli,)))
    child = fence = pumps = peer = None
    opened = time.time_ns()
    try:
        require(time.monotonic() + 15 < deadline)
        child = guard.process._spawn(command)
        fence = guard.process._create_fence(child)
        creator = guard._process_identity(fence.identity(child, executable))
        pumps = guard.process._Pumps(child, b'')
        pumps.start()
        frame, original = read_frame(pumps, min(deadline, time.monotonic() + 15))
        check_frame(frame, stage, nonce, creator, digest)
        expected = frame['controller']
        peer = (guard.identity._WindowsPeer if os.name == 'nt' else guard.identity._LinuxPeer)(expected['pid'], executable)
        require(peer.live_identity() == expected)
        check_peer(peer, creator, fence)
        target = check_target(observer, frame, stage, image, opened)
        before = records(frame, stage, live=True)
        require(guard._process_identity(fence.identity(child, executable)) == creator and peer.live_identity() == expected)
        require(time.monotonic() < deadline)
        # Only the held creator job/unreaped group is signalled. Never a PID supplied by the peer.
        ended, failure = guard.process._finish_owned(child, fence, pumps)
        code = child.returncode
        child = fence = None
        require(failure is None and ended['noRunningMembersVerified'] and code == (1 if os.name == 'nt' else -9))
        killed = time.time_ns()
        until = min(deadline, time.monotonic() + 5)
        while not peer.exited():
            require(time.monotonic() < until)
            time.sleep(0.01)
        require(not pumps.errors and not pumps.stderr and bytes(pumps.stdout) == original)
        if target is not None:
            observer.observe(target)
        ledger = records(frame, stage)
        require({name: row[:3] for name, row in ledger.items()} == before)
        return dict(stage=stage, frame=frame, ledger=ledger, target=target, opened=opened, killed=killed, code=code)
    finally:
        if peer is not None:
            peer.close()
        if child is not None:
            guard.process._finish_owned(child, fence, pumps)


def finish_observation(observer, item):
    stage, frame, target = item['stage'], item['frame'], item['target']
    nonce = frame['nonce']
    identifier = target['containerId'] if target else None
    require(time.monotonic() < observer.deadline and observer.listed(nonce) == b'')
    if target:
        require(observer.absent(identifier))
    closed = time.time_ns()
    raw = observer.events(nonce, item['opened'], closed)
    stamps = check_events(raw, nonce, identifier, item['opened'], item['killed'], closed)
    require(records(frame, stage) == item['ledger'] and time.monotonic() < observer.deadline)
    return dict(stage=stage, nonce=nonce, observedContainerId=identifier, creator=frame['supervisor'],
                controller=frame['controller'], creatorExit=item['code'], controllerExitObserved=True,
                creatorExitObservedNs=item['killed'], observationOpenedNs=item['opened'], observationClosedNs=closed,
                eventTimesNs=stamps, eventBytesSha256=guard.H(raw), recordsSha256={k: v[3] for k, v in item['ledger'].items()},
                liveAfterCreatorExit=bool(target), passiveRemovalObserved=bool(stamps),
                nativeReplyAdmitted=stage in ('before-ready', 'ready'), dispatchReached=stage != 'pre-dispatch',
                creatorCleanupConfirmed=False, unknownCreateRecovered=False)


class _Sentinel(NativeBinding):
    """Separate existing 120-second control profile with the pinned local client."""
    def __init__(self, docker):
        super().__init__()
        self._client = docker

    def call(self, args, data=None, timeout=30):
        require(data is None)
        return self._client._call(args)


def creator_loss(docker, executable, pins):
    started = time.monotonic()
    deadline = started + 75
    base = ['image', 'inspect', '--format', '{{.Id}}', guard.container.IMAGE]
    image = guard.container.image_id(docker._call(base).decode('ascii').strip())
    digest = guard.H(guard.C(pins))
    observer = Observer(docker, deadline)
    sentinel = _Sentinel(docker)
    nonce = str(uuid.uuid4())
    intent = dict(imageId=image, name=guard.container.container_name(nonce), labels=guard.container.labels(nonce, digest),
                  openedNs=time.time_ns())
    intent['expiresNs'] = intent['openedNs'] + guard.container.WINDOW_NS
    with ExitStack() as stack:
        sources = []
        for name in SOURCE_FILES:
            path = Path(__file__).with_name(name).resolve(strict=True)
            sources.append(stack.enter_context(guard.process.PinnedFile(path, guard.H(path.read_bytes()))))
        with sentinel.started(intent) as control:
            before = sentinel.observed(control)
            guard.container.observation(guard.C(before), intent, control, time.time_ns())
            attempts = [interrupt(stage, observer, executable, docker.pinned, digest, image) for stage in (*FAULTS, 'ready')]
            identifiers = [row['target']['containerId'] for row in attempts if row['target']]
            require(len(identifiers) == 3 and len(set([control, *identifiers])) == 4)
            require(sentinel.observed(control) == before)
            # All three short-lived targets expire concurrently. Never remove them.
            expiry = min(deadline, time.monotonic() + 40)
            for row in attempts:
                while observer.listed(row['frame']['nonce']):
                    require(time.monotonic() < expiry)
                    time.sleep(0.2)
            proofs = [finish_observation(observer, row) for row in attempts]
            require(sentinel.observed(control) == before)
        require(sentinel.listed_id(control) == [] and docker._call(base) == image.encode('ascii') + b'\n')
        for source in sources:
            source.check()
        require(time.monotonic() < deadline)
        return dict(case='guardian-killed', containerId=identifiers[-1], actualGuardianKilled=True,
                    actualControllerExited=True, fixedWorkerPassiveAutoExpiryAfterGuardianDeathVerified=True,
                    cleanupExecutorRan=False, consumedStartAndReceiptRetained=True, boundaries=proofs,
                    controlContainerId=control, sentinelPreserved=True, sentinelExplicitCleanupVerified=True,
                    sharedImageId=image, sharedBasePreserved=True, testSources={s.path.name: s.digest for s in sources},
                    observerReads=observer.reads, observerTargetRemovals=0,
                    elapsedMs=int((time.monotonic() - started) * 1000), pairedServiceCreatorDeathVerified=False)

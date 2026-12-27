"""Read-only sampling and offline verification using one monotonic clock."""
from dataclasses import dataclass
from time import monotonic_ns
from uuid import UUID

from fresh_server_pair import PairError, digest, hex_value, identity, require, strict_json
from native_pair_expiry import Pair, SLEEP_NS, WORK_NS
from native_service_events import measure_services, service_event_args


@dataclass(frozen=True)
class LifetimeSample:
    # Single projected JSON records, without the line terminator.
    start_event: bytes
    received_ns: int
    requested_ns: int
    running_reply: bytes
    completed_ns: int


def _record(raw):
    try:
        return strict_json(raw, 2048)
    except (ValueError, RecursionError, OverflowError):
        raise PairError('Invalid lifetime record.') from None


@dataclass(frozen=True)
class StartReceipt:
    role: str
    start_event: bytes
    received_ns: int


@dataclass(frozen=True)
class _StartWindow:
    opened: int
    closed: int


def _line(raw):
    require(type(raw) is bytes and 1 < len(raw) <= 2049 and raw.endswith(b'\n'))
    require(b'\r' not in raw and raw.count(b'\n') == 1)
    return raw[:-1]


def _start(role, session, raw):
    require(role in ('journal', 'audit'))
    event = _record(raw)
    require(type(event) is dict and type(event.get('ns')) is int and 0 < event['ns'] < 2**63)
    name = 'fleetory-native-' + role + '-' + session.replace('-', '')
    expected = dict(id=hex_value(event.get('id')), nonce=session, name=name)
    require(event == dict(expected, action='start', ns=event['ns'], exit='', exec=''))
    return expected, event['ns']


def capture_start(role, session, opened_wall_ns, read_line):
    """Arm one bounded reader per role before launch. Return on the complete start line."""
    require(UUID(identity(session)).version == 4)
    require(type(opened_wall_ns) is int and 0 < opened_wall_ns < 2**63 - WORK_NS)
    window = _StartWindow(opened_wall_ns, opened_wall_ns + WORK_NS - 1)
    # Container session labels are role-specific and distinct from the image build label.
    args = service_event_args(role, session, window)
    args[-2:-2] = ['--filter', 'event=start']
    raw = read_line(args)
    received = monotonic_ns()
    require(type(received) is int and 0 < received < 2**63 - SLEEP_NS)
    line = _line(raw)
    _, stamp = _start(role, session, line)
    require(window.opened <= stamp <= window.closed)
    return StartReceipt(role, line, received)


def capture_running(pair, receipt, read_line):
    """The caller schedules this read. Never wait here or derive a target from a label."""
    require(type(pair) is Pair and type(receipt) is StartReceipt)
    pair.check()
    require(type(receipt.received_ns) is int and 0 < receipt.received_ns < 2**63 - SLEEP_NS)
    target, _ = _start(receipt.role, pair.session, receipt.start_event)
    identifier = pair.postgres if receipt.role == 'journal' else pair.audit
    require(target['id'] == identifier)
    key = 'fleetory.native-' + receipt.role + '.session'
    template = ('{"id":{{json .Id}},"nonce":{{json (index .Config.Labels "' + key + '")}},'
                '"name":{{json (slice .Name 1)}},"running":{{json .State.Running}}}')
    args = ['container', 'inspect', '--format', template, identifier]
    requested = monotonic_ns()
    require(type(requested) is int and receipt.received_ns + SLEEP_NS <= requested < 2**63)
    raw = read_line(args)
    completed = monotonic_ns()
    require(type(completed) is int and requested < completed < 2**63)
    reply = _line(raw)
    _running(reply, target)
    return LifetimeSample(receipt.start_event, receipt.received_ns, requested, reply, completed)


def _running(raw, target):
    reply = _record(raw)
    require(type(reply) is dict and reply.get('running') is True)
    require(reply == dict(target, running=True))


def verify_lifetimes(pair, window, pg_bytes, audit_bytes, *, opened_ns, samples,
                     runtime_starts_ns, expected_exec_counts, expected_exit_codes=None,
                     daemon_indices=(0, 0)):
    """Use the trial's monotonic opening and samples in journal, audit order.

    Record receipt after reading the complete start event. Timestamp immediately
    before requesting fresh running state and after receiving the full reply.
    The reply projects id, nonce, name and running from the same container.
    """
    proof = measure_services(
        pair, window, pg_bytes, audit_bytes, runtime_starts_ns=runtime_starts_ns,
        expected_exec_counts=expected_exec_counts, expected_exit_codes=expected_exit_codes,
        daemon_indices=daemon_indices, scheduled=True)
    require(proof['passed'] is True)
    require(type(opened_ns) is int and 0 < opened_ns < 2**63 - window.observed_ns)
    closed_ns = opened_ns + window.observed_ns
    require(type(samples) is tuple and len(samples) == 2)
    bounds = {}
    for role, label, identifier, sample in zip(
            ('postgres', 'audit'), ('journal', 'audit'), (pair.postgres, pair.audit), samples):
        require(type(sample) is LifetimeSample)
        require(all(type(t) is int for t in
                    (sample.received_ns, sample.requested_ns, sample.completed_ns)))
        require(opened_ns <= sample.received_ns <= opened_ns + window.active_ns < sample.requested_ns <
                sample.completed_ns <= closed_ns)
        elapsed = sample.requested_ns - sample.received_ns
        require(elapsed >= SLEEP_NS)

        require(sample.start_event == (pg_bytes if role == 'postgres' else audit_bytes).split(b'\n', 2)[1])
        target, stamp = _start(label, pair.session, sample.start_event)
        require(target['id'] == identifier and stamp == proof['eventTimesNs'][role][1])
        _running(sample.running_reply, target)
        bounds[role] = elapsed

    return dict(proof, monotonicLowerBoundNs=bounds,
                eventBytesSha256=[digest(pg_bytes), digest(audit_bytes)])

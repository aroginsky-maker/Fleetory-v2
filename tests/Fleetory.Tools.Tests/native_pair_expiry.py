"""Read-only Docker evidence for a generated PostgreSQL / immudb creator-loss trial."""
from dataclasses import dataclass
import uuid

from fresh_server_pair import digest, hex_value, identity, require, strict_json


WORK_NS = 75_000_000_000
SLEEP_NS = 3_300_000_000_000
SECOND = 1_000_000_000


@dataclass(frozen=True)
class Pair:
    session: str
    postgres: str
    audit: str

    def check(self):
        require(uuid.UUID(identity(self.session)).version == 4)
        require(hex_value(self.postgres) != hex_value(self.audit))


@dataclass(frozen=True)
class Window:
    """Wall times bracket the fault. Elapsed intervals come from a monotonic clock."""
    opened: int
    before: int
    killed: int
    after: int
    closed: int
    active_ns: int
    observed_ns: int

    def check(self):
        times = (self.opened, self.before, self.killed, self.after, self.closed,
                 self.active_ns, self.observed_ns)
        require(all(type(t) is int and 0 < t < 2**63 for t in times))
        require(self.opened < self.before < self.killed < self.after < self.closed)
        require(self.after - self.opened < WORK_NS and self.active_ns < WORK_NS)
        require(self.closed - self.opened >= SLEEP_NS and self.observed_ns >= SLEEP_NS)


def _events(raw, window, nonce, role, identifier):
    require(type(raw) is bytes and len(raw) <= 8192 and b'\r' not in raw)
    lines = raw.split(b'\n')
    require(len(lines) == 5 and not lines[-1])
    name = 'fleetory-native-' + role + '-' + nonce.replace('-', '')
    stamps = []
    for action, line in zip(('create', 'start', 'die', 'destroy'), lines[:4]):
        entry = strict_json(line, 2048)
        require(type(entry) is dict and type(entry.get('ns')) is int)
        expected = dict(action=action, id=identifier, ns=entry['ns'], nonce=nonce,
                        name=name, exit='0' if action == 'die' else '')
        require(entry == expected)
        stamps.append(entry['ns'])
    created, started, died, destroyed = stamps
    require(window.opened <= created < started < window.before)
    require(window.after < died < destroyed <= window.closed)
    return tuple(stamps)


def _chronology(pair, window, pg_bytes, audit_bytes):
    require(type(pair) is Pair and type(window) is Window)
    pair.check()
    window.check()
    parent = _events(pg_bytes, window, pair.session, 'journal', pair.postgres)
    child = _events(audit_bytes, window, pair.session, 'audit', pair.audit)
    require(parent[1] < child[0])
    return dict(postgres=parent, audit=child)


def verify_events(pair, window, pg_bytes, audit_bytes):
    """Require the full lifetime from each Docker start event."""
    stamps = _chronology(pair, window, pg_bytes, audit_bytes)
    for _, started, died, _ in stamps.values():
        require(died - started >= SLEEP_NS)
    return stamps


def measure_events(pair, window, pg_bytes, audit_bytes, *, runtime_starts_ns):
    """Report both lifetimes. Only Docker event times determine the verdict."""
    stamps = _chronology(pair, window, pg_bytes, audit_bytes)
    require(type(runtime_starts_ns) is tuple and len(runtime_starts_ns) == 2)
    event_durations = {}
    runtime_durations = {}
    lags = {}
    shortfalls = {}
    for role, runtime_start in zip(('postgres', 'audit'), runtime_starts_ns):
        created, started, died, _ = stamps[role]
        require(type(runtime_start) is int and created <= runtime_start <= started)
        event_durations[role] = died - started
        runtime_durations[role] = died - runtime_start
        lags[role] = started - runtime_start
        shortfalls[role] = max(0, SLEEP_NS - event_durations[role])
    return dict(eventTimesNs=stamps, startEventToDieNs=event_durations,
                runtimeStartToDieNs=runtime_durations, startLagNs=lags,
                shortfallNs=shortfalls, passed=not any(shortfalls.values()),
                cleanupAuthorized=False)


def _event_args(role, nonce, window):
    key = 'fleetory.native-' + role + '.session'
    template = ('{"action":{{json .Action}},"id":{{json .Actor.ID}},"ns":{{.TimeNano}},'
                '"nonce":{{json (index .Actor.Attributes "' + key + '")}},'
                '"name":{{json (index .Actor.Attributes "name")}},'
                '"exit":{{json (index .Actor.Attributes "exitCode")}}}')
    return ['events', '--since', str(window.opened // SECOND),
            '--until', str(window.closed // SECOND + 1), '--filter', 'type=container',
            '--filter', 'label=' + key + '=' + nonce, '--format', template]


def _absent(read, selector):
    reply = read(['container', 'ls', '-a', '--no-trunc', '--filter', selector,
                  '--format', '{{.ID}}'])
    require(type(reply) is bytes and reply == b'')


def observe_end(pair, window, read):
    """A successful bounded read returns bytes. The caller retains the build claim."""
    require(type(pair) is Pair and type(window) is Window)
    pair.check()
    window.check()
    streams = []
    for role, identifier in (('journal', pair.postgres), ('audit', pair.audit)):
        _absent(read, 'id=' + identifier)
        _absent(read, 'label=fleetory.native-' + role + '.session=' + pair.session)
        streams.append(read(_event_args(role, pair.session, window)))
    stamps = verify_events(pair, window, *streams)
    return dict(eventTimesNs=stamps, eventBytesSha256=[digest(raw) for raw in streams],
                absenceChecks=4, observerRemovals=0, cleanupAuthorized=False)

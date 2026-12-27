"""Offline verifier for trusted, read-only observations from one monotonic clock."""
from dataclasses import dataclass

from fresh_server_pair import PairError, digest, require, strict_json
from native_pair_expiry import SLEEP_NS
from native_service_events import measure_services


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

        name = 'fleetory-native-' + label + '-' + pair.session.replace('-', '')
        identity = dict(id=identifier, nonce=pair.session, name=name)
        require(sample.start_event == (pg_bytes if role == 'postgres' else audit_bytes).split(b'\n', 2)[1])
        start = _record(sample.start_event)
        require(type(start) is dict and type(start.get('ns')) is int)
        require(start == dict(identity, action='start', ns=proof['eventTimesNs'][role][1],
                              exit='', exec=''))
        reply = _record(sample.running_reply)
        require(type(reply) is dict and reply.get('running') is True)
        require(reply == dict(identity, running=True))
        bounds[role] = elapsed

    return dict(proof, monotonicLowerBoundNs=bounds,
                eventBytesSha256=[digest(pg_bytes), digest(audit_bytes)])

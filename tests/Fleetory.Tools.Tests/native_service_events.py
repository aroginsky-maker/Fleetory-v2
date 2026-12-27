"""Validate sanitized Docker histories against the trusted launch sequence."""
import json

from fresh_server_pair import PairError, digest, hex_value, keys, require, strict_json
from native_pair_expiry import Pair, SECOND, Window, _absent, _event_args, measure_events

MAX_EXEC = 256


def _records(raw, count, window):
    require(type(raw) is bytes and len(raw) <= 2048 * (4 + 3 * count))
    require(b'\r' not in raw and raw.endswith(b'\n'))
    lines = raw[:-1].split(b'\n')
    require(len(lines) == 4 + 3 * count)
    previous = window.opened - 1
    for line in lines:
        record = strict_json(line, 2048)
        keys(record, 'action id ns nonce name exit exec')
        stamp = record['ns']
        require(type(stamp) is int and previous < stamp <= window.closed)
        previous = stamp
        yield record


def _service(raw, window, codes, daemon, audit, seen, teardown, scheduled):
    count = len(codes)
    started = None
    lifecycle = []
    running = {}
    created = []
    for record in _records(raw, count, window):
        action = record['action']
        identifier = record.pop('exec')
        actions = ('create', 'start', 'die', 'destroy')
        if action in actions:
            require(len(lifecycle) < len(actions) and action == actions[len(lifecycle)])
            require(identifier == '')
            lifecycle.append(record)
            continue

        require(len(lifecycle) in (2, 3))
        require(all(record[key] == lifecycle[0][key] for key in ('id', 'name', 'nonce')))
        hex_value(identifier)
        stamp = record['ns']
        if action == 'exec_create':
            require(len(lifecycle) == 2 and stamp < window.before)
            require(identifier not in seen and len(created) < count)
            # The launcher waits for each foreground call. Only the daemon can overlap.
            if running:
                require(len(running) == 1 and len(created) > daemon and
                        running.get(created[daemon]) is True)
            require(record['exit'] == '')
            seen.add(identifier)
            created.append(identifier)
            running[identifier] = False
        elif action == 'exec_start':
            require(stamp < window.before and running.get(identifier) is False)
            require(record['exit'] == '')
            running[identifier] = True
            if len(created) == daemon + 1 and identifier == created[daemon]:
                started = stamp
        else:
            require(action == 'exec_die' and running.get(identifier) is True)
            del running[identifier]
            index = created.index(identifier)
            require(record['exit'] == str(codes[index]))
            if index == daemon:
                require(stamp > window.after)
                if scheduled:
                    # exec_die belongs to timeout, which preserves the service status.
                    limit = (3100 if audit else 3200) * SECOND
                    require(len(lifecycle) == 2 and limit <= stamp - started < limit + 15 * SECOND)
                else:
                    require(len(lifecycle) == 3 or (teardown is not None and stamp >= teardown))
            elif audit and index == count - 1:
                require(len(lifecycle) == 2 and stamp > window.killed)
            else:
                require(stamp < window.before)

    require(len(created) == count and not running and len(lifecycle) == 4)
    return b''.join(json.dumps(record).encode('ascii') + b'\n' for record in lifecycle)


def measure_services(pair, window, pg_bytes, audit_bytes, *, runtime_starts_ns,
                     expected_exec_counts, expected_exit_codes=None,
                     daemon_indices=(0, 0), teardown_started_ns=None, scheduled=False):
    """Counts, codes and zero-based daemon positions come from the launcher.

    Codes follow exec_create order. The last audit creation is the held probe.
    A trusted teardown timestamp permits daemon exit before container die.
    Scheduled launches instead require the fixed interval and a clean exit before PID 1.
    """
    try:
        require(type(pair) is Pair and type(window) is Window)
        pair.check()
        window.check()
        for values in (expected_exec_counts, daemon_indices):
            require(type(values) is tuple and len(values) == 2)
            require(all(type(value) is int for value in values))
        pg_count, audit_count = expected_exec_counts
        require(1 <= pg_count <= MAX_EXEC and 2 <= audit_count <= MAX_EXEC)
        require(0 <= daemon_indices[0] < pg_count and 0 <= daemon_indices[1] < audit_count - 1)
        require(type(scheduled) is bool and not (scheduled and teardown_started_ns is not None))
        if teardown_started_ns is not None:
            require(type(teardown_started_ns) is int and
                    window.after < teardown_started_ns <= window.closed)
        if expected_exit_codes is None:
            expected_exit_codes = ((0,) * pg_count, (0,) * audit_count)
        require(type(expected_exit_codes) is tuple and len(expected_exit_codes) == 2)
        seen = {pair.postgres, pair.audit}
        streams = []
        for index, raw in enumerate((pg_bytes, audit_bytes)):
            count = expected_exec_counts[index]
            daemon = daemon_indices[index]
            codes = expected_exit_codes[index]
            require(type(codes) is tuple and len(codes) == count)
            require(all(type(code) is int and 0 <= code <= 255 for code in codes))
            require(codes[daemon] == 0 and (index == 0 or codes[-1] == 0))
            streams.append(_service(raw, window, codes, daemon, index == 1,
                                    seen, teardown_started_ns, scheduled))
        return measure_events(pair, window, *streams, runtime_starts_ns=runtime_starts_ns)
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise PairError('Fresh native pair refused.') from None


def service_event_args(role, nonce, window):
    """Project the action token on the Docker side. Never retain exec command strings."""
    require(role in ('journal', 'audit'))
    args = _event_args(role, nonce, window)
    template = args[-1].replace('{{json .Action}}', '{{json (index (split (printf "%s" .Action) ":") 0)}}')
    require(template != args[-1])
    args[-1] = template[:-1] + ',"exec":{{json (index .Actor.Attributes "execID")}}}'
    return args


def observe_services(pair, window, read, *, runtime_starts_ns, expected_exec_counts,
                     expected_exit_codes=None, daemon_indices=(0, 0), teardown_started_ns=None, scheduled=False):
    """Use bounded reads. Only the image owner can act on the results."""
    require(type(pair) is Pair and type(window) is Window)
    pair.check()
    window.check()
    streams = []
    for role, identifier in (('journal', pair.postgres), ('audit', pair.audit)):
        _absent(read, 'id=' + identifier)
        _absent(read, 'label=fleetory.native-' + role + '.session=' + pair.session)
        _absent(read, 'name=^/fleetory-native-' + role + '-' + pair.session.replace('-', '') + '$')
        streams.append(read(service_event_args(role, pair.session, window)))
    result = measure_services(
        pair, window, *streams, runtime_starts_ns=runtime_starts_ns,
        expected_exec_counts=expected_exec_counts, expected_exit_codes=expected_exit_codes,
        daemon_indices=daemon_indices, teardown_started_ns=teardown_started_ns, scheduled=scheduled)
    result.update(eventBytesSha256=[digest(raw) for raw in streams],
                  absenceChecks=6, observerRemovals=0)
    return result

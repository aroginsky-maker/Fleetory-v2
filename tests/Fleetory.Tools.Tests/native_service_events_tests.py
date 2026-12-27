import json
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "eng/pilot"))

from fresh_server_pair import PairError
from native_pair_expiry import Pair, SLEEP_NS, Window
from native_service_events import measure_services, observe_services

PAIR = Pair('12345678-1234-4abc-8def-123456789abc', 'a' * 64, 'b' * 64)
T = 1_800_000_000_000_000_000
END = T + SLEEP_NS
WINDOW = Window(T, T + 20, T + 30, T + 40, END + 100, 40, SLEEP_NS + 100)


def history(audit):
    role = 'audit' if audit else 'journal'
    identifier = PAIR.audit if audit else PAIR.postgres
    start = 5 if audit else 1
    daemon, check = ('e', 'f') if audit else ('c', 'd')
    events = [
        ('create', start - 1, ''), ('start', start, ''),
        ('exec_create', 6, daemon), ('exec_start', 7, daemon),
        ('exec_create', 8, check), ('exec_start', 9, check),
        ('exec_die', 10, check),
    ]
    if audit:
        events.extend([('exec_create', 11, '1'), ('exec_start', 12, '1'),
                       ('exec_die', 31, '1')])
    events.extend([('die', SLEEP_NS + 10, ''), ('exec_die', SLEEP_NS + 11, daemon),
                   ('destroy', SLEEP_NS + 12, '')])
    return [dict(action=action, id=identifier, ns=T + offset, nonce=PAIR.session,
                 name='fleetory-native-' + role + '-' + PAIR.session.replace('-', ''),
                 exit='0' if action.endswith('die') else '', exec=token * 64)
            for action, offset, token in events]


def encode(records):
    return b''.join(json.dumps(record).encode('ascii') + b'\n' for record in records)


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.pg = history(False)
        self.audit = history(True)

    def measure(self, **kwargs):
        options = dict(runtime_starts_ns=(T, T + 4), expected_exec_counts=(2, 3))
        options.update(kwargs)
        return measure_services(PAIR, WINDOW, encode(self.pg), encode(self.audit), **options)

    def observe(self, remaining=None):
        checks = []

        def read(args):
            if args[0] == 'events':
                self.assertEqual(args[6], 'type=container')
                self.assertIn('split (printf "%s" .Action) ":"', args[-1])
                self.assertNotIn('{{json .Action}}', args[-1])
                self.assertIn('"execID"', args[-1])
                return encode(self.audit if 'native-audit' in args[8] else self.pg)
            self.assertEqual(args[:4], ['container', 'ls', '-a', '--no-trunc'])
            checks.append(args[5])
            return b'present' if remaining == len(checks) else b''

        result = observe_services(PAIR, WINDOW, read, runtime_starts_ns=(T, T + 4),
                                  expected_exec_counts=(2, 3))
        self.assertEqual(len(set(checks)), 6)
        self.assertEqual(checks[0::3], ['id=' + PAIR.postgres, 'id=' + PAIR.audit])
        self.assertTrue(all('session=' + PAIR.session in item for item in checks[1::3]))
        self.assertTrue(all(item.endswith(PAIR.session.replace('-', '') + '$') for item in checks[2::3]))
        return result

    def test_read_only_history(self):
        result = self.observe()
        self.assertTrue(result['passed'])
        self.assertFalse(result['cleanupAuthorized'])
        self.assertEqual((result['absenceChecks'], result['observerRemovals']), (6, 0))

    def test_either_container_remaining_blocks_completion(self):
        for index in range(1, 7):
            self.assertRaises(PairError, self.observe, index)

    def test_lifetimes(self):
        result = self.measure()
        self.assertTrue(result['passed'])
        self.assertFalse(result['cleanupAuthorized'])
        self.assertEqual(result['startLagNs'], dict(postgres=1, audit=1))
        self.audit[-3]['ns'] = END + 4
        result = self.measure()
        self.assertFalse(result['passed'])
        self.assertEqual(result['shortfallNs']['audit'], 1)

    def test_teardown(self):
        self.pg[-3], self.pg[-2] = self.pg[-2], self.pg[-3]
        self.pg[-3]['ns'] = END + 9
        self.pg[-2]['ns'] = END + 10
        self.assertRaises(PairError, self.measure)
        self.assertRaises(PairError, self.measure, teardown_started_ns=END + 10)
        self.assertTrue(self.measure(teardown_started_ns=END + 9)['passed'])

    def test_known_startup_exit(self):
        self.pg[6]['exit'] = '1'
        self.assertRaises(PairError, self.measure)
        self.assertTrue(self.measure(expected_exit_codes=((0, 1), (0, 0, 0)))['passed'])
        self.assertRaises(PairError, self.measure, expected_exit_codes=((0, 2), (0, 0, 0)))

    def test_invalid_records(self):
        for index, changes in [
                (0, dict(exec='a' * 64)), (1, dict(ns=True)), (2, dict(exec='E' * 64)),
                (2, dict(exec='c' * 64)), (3, dict(action='exec_create')),
                (4, dict(exec='e' * 64)), (5, dict(exec='e' * 64)),
                (6, dict(ns=WINDOW.before)), (7, dict(name='other')),
                (7, dict(action='exec_create: command')), (8, dict(ns=WINDOW.before)),
                (9, dict(ns=WINDOW.killed)), (9, dict(exit='1')),
                (9, dict(id=PAIR.postgres)), (9, dict(nonce='other')),
                (10, dict(exit='137')), (11, dict(exit='137')),
                (12, dict(extra='unexpected'))]:
            with self.subTest(index=index, changes=changes):
                self.audit = history(True)
                self.audit[index].update(changes)
                self.assertRaises(PairError, self.measure)

    def test_missing_or_extra(self):
        for index in range(len(self.audit)):
            self.audit = history(True)
            del self.audit[index]
            self.assertRaises(PairError, self.measure)
        self.audit = history(True)
        self.assertRaises(PairError, self.measure, expected_exec_counts=(2, 2))
        self.assertRaises(PairError, self.measure, expected_exec_counts=(True, 3))
        self.assertRaises(PairError, self.measure, daemon_indices=(0, 2))
        self.assertRaises(PairError, self.measure, runtime_starts_ns=(T + 2, T + 4))

    def test_overlapping_calls_or_changed_identity(self):
        self.audit[6], self.audit[7] = self.audit[7], self.audit[6]
        self.audit[6]['ns'], self.audit[7]['ns'] = T + 10, T + 11
        self.assertRaises(PairError, self.measure)
        self.audit = history(True)
        for row in self.audit:
            if row['exec'] == 'f' * 64:
                row['exec'] = self.pg[4]['exec']
        self.assertRaises(PairError, self.measure)

    def test_invalid_serialization(self):
        raw = encode(self.pg)
        for stream in (raw[:-1], raw + b'\n', raw.replace(b'\n', b'\r\n'),
                       raw.replace(b'{', b'{"ns":0,', 1), raw.replace(b'{', b'\xff', 1)):
            self.assertRaises(PairError, measure_services, PAIR, WINDOW, stream,
                              encode(self.audit), runtime_starts_ns=(T, T + 4),
                              expected_exec_counts=(2, 3))


if __name__ == '__main__':
    unittest.main(verbosity=2)

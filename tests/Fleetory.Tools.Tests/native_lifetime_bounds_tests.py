from dataclasses import replace
import json
import unittest

from native_pair_expiry_tests import AUDIT, MINIMUM, OPENED, POSTGRES, SECOND, SESSION, encode, events
from native_pair_expiry import Pair, Window
from native_lifetime_bounds import LifetimeSample, verify_lifetimes


def service(role, identifier, offset):
    start = OPENED + offset
    die = start + MINIMUM
    records = events(role, identifier, (start - 1, start, die, die + 1))
    for record in records:
        record['exec'] = ''
    for index in range(1 if role == 'journal' else 2):
        daemon = index == 0
        duration = 3200 if role == 'journal' else 3100
        for action, stamp in [('exec_create', start + 1 + index * 2),
                              ('exec_start', start + 2 + index * 2),
                              ('exec_die', start + 2 + duration * SECOND if daemon else OPENED + 31)]:
            records.append(dict(records[0], action=action, ns=stamp,
                                exec=('c' if role == 'journal' else 'de'[index]) * 64,
                                exit='0' if action == 'exec_die' else ''))
    records.sort(key=lambda record: record['ns'])
    reply = dict(id=identifier, nonce=SESSION, name=records[1]['name'], running=True)
    sample = LifetimeSample(encode([records[1]])[:-1], offset, offset + MINIMUM,
                            encode([reply])[:-1], offset + MINIMUM + 1)
    return records, sample


class LifetimeBoundsTests(unittest.TestCase):
    def setUp(self):
        self.pg, self.journal = service('journal', POSTGRES, 2)
        self.audit, self.child = service('audit', AUDIT, 10)
        self.window = Window(OPENED, OPENED + 20, OPENED + 30, OPENED + 40,
                             OPENED + MINIMUM + 12, 40, MINIMUM + 10)

    def verify(self, samples=None, opened_ns=1, **options):
        return verify_lifetimes(
            Pair(SESSION, POSTGRES, AUDIT), self.window, encode(self.pg), encode(self.audit),
            opened_ns=opened_ns, samples=(self.journal, self.child) if samples is None else samples,
            runtime_starts_ns=(OPENED + 1, OPENED + 9), expected_exec_counts=(1, 2), **options)

    def test_inclusive_bounds_and_independent_clock_origins(self):
        proof = self.verify()
        self.assertEqual(proof['monotonicLowerBoundNs'], {'postgres': MINIMUM, 'audit': MINIMUM})
        self.assertIs(proof['cleanupAuthorized'], False)
        self.assertIs(proof['passed'], True)

    def test_early_death_even_with_sufficient_runtime_and_monotonic_duration(self):
        for records in (self.pg, self.audit):
            die = next(record for record in records if record['action'] == 'die')
            die['ns'] -= 1
            with self.assertRaises(ValueError):
                self.verify()
            die['ns'] += 1

    def test_each_request_must_be_late_enough_and_reply_inside_window(self):
        for index, sample in enumerate((self.journal, self.child)):
            for changes in (dict(requested_ns=sample.requested_ns - 1),
                            dict(completed_ns=sample.requested_ns),
                            dict(completed_ns=MINIMUM + 12), dict(received_ns=0)):
                samples = [self.journal, self.child]
                samples[index] = replace(sample, **changes)
                with self.subTest(index=index, changes=changes), self.assertRaises(ValueError):
                    self.verify(tuple(samples))

    def test_malformed_times_and_overflow(self):
        for field in ('received_ns', 'requested_ns', 'completed_ns'):
            for value in (True, float(getattr(self.journal, field)), None, 2**63):
                with self.assertRaises(ValueError):
                    self.verify((replace(self.journal, **{field: value}), self.child))
        for opened in (True, 0, 2**63 - self.window.observed_ns):
            with self.assertRaises(ValueError):
                self.verify(opened_ns=opened)

    def test_reject_replay_mismatched_identity_and_malformed_replies(self):
        reply = json.loads(self.child.running_reply)
        for changes in (dict(id=POSTGRES), dict(nonce=SESSION.upper()),
                        dict(name=json.loads(self.journal.running_reply)['name']),
                        dict(running=1), dict(running=False)):
            raw = json.dumps(dict(reply, **changes)).encode()
            with self.assertRaises(ValueError):
                self.verify((self.journal, replace(self.child, running_reply=raw)))
        for changes in (dict(start_event=self.journal.start_event),
                        dict(start_event=json.dumps(dict(json.loads(self.child.start_event),
                                                         ns=OPENED + 11)).encode()),
                        dict(running_reply=b'{"running":true,"running":true}'),
                        dict(running_reply=b'\xff')):
            with self.assertRaises(ValueError):
                self.verify((self.journal, replace(self.child, **changes)))
        for samples in ((), (self.child, self.journal), (self.journal,), (self.journal, True),
                        [self.journal, self.child]):
            with self.assertRaises(ValueError):
                self.verify(samples)

    def test_reject_fabricated_verdict_and_missing_original_events(self):
        with self.assertRaises(TypeError):
            self.verify(teardown_started_ns=OPENED + 41)
        self.audit.pop()
        with self.assertRaises(ValueError):
            self.verify()

    @staticmethod
    def schedule( records, elapsed):
        start = next(row for row in records if row['action'] == 'exec_start')
        end = next(row for row in records if row['action'] == 'exec_die'
                   and row['exec'] == start['exec'])
        end['ns'] = start['ns'] + elapsed
        records.sort(key=lambda row: row['ns'])
        return end

    def test_half_open_intervals_from_exec_start(self):
        for records, lower in ((self.pg, 3200), (self.audit, 3100)):
            for delta in (0, 15 * SECOND - 1, -1, 15 * SECOND):
                with self.subTest(lower=lower, delta=delta):
                    self.schedule(records, lower * SECOND + delta)
                    if 0 <= delta < 15 * SECOND:
                        self.verify()
                    else:
                        with self.assertRaises(ValueError):
                            self.verify()
            self.schedule(records, lower * SECOND)

    def test_nonzero_even_when_launcher_expects_it(self):
        for records, lower, codes in ((self.pg, 3200, ((1,), (0, 0))),
                                     (self.audit, 3100, ((0,), (1, 0)))):
            end = self.schedule(records, lower * SECOND)
            end['exit'] = '1'
            with self.assertRaises(ValueError):
                self.verify(expected_exit_codes=codes)
            end['exit'] = '0'

    def test_exit_after_pid1_and_cross_service_ties_or_reversal(self):
        # These cases also violate the duration limits under the 75 s startup cap.
        for records, lower in ((self.pg, 3200), (self.audit, 3100)):
            self.schedule(records, MINIMUM)
            with self.assertRaises(ValueError):
                self.verify()
            self.schedule(records, lower * SECOND)
        for delta in (0, 1):
            self.schedule(self.audit, 3200 * SECOND - 8 + delta)
            with self.assertRaises(ValueError):
                self.verify()

    def test_probe_cannot_supply_daemon_exit(self):
        daemon = self.schedule(self.audit, 3100 * SECOND)
        probe = next(row for row in self.audit if row['action'] == 'exec_die' and row is not daemon)
        daemon['exec'], probe['exec'] = probe['exec'], daemon['exec']
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == '__main__':
    unittest.main(verbosity=2)

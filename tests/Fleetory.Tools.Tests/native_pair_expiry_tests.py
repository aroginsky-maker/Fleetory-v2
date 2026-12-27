import json
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "eng/pilot"))

from native_pair_expiry import Pair, Window, measure_events, observe_end, verify_events


SECOND = 1_000_000_000
MINIMUM = 3300 * SECOND
LIMIT = 75 * SECOND
SESSION = "12345678-1234-4abc-8def-123456789abc"
POSTGRES = "a" * 64
AUDIT = "b" * 64
OPENED = 1_800_000_000 * SECOND
PG_TIMES = (OPENED, OPENED + 1, OPENED + MINIMUM + 1, OPENED + MINIMUM + 2)
AUDIT_TIMES = (OPENED + 2, OPENED + 3, OPENED + MINIMUM + 5, OPENED + MINIMUM + 6)


def encode(records):
    return b"".join(json.dumps(record).encode("ascii") + b"\n" for record in records)


def events(role, identifier, times):
    return [
        dict(action=action, id=identifier, ns=timestamp, nonce=SESSION,
             name=f"fleetory-native-{role}-{SESSION.replace('-', '')}",
             exit="0" if action == "die" else "")
        for action, timestamp in zip(("create", "start", "die", "destroy"), times)
    ]


class PairExpiryTests(unittest.TestCase):
    def setUp(self):
        self.pair = Pair(SESSION, POSTGRES, AUDIT)
        self.clock = dict(opened=OPENED, before=OPENED + 4, killed=OPENED + 5,
                          after=OPENED + 6, closed=AUDIT_TIMES[-1],
                          active_ns=6, observed_ns=MINIMUM + 6)
        self.pg = events("journal", POSTGRES, PG_TIMES)
        self.audit = events("audit", AUDIT, AUDIT_TIMES)

    def verify(self, **changes):
        return verify_events(self.pair, Window(**{**self.clock, **changes}),
                             encode(self.pg), encode(self.audit))

    def test_asymmetric_expiry_and_inclusive_endpoints(self):
        expected = {"postgres": PG_TIMES, "audit": AUDIT_TIMES}
        self.assertEqual(self.verify(), expected)
        self.assertEqual(self.verify(after=OPENED + LIMIT - 1, active_ns=LIMIT - 1), expected)

    def measure(self, starts):
        return measure_events(self.pair, Window(**self.clock), encode(self.pg),
                              encode(self.audit), runtime_starts_ns=starts)

    def test_runtime_duration_cannot_override_short_event_intervals(self):
        pg_start = OPENED + SECOND
        audit_start = OPENED + 2 * SECOND
        pg_die = pg_start + MINIMUM - 58_409_432
        audit_die = audit_start + MINIMUM - 95_674_471
        pg_times = (OPENED, pg_start, pg_die, pg_die + 1)
        audit_times = (pg_start + 1, audit_start, audit_die, audit_die + 1)
        self.pg = events("journal", POSTGRES, pg_times)
        self.audit = events("audit", AUDIT, audit_times)
        self.clock.update(before=audit_start + 1, killed=audit_start + 2,
                          after=audit_start + 3, active_ns=2 * SECOND + 3,
                          closed=audit_die + 1, observed_ns=audit_die + 1 - OPENED)
        proof = self.measure((pg_start - 101_378_229, audit_start - 81_710_917))
        self.assertEqual(proof, {
            "eventTimesNs": {"postgres": pg_times, "audit": audit_times},
            "startEventToDieNs": {"postgres": MINIMUM - 58_409_432,
                                  "audit": MINIMUM - 95_674_471},
            "runtimeStartToDieNs": {"postgres": MINIMUM + 42_968_797,
                                    "audit": MINIMUM - 13_963_554},
            "startLagNs": {"postgres": 101_378_229, "audit": 81_710_917},
            "shortfallNs": {"postgres": 58_409_432, "audit": 95_674_471},
            "passed": False,
            "cleanupAuthorized": False,
        })
        self.assertIs(proof["passed"], False)
        self.assertIs(proof["cleanupAuthorized"], False)
        with self.assertRaises(ValueError):
            self.verify()

    def test_measure_each_threshold_at_one_nanosecond(self):
        for pg_delta, audit_delta in [(0, 0), (1, 0), (-1, 0), (0, -1)]:
            with self.subTest(pg=pg_delta, audit=audit_delta):
                for records, delta in [(self.pg, pg_delta), (self.audit, audit_delta)]:
                    die = records[1]["ns"] + MINIMUM + delta
                    records[2]["ns"] = die
                    records[3]["ns"] = die + 1
                proof = self.measure((PG_TIMES[0], AUDIT_TIMES[0]))
                self.assertEqual(proof["shortfallNs"], {
                    "postgres": max(0, -pg_delta), "audit": max(0, -audit_delta)})
                self.assertIs(proof["passed"], pg_delta >= 0 and audit_delta >= 0)
                self.assertIs(proof["cleanupAuthorized"], False)
                if proof["passed"]:
                    self.assertEqual(proof["eventTimesNs"], self.verify())
                    at_start = self.measure((PG_TIMES[1], AUDIT_TIMES[1]))
                    self.assertEqual(at_start["startLagNs"], {"postgres": 0, "audit": 0})
                    self.assertIs(at_start["passed"], True)
                else:
                    with self.assertRaises(ValueError):
                        self.verify()

    def test_measure_rejects_invalid_runtime_starts(self):
        starts = (PG_TIMES[0], AUDIT_TIMES[0])
        for invalid in [None, list(starts), (), starts[:1], starts + (OPENED,), starts[::-1]]:
            with self.subTest(starts=invalid), self.assertRaises(ValueError):
                self.measure(invalid)
        for index, stamp in enumerate(starts):
            for invalid in [True, None, float(stamp), str(stamp), stamp - 1, stamp + 2]:
                values = list(starts)
                values[index] = invalid
                with self.subTest(index=index, value=invalid), self.assertRaises(ValueError):
                    self.measure(tuple(values))

    def test_measure_rejects_substituted_events_and_invalid_chronology(self):
        starts = (PG_TIMES[1], AUDIT_TIMES[1])
        pg, audit = encode(self.pg), encode(self.audit)
        for streams in [(audit, pg), (pg, pg), (audit, audit)]:
            with self.subTest(streams=streams), self.assertRaises(ValueError):
                measure_events(self.pair, Window(**self.clock), *streams, runtime_starts_ns=starts)
        for records in (self.pg, self.audit):
            for index, field, value in [(2, "id", POSTGRES if records is self.audit else AUDIT),
                                        (2, "exit", "137"), (2, "ns", self.clock["after"]),
                                        (3, "ns", records[2]["ns"])]:
                with self.subTest(index=index, field=field, value=value):
                    original = records[index][field]
                    records[index][field] = value
                    with self.assertRaises(ValueError):
                        self.measure(starts)
                    records[index][field] = original
        self.audit[0]["ns"] = PG_TIMES[1]
        with self.assertRaises(ValueError):
            self.measure(starts)

    def test_invalid_identity(self):
        for session, pg, audit in [
            (SESSION.upper(), POSTGRES, AUDIT),
            (SESSION.replace("4abc", "1abc"), POSTGRES, AUDIT),
            (SESSION, POSTGRES, POSTGRES),
            (SESSION, POSTGRES.upper(), AUDIT),
            (SESSION, POSTGRES, AUDIT[:-1]),
            (SESSION, POSTGRES, "g" * 64),
        ]:
            with self.subTest(session=session, pg=pg, audit=audit), self.assertRaises(ValueError):
                self.pair = Pair(session, pg, audit)
                self.verify()

    def test_invalid_clocks(self):
        for changes in [
            dict(opened=0), dict(opened=OPENED + 1), dict(before=OPENED + 3),
            dict(before=OPENED + 5), dict(killed=OPENED + 6),
            dict(after=PG_TIMES[2]), dict(closed=AUDIT_TIMES[-1] - 1),
            dict(after=OPENED + LIMIT), dict(active_ns=LIMIT),
            dict(active_ns=0), dict(active_ns=True), dict(killed=float(OPENED)),
            dict(observed_ns=MINIMUM - 1), dict(observed_ns=True), dict(observed_ns=2**63),
        ]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.verify(**changes)

    def test_invalid_records_in_either_stream(self):
        for role, records, other in [
            ("postgres", self.pg, self.audit), ("audit", self.audit, self.pg)
        ]:
            raw = encode(records)
            cases = {
                "duplicate": raw.replace(b'"action":', b'"action": "create", "action":', 1),
                "extra event": raw + encode(records[-1:]),
                "missing event": encode(records[:-1]),
                "missing LF": raw[:-1],
                "blank line": raw + b"\n",
                "malformed JSON": b"{\n" + raw,
                "missing field": encode([{k: v for k, v in records[0].items() if k != "exit"}]
                                        + records[1:]),
            }
            for label, index, changes in [
                ("wrong session", 1, dict(nonce=SESSION.replace("1234", "5678"))),
                ("wrong ID", 2, dict(id=other[2]["id"])),
                ("wrong name", 3, dict(name=other[3]["name"])),
                ("early death", 2, dict(ns=records[1]["ns"] + MINIMUM - 1)),
                ("nonzero exit", 2, dict(exit="137")),
                ("numeric exit", 2, dict(exit=0)),
                ("unexpected exit", 0, dict(exit="0")),
                ("wrong action", 1, dict(action="create")),
                ("extra field", 0, dict(extra=None)),
                ("string timestamp", 1, dict(ns=str(records[1]["ns"]))),
                ("tied timestamps", 3, dict(ns=records[2]["ns"])),
            ]:
                changed = records.copy()
                changed[index] = {**records[index], **changes}
                cases[label] = encode(changed)
            for label, invalid in cases.items():
                streams = (invalid, encode(other)) if role == "postgres" else (encode(other), invalid)
                with self.subTest(role=role, case=label), self.assertRaises(ValueError):
                    verify_events(self.pair, Window(**self.clock), *streams)

    def test_audit_create_must_follow_postgres_start(self):
        self.audit[0]["ns"] = PG_TIMES[1]
        with self.assertRaises(ValueError):
            self.verify()

    def test_read_only_two_filters_per_resource_and_complete_history(self):
        calls = []

        def read(args):
            calls.append(tuple(args))
            if args[0] == 'container':
                self.assertEqual(args[:5], ['container', 'ls', '-a', '--no-trunc', '--filter'])
                self.assertEqual(args[6:], ['--format', '{{.ID}}'])
                return b''
            self.assertEqual(args[:8], ['events', '--since', '1800000000', '--until', '1800003301',
                                        '--filter', 'type=container', '--filter'])
            self.assertEqual(args[9], '--format')
            self.assertIn(args[8].split('=')[1], args[10])
            return encode(self.audit if 'native-audit' in args[8] else self.pg)

        proof = observe_end(self.pair, Window(**self.clock), read)
        self.assertEqual(proof['eventTimesNs'], self.verify())
        self.assertEqual(len(set(proof['eventBytesSha256'])), 2)
        self.assertEqual(proof['absenceChecks'], 4)
        self.assertEqual(proof['observerRemovals'], 0)
        self.assertIs(proof['cleanupAuthorized'], False)
        self.assertEqual(len(calls), 6)
        for i, role, target in ((0, 'journal', POSTGRES), (3, 'audit', AUDIT)):
            label = 'label=fleetory.native-' + role + '.session=' + SESSION
            self.assertEqual(calls[i][5], 'id=' + target)
            self.assertEqual(calls[i + 1][5], label)
            self.assertEqual(calls[i + 2][8], label)

    def test_changed_or_missing_observation_refuses(self):
        good = [b'', b'', encode(self.pg), b'', b'', encode(self.audit)]
        for bad_index in range(len(good)):
            for invalid in [None, b'\n', b'a' * 8193, bytearray()]:
                with self.subTest(index=bad_index, invalid=type(invalid)), self.assertRaises(ValueError):
                    replies = good.copy()
                    replies[bad_index] = invalid
                    observe_end(self.pair, Window(**self.clock), lambda _: replies.pop(0))

    def test_no_reads_after_bad_inputs(self):
        invalid = Pair(self.pair.session, self.pair.postgres, self.pair.postgres)
        clock = Window(**self.clock)
        for pair, window in ((None, clock), (invalid, clock), (self.pair, None)):
            with self.subTest(pair=pair, window=window), self.assertRaises(ValueError):
                observe_end(pair, window, lambda _: self.fail("read despite invalid input"))

    def test_both_stores_have_independent_lifetimes(self):
        self.pg[-1]['ns'] = self.clock['closed'] + SECOND
        result = self.verify(closed=self.clock['closed'] + SECOND,
                             observed_ns=self.clock['observed_ns'] + SECOND)
        self.assertGreater(result['postgres'][-1], result['audit'][-1])

    def test_failed_or_truncated_docker_read_never_proves_absence(self):
        def unavailable(_):
            raise TimeoutError('Docker unavailable')

        with self.assertRaises(TimeoutError):
            observe_end(self.pair, Window(**self.clock), unavailable)
        for body in (b'{}\n' * 4, b'\xff\n' * 4,
                     encode(self.pg).replace(b'\n', b'\r\n'), b'x' * 8193):
            with self.subTest(size=len(body)), self.assertRaises(ValueError):
                verify_events(self.pair, Window(**self.clock), body, encode(self.audit))


if __name__ == '__main__':
    unittest.main(verbosity=2)

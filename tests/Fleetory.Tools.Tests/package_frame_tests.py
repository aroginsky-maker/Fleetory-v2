"""Join model records extracted from held ZIPs. These are not CMS or certificates."""
from hashlib import sha256
import json
import time
import unittest
import zipfile

import package_channel as channel
import package_frame_cases as cases
from package_hold_tests import GeneratedPackageCase, models, generated_hold, inventory
from package_review import envelope


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode("ascii")


def derive(reply, hashes, observations):
    rows = inventory.strict_json(reply, 16384)
    if type(rows) is not list or len(rows) != cases.COUNT or len(hashes) != cases.COUNT:
        raise ValueError("Incomplete frame")
    output = {}
    for index, name in enumerate(sorted(hashes)):
        row = rows[index]
        if type(row) is not dict or set(row) != {"index", "blockSha256", *cases.ROLES}:
            raise ValueError("Unexpected fields")
        if type(row["index"]) is not int or row["index"] != index or row["blockSha256"] != hashes[name]:
            raise ValueError("Mismatched record")
        certs = []
        for role, template in zip(cases.ROLES, observations[name]["certificates"], strict=True):
            if template["role"] != role or row[role] != [cases.address(index, role)]:
                raise ValueError("Mismatched address or role")
            # Distinct inert fingerprints allow the two roles to vary independently for every ZIP.
            label = sha256(f"{name}-{role}".encode("ascii")).hexdigest().upper()
            certs.append(dict(template, sha256=label, crl=row[role]))
        output[name] = dict(blockSha256=hashes[name], certificates=certs)
    return encode(output)


def changed_replies(reply):
    rows = json.loads(reply)
    yield b""
    yield b"[" + b" " * 16384 + b"]"
    yield reply[:-1]
    yield reply + b"{}"
    yield reply.replace(b'"index":0', b'"index":0,"index":0', 1)
    yield encode(rows[:-1])
    yield encode(rows + [rows[-1]])
    yield encode(list(reversed(rows)))
    for index in (0, 34):
        def swap(entry):
            changed = rows.copy()
            changed[index] = entry
            return encode(changed)

        item = rows[index]
        for key in item:
            yield swap({k: v for k, v in item.items() if k != key})
        yield swap(dict(item, extra=True))
        yield swap(dict(item, index=False if index == 0 else float(index)))
        yield swap(dict(item, index=1))
        yield swap(dict(item, blockSha256=rows[1]["blockSha256"]))
        yield swap(dict(item, blockSha256=item["blockSha256"].upper()))
        yield swap(dict(item, repository=item["timestamp"], timestamp=item["repository"]))
        for role in cases.ROLES:
            for value in ([], None, item[role][0], rows[1][role], item[role] * 2):
                yield swap(dict(item, **{role: value}))


class WireTests(unittest.TestCase):
    def test_corpus_with_independent_reply_digests(self):
        started = time.monotonic_ns()
        packet, hashes = cases.corpus()
        status, reply = channel.exchange_batch(packet, started)
        self.assertEqual(status, "done")
        self.assertEqual(inventory.strict_json(reply, 16384), {"digests": hashes, "refused": 66})

    def test_bad_batch_has_no_partial_reply(self):
        data, _ = cases.corpus()
        for bad in (data[:-1], data + b"\0", b"FLEETORY-CASES-1\n\xff\xff\xff\xff"):
            with self.subTest(size=len(bad)):
                self.assertEqual(channel.exchange_batch(bad, time.monotonic_ns()), ("frame", b""))
        self.assertEqual(channel.exchange_batch(bytes((1 << 20) + 1), time.monotonic_ns()), ("size", b""))

    def test_wire_limits(self):
        good, bad = cases.matched_boundaries()
        for packet, expected in good.values():
            self.assertEqual(channel.generated_frame(packet, time.monotonic_ns()), ("done", expected))
        for name in ("reply-16385", "field-1025-69"):
            self.assertEqual(channel.generated_frame(bad[name], time.monotonic_ns()), ("frame", b""))
        self.assertEqual(channel.generated_frame(bad["input-65537"], time.monotonic_ns()), ("size", b""))


class HeldFrameTests(GeneratedPackageCase):
    def populate(self, root, created):
        for index, name in enumerate(sorted(self.packages)):
            archive = models._package((zipfile.ZipInfo(models._NAME), cases.record(index)))
            pin = self.packages[name]
            self.archives[pin["path"]] = archive
            pin.update(bytes=len(archive), sha256=sha256(archive).hexdigest())
        self.fixture.refresh_inventory()
        super().populate(root, created)

    def read_frame(self, captured):
        budget = envelope.ExpansionBudget()
        frame = bytearray(cases.HEADER)
        hashes = {}
        try:
            for name in sorted(captured):
                block = envelope.extract_signature(captured[name], budget=budget)
                try:
                    self.assertLessEqual(len(block), 2053)
                    self.assertLessEqual(len(frame) + len(block), 65536)
                    hashes[name] = sha256(block).hexdigest()
                    frame.extend(block)
                finally:
                    block[:] = bytes(len(block))
            self.assertEqual(bytes(frame), cases.frame())
            self.assertEqual(len(set(hashes.values())), cases.COUNT)
            status, reply = channel.generated_frame(bytes(frame), self.started_ns)
            self.assertEqual(status, "done")
            return hashes, reply
        finally:
            frame[:] = bytes(len(frame))

    def check_result(self, result, pins, hashes):
        self.assertIs(result["generatedOnly"], True)
        for key in ("executionAuthorized", "verifiedPackageSignatures", "revocationChecked"):
            self.assertIs(result[key], False)
        self.assertEqual(set(result["packages"]), set(pins))
        for index, name in enumerate(sorted(pins)):
            package = result["packages"][name]
            self.assertEqual(package["blockSha256"], hashes[name])
            self.assertEqual(package["sha256"], pins[name]["sha256"])
            actual = [(r["role"], r["crl"], r["repositoryCandidate"]) for r in package["certificates"]]
            self.assertEqual(actual, [(role, [cases.address(index, role)], False) for role in cases.ROLES])

    def test_role_and_archive_linkage(self):
        trusted, ready, window = self.fixture.seal()
        pins = inventory._records(trusted, ready, window)
        with generated_hold.hold(self.root, pins, self.started_ns, created=self.created) as frozen:
            hashes, reply = self.read_frame(inventory._capture(pins, frozen))
            packet = derive(reply, hashes, self.fixture.observations)
            result = inventory._evaluate(trusted, pins, frozen, packet, self.started_ns)
            self.check_result(result, pins, hashes)
            changes = list(changed_replies(reply))
            self.assertEqual(len(changes), 48)
            self.assertEqual(len(set(changes)), 48)
            for changed in changes:
                with self.assertRaises(ValueError):
                    derive(changed, hashes, self.fixture.observations)
        self.assertLess(time.monotonic_ns() - self.started_ns, 15_000_000_000)


if __name__ == "__main__":
    suite = unittest.main(exit=False)
    if not suite.result.wasSuccessful() or suite.result.testsRun != 4 or suite.result.skipped:
        raise SystemExit(1)
    print("GENERATED FRAME PASS 3 digest matches, 66 refusals, 35 held packages, "
          "70 role bindings, 48 invalid replies")

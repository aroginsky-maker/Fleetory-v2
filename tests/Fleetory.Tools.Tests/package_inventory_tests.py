"""Generated ZIP and metadata shapes only. No signed package or PKI fixture."""
import copy
import hashlib
import io
import json
from pathlib import Path
import sys
import stat
import unittest
import warnings
import zipfile

from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "eng/pilot"))
from package_review import envelope, inventory
from public_build import trust


_NAME = ".signature.p7s"
_LIMIT = 1_048_576


class _NonSeekableBuffer(io.BytesIO):
    def seek(self, *args):
        raise io.UnsupportedOperation("seek")


def _package(*entries, compression=zipfile.ZIP_STORED, descriptors=False):
    buffer = _NonSeekableBuffer() if descriptors else io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=compression) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return buffer.getvalue()


class PackageEnvelopeTests(unittest.TestCase):
    def assertRefused(self, package):
        with self.assertRaisesRegex(ValueError, r"\APackage envelope refused\Z"):
            envelope.extract_signature(package)

    def test_root_entry_with_payload_subdirectories(self):
        package = _package(
            ("lib/net8.0/sample.dll", b"payload"),
            (_NAME, b"\x00\xffsample"),
            ("content/readme.txt", b"notes"),
        )
        result = envelope.extract_signature(package)
        self.assertIsInstance(result, bytearray)
        self.assertEqual(result, b"\x00\xffsample")

    def test_size_boundaries(self):
        for size in (1, _LIMIT):
            with self.subTest(size=size):
                data = b"x" * size
                self.assertEqual(envelope.extract_signature(_package((_NAME, data))), data)
        for size in (0, _LIMIT + 1):
            with self.subTest(size=size):
                self.assertRefused(_package((_NAME, b"x" * size)))

    def test_missing_or_compressed_entry(self):
        self.assertRefused(_package(("sample.txt", b"x")))
        self.assertRefused(_package((_NAME, b"x"), compression=zipfile.ZIP_DEFLATED))

    def test_duplicate_root_entry(self):
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message="Duplicate name:", category=UserWarning)
            package = _package((_NAME, b"a"), (_NAME, b"b"))
        self.assertRefused(package)

    def test_aliases_and_unsafe_paths(self):
        for name in (
            ".SIGNATURE.P7S",
            ".Signature.p7s",
            "lib/.signature.p7s",
            "./.signature.p7s",
            "../.signature.p7s",
            "/.signature.p7s",
            "lib\\.signature.p7s",
            "lib/../.signature.p7s",
        ):
            with self.subTest(name=name):
                self.assertRefused(_package((name, b"x")))
                self.assertRefused(_package((_NAME, b"x"), (name, b"y")))

    def test_symlink(self):
        link = zipfile.ZipInfo(_NAME)
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.assertRefused(_package((link, b"target")))

    def test_truncated_archive(self):
        package = _package((_NAME, b"x"))
        for length in (0, 10, len(package) - 1):
            with self.subTest(length=length):
                self.assertRefused(package[:length])

    def test_corrupt_data_and_headers(self):
        package = _package((_NAME, b"x"))
        central = package.index(b"PK\x01\x02")
        # ZIP local header offsets for method, CRC and filename.
        for field, offset in (
            ("local magic", 0),
            ("local method", 8),
            ("local CRC", 14),
            ("local filename", 30),
            ("stored data", 30 + len(_NAME)),
            ("central CRC", central + 16),
        ):
            with self.subTest(field=field):
                damaged = bytearray(package)
                damaged[offset] ^= 1
                self.assertRefused(bytes(damaged))

    def test_invalid_input_types(self):
        package = _package((_NAME, b"x"))
        for value in (None, "zip", bytearray(package), memoryview(package)):
            with self.subTest(input_type=type(value).__name__):
                self.assertRefused(value)

    def test_deflated_payload_with_stored_root_entry(self):
        payload = zipfile.ZipInfo("lib/sample.dll")
        payload.compress_type = zipfile.ZIP_DEFLATED
        package = _package((payload, b"data" * 40_000), (_NAME, b"x"))
        self.assertEqual(envelope.extract_signature(package), b"x")

    def test_signed_data_descriptor(self):
        package = _package((_NAME, b"x"), descriptors=True)
        self.assertEqual(envelope.extract_signature(package), b"x")
        descriptor = package.index(b"PK\x07\x08")
        for offset in (0, 4, 8, 12):
            with self.subTest(offset=offset):
                damaged = bytearray(package)
                damaged[descriptor + offset] ^= 1
                self.assertRefused(bytes(damaged))

    def test_deflated_payload_with_false_expanded_size(self):
        payload = zipfile.ZipInfo("sample.dll")
        payload.compress_type = zipfile.ZIP_DEFLATED
        package = _package((payload, b"data"), (_NAME, b"x"))
        central = package.index(b"PK\x01\x02")
        for size in (3, 5, 256 * 1024 * 1024):
            with self.subTest(size=size):
                damaged = bytearray(package)
                # Keep both headers consistent so the decoder must verify the size.
                for offset in (22, central + 24):
                    damaged[offset:offset + 4] = size.to_bytes(4, "little")
                self.assertRefused(bytes(damaged))

    def test_alternate_payload_paths(self):
        for name in (
            "C:/file", "lib//file", "lib/./file", "lib/../file",
            "lib/file:stream", "lib/file.", "lib/file ", "lib/CON.txt",
            "lib/%2e%2e/file", "lib\uff0ffile", "lib/\u202efile",
            "\uff0esignature.p7s", ".signature.p7s/child",
        ):
            with self.subTest(name=name):
                self.assertRefused(_package((_NAME, b"x"), (name, b"y")))

    def test_payload_attributes(self):
        for attrs in (stat.S_IFDIR << 16, stat.S_IFIFO << 16, 0x10, 0x400):
            with self.subTest(attrs=attrs):
                payload = zipfile.ZipInfo("file")
                payload.external_attr = attrs
                self.assertRefused(_package((_NAME, b"x"), (payload, b"y")))
        self.assertRefused(_package((_NAME, b"x"), ("lib/", b"data")))

    def test_extra_field_boundaries(self):
        entry = zipfile.ZipInfo(_NAME)
        field = b"\x55\x54\x05\x00\x01time"
        entry.extra = field
        self.assertEqual(envelope.extract_signature(_package((entry, b"x"))), b"x")
        for extra in (field[:3], field[:4], field + b"x", field + field,
                      b"\x01\x00\x00\x00", b"\x75\x70\x00\x00", b"\xfe\xca\x01\x00x"):
            with self.subTest(extra=extra):
                entry.extra = extra
                self.assertRefused(_package((entry, b"x")))

    def test_duplicate_payload_and_file_parent(self):
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message="Duplicate name:", category=UserWarning)
            duplicate = _package((_NAME, b"x"), ("file", b"a"), ("file", b"b"))
        self.assertRefused(duplicate)
        for name in ("FILE", "ｆｉｌｅ", "file/child"):
            with self.subTest(name=name):
                self.assertRefused(_package((_NAME, b"x"), ("file", b"a"), (name, b"b")))

    def test_prefix_tail_and_local_gaps(self):
        entries = ((_NAME, b"x"), ("file", b"y"))
        package = _package(*entries)
        self.assertRefused(b"prefix" + package)
        self.assertRefused(package + b"tail")

        # Insert an unreferenced gap and adjust the two directory offsets.
        second = package.index(b"PK\x03\x04", 4)
        damaged = bytearray(package[:second] + b"gap" + package[second:])
        central = damaged.index(b"PK\x01\x02")
        offset = damaged.index(b"PK\x01\x02", central + 4) + 42
        damaged[offset:offset + 4] = (second + 3).to_bytes(4, "little")
        damaged[-6:-2] = central.to_bytes(4, "little")
        self.assertRefused(bytes(damaged))

        # Move the central directory past a gap and update its recorded offset.
        central = package.index(b"PK\x01\x02")
        damaged = bytearray(package[:central] + b"gap" + package[central:])
        damaged[-6:-2] = (central + 3).to_bytes(4, "little")
        self.assertRefused(bytes(damaged))


class InventoryFixture:
    """Reproducible across the parent and isolated review worker."""

    def __init__(self):
        self.revision = "a" * 40
        self.tree = "b" * 40
        self.archives = {}
        self.observations = {}
        packages = {}
        identities = [("microsoft.bcl.cryptography", "10.0.16")]
        identities.extend((f"sample{i:02d}", "1.0.0") for i in range(34))
        for identity, version in identities:
            name = f"{identity}.{version}.nupkg"
            path = f"{identity}/{version}/{name}"
            block = name.encode()
            archive = _package((zipfile.ZipInfo(_NAME), block))
            self.archives[path] = archive
            packages[name] = {
                "path": path, "bytes": len(archive), "sha256": self.sha(archive),
            }
            certificate = {
                "role": "repository",
                "sha256": trust.FINGERPRINTS[0],
                "notBefore": "2025-01-01T00:00:00Z",
                "notAfter": "2026-01-01T00:00:00Z",
                "crl": ["https://crl.example.org/path/list.crl"],
            }
            timestamp = copy.deepcopy(certificate)
            timestamp.update(role="timestamp", sha256="C" * 64)
            self.observations[name] = {
                "blockSha256": self.sha(block),
                "certificates": [certificate, timestamp],
            }
        self.first = min(packages)
        self.last = max(packages)
        self.certificate = self.observations[self.first]["certificates"][0]
        self.ready = {
            "schema": "fleetory.local-public-sdk-readiness.v1",
            "revision": self.revision,
            "tree": self.tree,
            "sdk": "10.0.405",
            "subsetOnly": True,
            "executionAuthorized": False,
            "verifiedPackageSignatures": False,
            "phase7Complete": False,
            "packages": packages,
        }
        self.refresh_inventory()
        self.window = {
            "revision": self.revision,
            "sourceReview": {"path": "ignored", "sha256": None},
            "oldContextEligible": False,
            "crlFilesOpened": 0,
            "phase7Complete": False,
        }

    @staticmethod
    def sha(data):
        return hashlib.sha256(data).hexdigest()

    def refresh_inventory(self):
        packages = self.ready["packages"]
        self.ready["totalArchiveBytes"] = sum(item["bytes"] for item in packages.values())
        self.ready["sha256PackageInventory"] = self.sha(json.dumps(packages, sort_keys=True).encode())

    def seal(self):
        ready = json.dumps(self.ready).encode()
        self.window["sourceReview"]["sha256"] = self.sha(ready)
        window = json.dumps(self.window).encode()
        pins = inventory.Pins(self.revision, self.tree, self.sha(ready), self.sha(window),
                              ("crl.example.org",))
        return pins, ready, window

    def run_review(self):
        return inventory.review(*self.seal(), self.archives, json.dumps(self.observations).encode())


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.model = InventoryFixture()

    def test_complete_inventory(self):
        result = self.model.run_review()
        self.assertEqual(set(result["packages"]), set(self.model.observations))
        self.assertIs(result["verifiedPackageSignatures"], False)

    def test_record_digest_drift(self):
        pins, ready, window = self.model.seal()
        observations = json.dumps(self.model.observations).encode()
        for records in ((ready + b" ", window), (ready, window + b" ")):
            result = inventory.review(pins, *records, self.model.archives, observations)
            self.assertEqual(result, {"error": "records", "processed": 0})

    def test_wrong_window_binding(self):
        _, ready, _ = self.model.seal()
        self.assert_bad_record(ready, "0" * 64)

    def test_record_identity_and_authority(self):
        for record, field, value in (
            (self.model.ready, "revision", "c" * 40),
            (self.model.ready, "tree", "c" * 40),
            (self.model.ready, "schema", "unexpected"),
            (self.model.ready, "subsetOnly", False),
            (self.model.ready, "executionAuthorized", True),
            (self.model.ready, "verifiedPackageSignatures", True),
            (self.model.ready, "phase7Complete", True),
            (self.model.window, "revision", "c" * 40),
            (self.model.window, "oldContextEligible", True),
            (self.model.window, "crlFilesOpened", 1),
            (self.model.window, "crlFilesOpened", False),
            (self.model.ready, "sdk", "10.0.402"),
            (self.model.window, "phase7Complete", True),
        ):
            with self.subTest(field=field):
                original = record[field]
                record[field] = value
                self.assertEqual(self.model.run_review(), {"error": "records", "processed": 0})
                record[field] = original

    def test_duplicate_json_key(self):
        _, ready, _ = self.model.seal()
        ready = b'{"subsetOnly": true,' + ready[1:]
        self.assert_bad_record(ready, self.model.sha(ready))

    def assert_bad_record(self, ready, reference):
        self.model.window["sourceReview"]["sha256"] = reference
        window = json.dumps(self.model.window).encode()
        pins = inventory.Pins(self.model.revision, self.model.tree, self.model.sha(ready), self.model.sha(window),
                              ("crl.example.org",))
        result = inventory.review(pins, ready, window, self.model.archives, json.dumps(self.model.observations).encode())
        self.assertEqual(result, {"error": "records", "processed": 0})

    def test_wrong_package_count(self):
        item = self.model.ready["packages"].pop(self.model.last)
        del self.model.archives[item["path"]]
        del self.model.observations[self.model.last]
        self.model.refresh_inventory()
        self.assertEqual(self.model.run_review(), {"error": "records", "processed": 0})

    def test_traversal_in_inventory(self):
        item = self.model.ready["packages"][self.model.first]
        original = item["path"]
        item["path"] = "../" + original
        self.model.archives[item["path"]] = self.model.archives.pop(original)
        self.model.refresh_inventory()
        self.assertEqual(self.model.run_review(), {"error": "records", "processed": 0})

    def test_archive_mismatch_before_processing(self):
        path = self.model.ready["packages"][self.model.last]["path"]
        original = self.model.archives[path]
        for data in (original + b"x", original[:-1] + b"x"):
            self.model.archives[path] = data
            self.assertEqual(self.model.run_review(), {"error": "archives", "processed": 0})
        del self.model.archives[path]
        self.assertEqual(self.model.run_review(), {"error": "archives", "processed": 0})

    def test_invalid_last_envelope(self):
        item = self.model.ready["packages"][self.model.last]
        archive = _package(("payload", b"x"))
        self.model.archives[item["path"]] = archive
        item.update(bytes=len(archive), sha256=self.model.sha(archive))
        self.model.refresh_inventory()
        self.assertEqual(self.model.run_review(), {"error": "envelope", "processed": 34})

    def test_wrong_block_binding(self):
        self.model.observations[self.model.last]["blockSha256"] = self.model.observations[self.model.first]["blockSha256"]
        self.assertEqual(self.model.run_review(), {"error": "metadata", "processed": 34})

    def test_output_is_limited_and_sorted_with_no_grant(self):
        result = self.model.run_review()
        self.assertEqual(list(result["packages"]), sorted(self.model.observations))
        for flag in ("verifiedPackageSignatures", "revocationChecked", "executionAuthorized"):
            self.assertIs(result[flag], False)
        self.assertIs(result["generatedOnly"], True)
        row = result["packages"][self.model.first]
        self.assertEqual(set(row), {"sha256", "blockSha256", "certificates"})
        self.assertEqual(row["sha256"], self.model.ready["packages"][self.model.first]["sha256"])
        self.assertEqual(row["blockSha256"], self.model.observations[self.model.first]["blockSha256"])
        repository, timestamp = row["certificates"]
        self.assertEqual(repository, dict(self.model.certificate, repositoryCandidate=True))
        self.assertIs(timestamp["repositoryCandidate"], False)

    def test_fingerprint_match_is_limited_to_repository_candidates(self):
        for item in self.model.observations.values():
            repository, timestamp = item["certificates"]
            repository["sha256"] = "D" * 64
            timestamp["sha256"] = trust.FINGERPRINTS[1]
        result = self.model.run_review()
        for row in result["packages"].values():
            self.assertFalse(any(c["repositoryCandidate"] for c in row["certificates"]))

    def test_metadata_shape_and_intervals(self):
        for field, value in (
            ("sha256", "a" * 64), ("sha256", "A" * 63), ("sha256", "C" * 64),
            ("role", "timestamp"), ("role", "trusted"), ("role", "issuer"),
            ("notBefore", "2025-02-29T00:00:00Z"), ("notAfter", "2025-01-01T00:00:00Z"),
            ("notAfter", "2024-01-01T00:00:00Z"), ("notAfter", "2026-01-01T00:00:00+00:00"),
            ("crl", "https://crl.example.org/l.crl"), ("crl", self.model.certificate["crl"] * 2),
            ("privateData", "never logged"),
        ):
            with self.subTest(field=field), patch.dict(self.model.certificate, {field: value}):
                self.assertEqual(self.model.run_review(), {"error": "metadata", "processed": 0})

    def test_crl_text_refusals(self):
        for url in (
            "file:///local.crl", "ldap://crl.example.org/path.crl", "https://127.0.0.1/a.crl",
            "https://user@crl.example.org/a.crl", "https://crl.example.org:443/a.crl",
            "https://crl.example.org.attacker.net/x.crl", "https://crl.example.org/a.crl?x",
            "https://crl.example.org/a.crl#fragment", "https://crl.example.org/a.crl?",
            "https://crl.example.org/a.crl#", "https://crl.example.org/x//y.crl",
            "https://crl.example.org/%2e%2e/x.crl", "https://crl.example.org/../x.crl",
            "https://crl.example.org/a\nb.crl", "https://crl.example.org/a\\b.crl",
        ):
            with self.subTest(url=url), patch.dict(self.model.certificate, crl=[url]):
                self.assertEqual(self.model.run_review(), {"error": "metadata", "processed": 0})

    def test_missing_extra_and_duplicate_observations(self):
        for key in (self.model.last, "unexpected"):
            with patch.dict(self.model.observations):
                if key == self.model.last:
                    self.model.observations.pop(key)
                else:
                    self.model.observations[key] = {}
                self.assertEqual(self.model.run_review(), {"error": "metadata", "processed": 0})
        duplicate = b'{"' + self.model.first.encode() + b'": {},' + json.dumps(self.model.observations).encode()[1:]
        self.assertEqual(inventory.review(*self.model.seal(), self.model.archives, duplicate),
                         {"error": "metadata", "processed": 0})

    def test_inconsistent_description_of_same_fingerprint(self):
        self.model.observations[self.model.last]["certificates"][0]["crl"] = []
        self.assertEqual(self.model.run_review(), {"error": "metadata", "processed": 34})

    def test_replayed_block_in_distinct_archive(self):
        item = self.model.ready["packages"][self.model.last]
        archive = _package(("payload", b"other"), (_NAME, self.model.first.encode()))
        self.model.archives[item["path"]] = archive
        item.update(bytes=len(archive), sha256=self.model.sha(archive))
        self.model.refresh_inventory()
        self.model.observations[self.model.last] = self.model.observations[self.model.first]
        self.assertEqual(self.model.run_review(), {"error": "metadata", "processed": 34})

    def test_deadline_expiry_and_clock_failure_leave_no_partial_results(self):
        for tick in (-1, 300_000_000_000, OSError("clock error")):
            with self.subTest(tick=tick), patch.object(inventory.time, "monotonic_ns",
                                                      side_effect=[0, 0, 0, 0, 0, tick]):
                self.assertEqual(self.model.run_review(), {"error": "deadline", "processed": 1})

    def test_block_copy_is_cleared_even_on_failure(self):
        block = bytearray(b"generated copy")
        with patch.object(envelope, "extract_signature", return_value=block), \
             patch.object(inventory, "digest", side_effect=ValueError):
            with self.assertRaises(ValueError):
                inventory._block_hash(b"", envelope.ExpansionBudget())
        self.assertEqual(block, bytearray(len(block)))

    def test_expansion_budget_applies_across_packages(self):
        budget = envelope.ExpansionBudget(3)
        data = _package((_NAME, b"ab"))
        self.assertEqual(envelope.extract_signature(data, budget=budget), b"ab")
        self.assertEqual(budget.remaining, 1)
        with self.assertRaisesRegex(ValueError, "Package envelope refused"):
            envelope.extract_signature(data, budget=budget)


if __name__ == "__main__":
    unittest.main()

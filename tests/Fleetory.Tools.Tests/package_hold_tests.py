"""Generated held-file model. The owned temp tree is the only input location."""
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "eng/pilot"))
from audit_archive import ArchiveError
from package_review import generated_hold, inventory
import package_inventory_tests as models


class GeneratedPackageCase(unittest.TestCase):
    def setUp(self):
        self.started_ns = time.monotonic_ns()
        fixture = self.fixture = models.InventoryFixture()
        self.packages = fixture.ready["packages"]
        self.archives = fixture.archives
        self.root = self.create_root("fleetory-package-model-")
        self.created = {".": self.identity(self.root.lstat())}
        self.populate(self.root, self.created)
        self.first = self.root / self.packages[fixture.first]["path"]
        self.last = self.root / self.packages[fixture.last]["path"]
        self.first_pin = self.packages[fixture.first]

    @staticmethod
    def identity(info):
        return [info.st_dev, info.st_ino]

    def create_root(self, prefix):
        root = Path(tempfile.gettempdir()).resolve(strict=True) / (prefix + uuid.uuid4().hex)
        root.mkdir(mode=0o700)
        self.addCleanup(self.remove_own_tree, root, root.lstat())
        return root

    def remove_own_tree(self, root, initial):
        self.assertEqual(root.parent, Path(tempfile.gettempdir()).resolve(strict=True))
        self.assertRegex(root.name, r"^(?:fleetory-package-model-|wrong-)[a-f0-9]{32}$")
        self.assertEqual(root.resolve(strict=True), root)
        self.assertGreater(initial.st_ino, 0)
        self.assertTrue(os.path.samestat(root.lstat(), initial))
        shutil.rmtree(root)
        self.assertFalse(root.exists())

    def populate(self, root, created):
        for path, data in self.archives.items():
            target = root / path
            target.parent.mkdir(parents=True)
            with target.open("xb") as stream:
                stream.write(data)
                stream.flush()
                created[path] = self.identity(os.fstat(stream.fileno()))


class GeneratedHoldTests(GeneratedPackageCase):
    def hold(self):
        return generated_hold.hold(self.root, self.packages, self.started_ns, created=self.created)

    def assert_refused(self):
        with self.assertRaises((ValueError, OSError, ArchiveError)):
            with self.hold():
                self.fail("Unexpected capture")

    def test_exact_capture_and_release(self):
        with self.hold() as captured:
            self.assertIsInstance(captured, dict)
            self.assertEqual(len(captured), 35)
            self.assertEqual(captured, self.archives)
        self.first.unlink()

    def test_wrong_root_with_matching_files(self):
        wrong = self.create_root("wrong-")
        nested = wrong / self.root.name
        nested.mkdir()
        for target in (wrong, nested):
            with self.subTest(root=target):
                created = {".": self.identity(target.lstat())}
                self.populate(target, created)
                with self.assertRaises(ValueError):
                    with generated_hold.hold(target, self.packages, time.monotonic_ns(), created=created):
                        self.fail("Unexpected capture")

    def test_traversal_to_same_file(self):
        self.first_pin["path"] = "unused/../" + self.first_pin["path"]
        self.assert_refused()

    def test_case_only_alias(self):
        alias = self.first.with_name(self.first.name.upper())
        self.first.rename(alias)
        self.assertEqual(os.listdir(self.first.parent), [alias.name])
        self.assert_refused()

    def test_wrong_count(self):
        self.packages.pop(next(iter(self.packages)))
        self.assert_refused()

    def test_size_and_digest_mismatch(self):
        original = self.last.read_bytes()
        for data in (original + b"x", original[:-1] + b"x"):
            with self.subTest(size=len(data)):
                self.last.write_bytes(data)
                self.assert_refused()
                self.first.rename(self.first.with_suffix(".released")).rename(self.first)

    def test_missing_last_archive_refused_before_read(self):
        self.last.unlink()
        with patch.object(generated_hold.files, "relative_open") as opener:
            self.assert_refused()
            opener.assert_not_called()

    def test_hard_link(self):
        alias = self.create_root("wrong-") / "alias"
        os.link(self.first, alias)
        self.assertTrue(alias.samefile(self.first))
        self.assertEqual(self.first.stat().st_nlink, 2)
        self.assert_refused()

    def test_symlink_to_identical_bytes(self):
        target = self.create_root("wrong-") / "target"
        self.first.rename(target)
        try:
            self.first.symlink_to(target)
        except (NotImplementedError, OSError) as exc:
            if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
                raise
            # On hosts without symlink privileges, test a reparse-point refusal.
            self.first.write_bytes(target.read_bytes())
            original = Path.lstat

            def flagged(path):
                info = original(path)
                if path == self.first:
                    from types import SimpleNamespace
                    return SimpleNamespace(st_file_attributes=0x400, st_mode=info.st_mode, st_nlink=1)
                return info
            with patch.object(Path, "lstat", flagged):
                self.assert_refused()
            return
        self.assert_refused()

    def test_expired_start(self):
        with self.assertRaises((ValueError, TimeoutError)):
            with generated_hold.hold(self.root, self.packages, time.monotonic_ns() - 10**15, created=self.created):
                self.fail("Unexpected capture")

    def test_release_after_body_exception(self):
        with self.assertRaisesRegex(RuntimeError, "^body failure$"):
            with self.hold():
                raise RuntimeError("body failure")
        self.first.unlink()
        self.last.unlink()

    def assert_windows_denial(self, error):
        self.assertEqual(os.name, "nt")
        self.assertIn(error.winerror, (5, 32, 33))

    def test_replacement_during_capture(self):
        original = self.first.stat()
        replacement = self.create_root("wrong-") / "replacement"
        replacement.write_bytes(self.archives[self.first_pin["path"]])
        os.utime(replacement, ns=(original.st_atime_ns, original.st_mtime_ns))
        self.assertEqual(replacement.stat().st_mtime_ns, original.st_mtime_ns)
        self.assertFalse(os.path.samestat(replacement.stat(), original))
        replaced = False
        try:
            with self.hold() as captured:
                try:
                    os.replace(replacement, self.first)
                except PermissionError as error:
                    self.assert_windows_denial(error)
                    self.assertTrue(os.path.samestat(self.first.stat(), original))
                else:
                    replaced = True
                self.assertEqual(captured, self.archives)
        except ValueError:
            self.assertTrue(replaced)
            self.assertFalse(os.path.samestat(self.first.stat(), original))
        else:
            self.assertFalse(replaced)
            os.replace(replacement, self.first)
        self.assertEqual(self.first.read_bytes(), self.archives[self.first_pin["path"]])

    def test_late_case_alias(self):
        alias = self.first.with_name(self.first.name.upper())
        renamed = False
        try:
            with self.hold():
                try:
                    self.first.rename(alias)
                except PermissionError as error:
                    self.assert_windows_denial(error)
                    self.assertEqual(os.listdir(self.first.parent), [self.first.name])
                else:
                    renamed = True
                    self.assertEqual(os.listdir(self.first.parent), [alias.name])
        except ValueError:
            self.assertTrue(renamed)
        else:
            self.assertFalse(renamed)

    def test_no_redirect_via_raw_root_string(self):
        for root in (str(self.root) + os.sep + ".", str(self.root.parent / "alias" / ".." / self.root.name)):
            with self.subTest(root=root), self.assertRaises(ValueError):
                with generated_hold.hold(root, self.packages, time.monotonic_ns(), created=self.created):
                    self.fail("Unexpected capture")

    def test_exact_directory_shapes(self):
        for directory in (self.root, self.first.parent, self.first.parent.parent):
            unexpected = directory / "other"
            unexpected.touch()
            self.assert_refused()
            unexpected.unlink()

    def test_no_acceptance_if_time_expires_after_yield(self):
        with patch.object(inventory, "_within_budget", return_value=True) as within:
            with self.assertRaises(ValueError):
                with self.hold():
                    within.return_value = False
        self.first.unlink()

    def test_no_leaked_descriptors_on_success_or_failure(self):
        opened = []
        delegate = generated_hold.files.relative_open

        def observe(*args):
            fd = delegate(*args)
            opened.append(fd)
            return fd

        with patch.object(generated_hold.files, "relative_open", side_effect=observe):
            with self.hold():
                self.assertEqual(len(opened), 35)
                self.assertEqual(len(set(opened)), 35)
                self.assertTrue(all(not os.get_inheritable(fd) for fd in opened))
            self.assert_closed(opened)
            opened.clear()
            self.last.write_bytes(b"x" * self.last.stat().st_size)
            self.assert_refused()
            self.assertEqual(len(opened), 35)
            self.assert_closed(opened)

    def assert_closed(self, opened):
        for fd in opened:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_creator_drift_precedes_first_file_read(self):
        for key in (".", self.first_pin["path"]):
            with self.subTest(key=key), patch.dict(self.created, {key: [9876, 1234]}):
                with patch.object(generated_hold.files, "relative_open") as opener:
                    self.assert_refused()
                    opener.assert_not_called()

    def test_changed_named_identity_on_release(self):
        original = generated_hold.files.file_state
        target = self.first.stat().st_ino

        def drift(info):
            state = original(info)
            if state[1] == target:
                return (state[0], state[1] + 1, *state[2:])
            return state

        with self.assertRaises(ValueError), patch.object(generated_hold.files, "file_state") as check:
            check.side_effect = original
            with self.hold():
                check.side_effect = drift

    def test_hard_link_added_while_held(self):
        alias = self.create_root("wrong-") / "alias"
        linked = False
        try:
            with self.hold():
                try:
                    os.link(self.first, alias)
                except PermissionError as error:
                    self.assert_windows_denial(error)
                    self.assertFalse(alias.exists())
                else:
                    linked = True
                    self.assertTrue(alias.samefile(self.first))
                    self.assertEqual(self.first.stat().st_nlink, 2)
        except ValueError:
            self.assertTrue(linked)
        else:
            self.assertFalse(linked)

    def test_one_bounded_read_per_file(self):
        reads = []

        original = os.read

        def observe(fd, size):
            reads.append((self.identity(os.fstat(fd)), size))
            return original(fd, size)

        with patch.object(generated_hold.os, "read", observe):
            with self.hold() as captured:
                self.assertEqual(captured, self.archives)
        self.assertCountEqual(reads, [
            (self.created[path], len(data) + 1) for path, data in self.archives.items()
        ])

    def test_result_discarded_on_late_dictionary_substitution(self):
        pins, ready, window = self.fixture.seal()
        evaluate = inventory._evaluate

        def replace_after_review(expected, selection, archives, rows, started):
            output = evaluate(expected, selection, archives, rows, started)
            self.assertEqual(len(output["packages"]), 35)
            archives.clear()
            return output

        with patch.object(inventory, "_evaluate", replace_after_review):
            result = generated_hold.review_generated(self.root, self.created, self.started_ns,
                                                     pins, ready, window, json.dumps(self.fixture.observations).encode())
        self.assertEqual(result, {"error": "files", "processed": 0})

    def test_model_join_before_release(self):
        pins, ready, window = self.fixture.seal()
        observations = json.dumps(self.fixture.observations).encode()
        result = generated_hold.review_generated(self.root, self.created, self.started_ns,
                                                  pins, ready, window, observations)
        self.assertEqual(set(result["packages"]), set(self.packages))
        self.assertIs(result["verifiedPackageSignatures"], False)


if __name__ == "__main__":
    unittest.main()

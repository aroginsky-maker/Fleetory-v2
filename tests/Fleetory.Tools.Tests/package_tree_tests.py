"""Only generated ZIPs. The supervising process owns the root throughout."""
import json
import os
from pathlib import Path
import queue
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent))
import package_channel as channel
from package_channel_tests import assert_reaped
from package_deadline_tests import _expire, _remaining, _EXPIRED
from package_hold_tests import GeneratedPackageCase, models, generated_hold, inventory
import package_tree_guard as guard


def _creator(nonce, origin, device, inode, mode):
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        return 40
    if mode not in ("normal", "crash", "disconnect", "expiry") or uuid.UUID(nonce).hex != nonce:
        return 40
    started = int(origin)
    lifetime = 6 if mode == "expiry" else 13
    if not _remaining(started, lifetime):
        return 42
    threading.Thread(target=_expire, args=(started, lifetime), daemon=True).start()

    root = Path(tempfile.gettempdir()).resolve(strict=True) / ("fleetory-package-model-" + nonce)
    initial = root.lstat()
    if (not stat.S_ISDIR(initial.st_mode) or getattr(initial, "st_file_attributes", 0) & 0x400
            or initial.st_ino <= 0 or (initial.st_dev, initial.st_ino) != (int(device), int(inode))
            or root.resolve(strict=True) != root or os.listdir(root)):
        return 41

    model = models.InventoryFixture()
    guard.layout(root, initial, model.archives)
    writer = GeneratedPackageCase()
    writer.archives = model.archives
    created = {".": writer.identity(initial)}
    writer.populate(root, created)
    print(json.dumps(created, separators=(",", ":")), flush=True)
    if sys.stdin.buffer.readline(4) != b"GO\n":
        return 43
    with generated_hold.hold(root, model.ready["packages"], started, created=created) as held:
        if held != model.archives:
            return 41
        print("HELD 35", flush=True)
        end = sys.stdin.buffer.readline(5)
    return 0 if mode == "normal" and end == b"END\n" and _remaining(started, lifetime) else 43


def _reports(pipe, events):
    try:
        with pipe:
            for maximum in (16384, 10):
                line = pipe.readline(maximum + 1)
                if len(line) > maximum or not line.endswith(b"\n"):
                    return
                events.put(line.removesuffix(b"\n").removesuffix(b"\r"))
            events.put(pipe.read(1))
    finally:
        events.put(None)


class LossTests(unittest.TestCase):
    def exercise(self, mode, expected):
        started = time.monotonic_ns()
        model = models.InventoryFixture()
        nonce = uuid.uuid4().hex
        root = Path(tempfile.gettempdir()).resolve(strict=True) / ("fleetory-package-model-" + nonce)
        root.mkdir(mode=0o700)
        initial = root.lstat()
        command = [sys.executable, "-I", "-B", "-S", str(HERE), "--creator", nonce, str(started),
                   str(initial.st_dev), str(initial.st_ino), mode]
        env = {key: os.environ[key] for key in ("WINDIR", "SystemRoot", "TEMP", "TMP", "TMPDIR")
               if key in os.environ}
        events = queue.SimpleQueue()
        accepted = None
        child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, close_fds=True, env=env)
        reader = threading.Thread(target=_reports, args=(child.stdout, events), daemon=True)
        try:
            reader.start()
            reply = inventory.strict_json(events.get(timeout=_remaining(started, 5)), 16384)
            accepted = guard.accept(root, initial, model.archives, reply)
            self.assertEqual(len(accepted), 106)
            child.stdin.write(b"GO\n")
            child.stdin.flush()
            self.assertEqual(events.get(timeout=_remaining(started, 5)), b"HELD 35")
            self.assertGreater(_remaining(started, 5), 0)
            self.assertIsNone(child.poll())
            if mode == "normal":
                child.stdin.write(b"END\n")
                child.stdin.close()
            elif mode == "crash":
                child.kill()
            elif mode == "disconnect":
                child.stdin.close()
            # Expiry intentionally leaves both pipes open and sends nothing.
            self.assertEqual(child.wait(timeout=_remaining(started, 15)), expected)
            self.assertEqual(events.get(timeout=_remaining(started, 15)), b"")
            self.assertEqual(child.stderr.read(1), b"")
            if mode == "expiry":
                self.assertEqual(_remaining(started, 6), 0)
        finally:
            self.assertTrue(channel._release(child, [(reader, child.stdout)]))
            assert_reaped(self, child)
            if accepted is not None:
                guard.erase(root, initial, model.archives, accepted)
                with self.assertRaises(FileNotFoundError):
                    root.lstat()
        self.assertGreater(_remaining(started, 15), 0)

    def test_normal_release(self):
        self.exercise("normal", 0)

    def test_creator_killed_under_hold(self):
        self.exercise("crash", 1 if os.name == "nt" else -signal.SIGKILL)

    def test_creator_expires_under_hold(self):
        self.exercise("expiry", _EXPIRED)

    def test_command_pipe_lost_under_hold(self):
        self.exercise("disconnect", 43)


class Refusals(GeneratedPackageCase):
    def setUp(self):
        super().setUp()
        self.initial = self.root.lstat()
        self.accepted = guard.accept(self.root, self.initial, self.archives, self.created)
        self.assertEqual(len(self.accepted), 106)
        self.sibling = self.create_root("wrong-")
        (self.sibling / "marker").write_bytes(b"unrelated")

    def tree(self, root):
        return {
            path: (self.identity(path.lstat()), path.read_bytes() if path.is_file() else None)
            for path in (root, *root.rglob("*"))
        }

    def assert_refused(self, target=None):
        before = self.tree(self.root)
        sibling = self.tree(self.sibling)
        with self.assertRaises((ValueError, OSError)):
            guard.erase(target or self.root, self.initial, self.archives, self.accepted)
        self.assertTrue(self.first.is_file())
        self.assertTrue(self.last.is_file())
        self.assertEqual(self.tree(self.root), before)
        self.assertEqual(self.tree(self.sibling), sibling)

    def test_missing_or_substituted_creator_map(self):
        omitted = self.created.copy()
        omitted.pop(self.first_pin["path"])
        changed = {**self.created, ".": self.created[self.first_pin["path"]]}
        wrong_type = {**self.created, ".": [float(self.created["."][0]), self.created["."][1]]}
        original = self.tree(self.root)
        for reply in (None, omitted, changed, wrong_type, self.accepted):
            with self.assertRaises(ValueError):
                guard.accept(self.root, self.initial, self.archives, reply)
        self.assertEqual(self.tree(self.root), original)

    def test_erase_requires_independent_directory_identities(self):
        self.accepted = self.created.copy()
        self.assert_refused()

    def test_identical_tree_under_different_nonce(self):
        other = self.create_root("fleetory-package-model-")
        self.populate(other, {})
        original = self.tree(other)
        self.assert_refused(other)
        self.assertEqual(self.tree(other), original)

    def test_changed_content(self):
        data = self.last.read_bytes()
        self.last.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        self.assert_refused()

    def test_extra_entry(self):
        (self.root / "extra").mkdir()
        self.assert_refused()

    def test_same_bytes_new_file(self):
        replacement = self.sibling / "replacement"
        replacement.write_bytes(self.last.read_bytes())
        replacement.replace(self.last)
        self.assert_refused()

    def test_external_hardlink(self):
        (self.sibling / "alias").hardlink_to(self.last)
        self.assert_refused()

    def test_replaced_parent_preserving_files(self):
        parent = self.last.parent
        old = parent.rename(self.sibling / "original")
        parent.mkdir()
        for child in old.iterdir():
            child.rename(parent / child.name)
        self.assertEqual(self.identity(self.last.lstat()), self.created[self.last.relative_to(self.root).as_posix()])
        self.assert_refused()

    def test_unknown_root(self):
        self.populate(self.sibling, {})
        self.assert_refused(self.sibling)


if __name__ == "__main__":
    if len(sys.argv) == 7 and sys.argv[1] == "--creator":
        try:
            code = _creator(*sys.argv[2:])
        except Exception:
            code = 45
        sys.exit(code)
    suite = unittest.main(exit=False)
    if not suite.result.wasSuccessful() or suite.result.testsRun != 13 or suite.result.skipped:
        raise SystemExit(1)
    print("GENERATED TREE PASS 4 exits, 9 refusals, 35 files, 71 directories")

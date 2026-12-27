"""Portable subprocess rehearsal with generated ZIPs, one clock and no live inputs."""
import json
import os
import signal
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import uuid

HERE = Path(__file__).resolve()
sys.path[:0] = [str(HERE.parent), str(HERE.parents[2] / "eng/pilot")]
from fresh_server_pair import digest, strict_json
from package_review import generated_hold, inventory
import package_hold_tests as fixtures
from package_inventory_tests import InventoryFixture

_SECOND = 1_000_000_000
_CALL = 15
_SHORT = 6
_EXPIRED = 37
_SCENARIOS = ("pass", "frame", "window", "stale", "child", "parent")


def _remaining(started, seconds):
    elapsed = time.monotonic_ns() - started
    if elapsed < 0:
        return 0
    return max(0, min(seconds * _SECOND, inventory._LIFETIME_NS) - elapsed) / _SECOND


def _expire(started, seconds):
    threading.Event().wait(_remaining(started, seconds))
    os._exit(_EXPIRED)


def _stall_with_files(expected, packages, archives, observations, started):
    if len(archives) != 35 or packages.keys() != {path.rsplit('/', 1)[-1] for path in archives}:
        raise ValueError
    print("HELD 35", flush=True)
    threading.Event().wait(2 * _CALL)
    raise TimeoutError


def _serialize(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _worker(case, nonce, origin, frame_hash):
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        return 40
    if case not in _SCENARIOS or uuid.UUID(nonce).hex != nonce:
        return 40
    started = int(origin)
    limit = _SHORT if case == "child" else _CALL
    if not _remaining(started, limit):
        return 42
    threading.Thread(target=_expire, args=(started, limit), daemon=True).start()

    # Only the creator identities cross the pipe. Regenerate the entire model here.
    payload = sys.stdin.buffer.read(65537)
    if digest(payload) != frame_hash:
        return 41
    created = strict_json(payload, 65536)
    root = Path(tempfile.gettempdir()).resolve(strict=True) / ("fleetory-package-model-" + nonce)
    fixture = InventoryFixture()
    pins, ready, window = fixture.seal()
    if case == "window":
        window += b" "
    if case in ("child", "parent"):
        inventory._evaluate = _stall_with_files
    result = generated_hold.review_generated(root, created, started, pins, ready, window,
                                             _serialize(fixture.observations))
    if "error" in result:
        return 43 if result == {"error": "records", "processed": 0} else 44
    if not _remaining(started, limit):
        return 42
    print(digest(_serialize(result)), flush=True)
    return 0


def _expected_digest(fixture):
    packages = {}
    for name, row in fixture.observations.items():
        certs = [dict(item, repositoryCandidate=item["role"] == "repository") for item in row["certificates"]]
        packages[name] = dict(sha256=fixture.ready["packages"][name]["sha256"],
                              blockSha256=row["blockSha256"], certificates=certs)
    return digest(_serialize(dict(packages=packages, generatedOnly=True, verifiedPackageSignatures=False,
                                  revocationChecked=False, executionAuthorized=False)))


class PackageDeadlineTests(fixtures.GeneratedPackageCase):
    def run_worker(self, case):
        frame = _serialize(self.created)
        origin = self.started_ns - (inventory._LIFETIME_NS if case == "stale" else 0)
        nonce = self.root.name.removeprefix("fleetory-package-model-")
        args = [sys.executable, "-I", "-B", "-S", str(HERE), "--worker", case, nonce, str(origin), digest(frame)]
        if case == "frame":
            frame += b" "
        limit = _SHORT if case == "parent" else _CALL
        environment = {key: os.environ[key] for key in ("WINDIR", "SystemRoot", "TEMP", "TMP", "TMPDIR")
                       if key in os.environ}
        timed_out = False
        with subprocess.Popen(args, cwd=HERE.parent, env=environment, close_fds=True, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                out, errors = child.communicate(frame, timeout=_remaining(self.started_ns, limit))
            except subprocess.TimeoutExpired:
                self.assertIsNone(child.poll(), "Worker exited before the supervisor could terminate it")
                timed_out = True
                child.kill()
                out, errors = child.communicate(timeout=3)
        self.assertIsNotNone(child.poll())
        self.assertFalse(errors)
        self.assertEqual(timed_out, case == "parent")
        # A Windows file opened without delete sharing must be movable again.
        moved = self.first.rename(self.first.with_suffix(".released"))
        moved.rename(self.first)
        self.assertEqual(self.identity(self.first.lstat()), self.created[self.first_pin["path"]])
        if not timed_out:
            self.assertGreater(_remaining(self.started_ns, limit), 0)
        return child.returncode, out.decode("ascii").splitlines()

    def test_digest_after_release(self):
        self.assertEqual(self.run_worker("pass"), (0, [_expected_digest(self.fixture)]))

    def test_changed_creator_frame(self):
        self.assertEqual(self.run_worker("frame"), (41, []))

    def test_changed_window(self):
        self.assertEqual(self.run_worker("window"), (43, []))

    def test_stale_before_read(self):
        self.assertEqual(self.run_worker("stale"), (42, []))

    def test_worker_expires_while_held(self):
        self.assertEqual(self.run_worker("child"), (_EXPIRED, ["HELD 35"]))

    def test_parent_terminates_stalled_worker(self):
        code, lines = self.run_worker("parent")
        self.assertEqual(code, 1 if os.name == "nt" else -signal.SIGKILL)
        self.assertEqual(lines, ["HELD 35"])

    def test_no_fresh_budget_inside_inventory(self):
        pins, ready, window = self.fixture.seal()
        evaluate = inventory._evaluate
        seen = []

        def observe(expected, packages, archives, observations, started):
            seen.append(started)
            return evaluate(expected, packages, archives, observations, started)

        with patch.object(inventory, "_evaluate", observe):
            result = generated_hold.review_generated(self.root, self.created, self.started_ns,
                                                     pins, ready, window, _serialize(self.fixture.observations))
        self.assertEqual(seen, [self.started_ns])
        self.assertEqual(digest(_serialize(result)), _expected_digest(self.fixture))


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[1] == "--worker":
        try:
            code = _worker(*sys.argv[2:])
        except Exception:
            code = 45
        sys.exit(code)
    unittest.main()

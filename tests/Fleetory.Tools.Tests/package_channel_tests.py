"""Real, fixed, synthetic Python children for the package test channel."""
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import package_channel as channel


def child_command(body):
    return [os.path.abspath(sys.executable), "-I", "-B", "-S", "-c", body]


def assert_reaped(test, child):
    # Do not let an extra poll or wait here reap a child missed by the channel.
    test.assertIsNotNone(child.returncode)
    test.assertTrue(all(pipe.closed for pipe in (child.stdin, child.stdout, child.stderr)))
    if os.name == "nt":
        import _winapi
        test.assertEqual(_winapi.WaitForSingleObject(int(child._handle), 0), _winapi.WAIT_OBJECT_0)
    else:
        with test.assertRaises(ChildProcessError):
            os.waitpid(child.pid, os.WNOHANG)


class ChannelTests(unittest.TestCase):
    def test_preflight(self):
        start = time.monotonic_ns()
        with patch.object(channel.subprocess, "Popen") as child:
            for invalid in (True, 1.0, None, -1, start - 15_000_000_000, start + 60_000_000_000):
                self.assertEqual(channel.exchange(b"", invalid, []), ("expired", b""))
            for frame in (bytearray(), None, "text", bytes(65537)):
                self.assertEqual(channel.exchange(frame, start, []), ("size", b""))
            for bad_limit in (0, -1, 16, True, None, 2.5):
                with self.assertRaises(ValueError):
                    channel.exchange(b"", start, [], bad_limit)
            for command in ([], ["relative"], [123], "shell"):
                self.assertEqual(channel.exchange(b"", start, command), ("transfer", b""))
            child.assert_not_called()

    def test_process_and_thread_start_failure(self):
        command = child_command("import time;time.sleep(15)")
        with patch.object(channel.subprocess, "Popen", side_effect=OSError):
            self.assertEqual(channel.exchange(b"", time.monotonic_ns(), command), ("transfer", b""))
        with patch.object(channel.threading.Thread, "start", side_effect=RuntimeError):
            verdict, child = self.observe(command, b"", 5)
        self.assertEqual(verdict, ("transfer", b""))
        assert_reaped(self, child)

    def test_short_writes_and_reads(self):
        start = time.monotonic_ns() + 3_000_000_000
        from unittest.mock import Mock
        pipe = Mock()
        pipe.write.side_effect = [1, 2]
        self.assertEqual(channel._write_frame(pipe, b"abc", start), b"")
        self.assertEqual(bytes(pipe.write.call_args.args[0]), b"bc")
        pipe.write.side_effect = [0]
        self.assertIsNone(channel._write_frame(pipe, b"x", start))
        pipe.read.side_effect = [b"a", b"b", b""]
        self.assertEqual(channel._read_reply(pipe, 2, start), b"ab")
        self.assertEqual([args.args[0] for args in pipe.read.call_args_list], [3, 2, 1])
        pipe.read.side_effect = [b"ab", b"c"]
        self.assertIsNone(channel._read_reply(pipe, 2, start))

    def test_rejected_children_leave_no_data_or_open_pipes(self):
        prefix = "import sys,time; assert sys.stdin.buffer.read()==b'fixture';"
        write = "sys.stdout.buffer.write(b'x'*16385);sys.stdout.flush()"
        warn = "sys.stderr.buffer.write(b'x');sys.stderr.flush()"
        for body, expected in (
            (write, "output"), (warn, "error"), (write + ";time.sleep(12)", "output"),
            (warn + ";time.sleep(12)", "error"), ("print(1);sys.exit(41)", "transfer"),
            ("print(1);sys.exit(1)", "transfer"), ("sys.exit(0)", "transfer"), ("sys.exit(41)", "frame")
        ):
            with self.subTest(body=body):
                command = child_command(prefix + body)
                verdict, child = self.observe(command, b"fixture", 5)
                self.assertEqual(verdict, (expected, b""))
                assert_reaped(self, child)

    def observe(self, command, frame, seconds):
        launch = channel.subprocess.Popen
        seen = []

        def track(*a, **kw):
            seen.append(launch(*a, **kw))
            return seen[-1]

        with patch.object(channel.subprocess, "Popen", side_effect=track):
            verdict = channel.exchange(frame, time.monotonic_ns(), command, seconds)
        self.assertEqual(len(seen), 1)
        return verdict, seen[0]

    def test_timeout_reaps_only_its_child(self):
        sibling = child_command("import sys;sys.exit(0 if sys.stdin.buffer.read()==b'finish' else 2)")
        held = child_command("import time;print('partial',flush=True);time.sleep(15)")
        with subprocess.Popen(sibling, stdin=subprocess.PIPE, close_fds=True) as control:
            try:
                verdict, child = self.observe(held, bytes(65536), 2)
                self.assertEqual(verdict, ("expired", b""))
                assert_reaped(self, child)
                self.assertEqual(child.returncode, 1 if os.name == "nt" else -signal.SIGKILL)
                self.assertIsNone(control.poll())
                control.communicate(b"finish", timeout=3)
                self.assertEqual(control.returncode, 0)
            finally:
                if control.poll() is None:
                    control.kill()
                    control.wait(timeout=3)

    def test_inherited_environment_is_filtered(self):
        command = child_command("import os;print('present' if 'FLEETORY_SYNTHETIC_CANARY' in os.environ else 'absent',end='')")
        key = "FLEETORY_SYNTHETIC_CANARY"
        if key not in os.environ:
            self.addCleanup(os.environ.pop, key, None)
            os.environ[key] = "generated"
        verdict, child = self.observe(command, b"", 5)
        self.assertEqual(verdict, ("done", b"absent"))
        assert_reaped(self, child)

    def test_cleanup_refusal_cannot_return_a_positive_reply(self):
        release = channel._release

        def refuse(child, workers):
            self.assertTrue(release(child, workers))
            return False

        with patch.object(channel, "_release", side_effect=refuse):
            verdict, child = self.observe(child_command("print('accepted')"), b"", 5)
        self.assertEqual(verdict, ("transfer", b""))
        assert_reaped(self, child)


class HandleTests(unittest.TestCase):
    def test_exchange_excludes_inheritable_file(self):
        probe = """
import os
import sys

number = int(sys.argv[1])
if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    file_type = kernel.GetFileType
    file_type.argtypes = (wintypes.HANDLE,)
    file_type.restype = wintypes.DWORD
    lookup = kernel.GetFinalPathNameByHandleW
    lookup.argtypes = (wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD)
    lookup.restype = wintypes.DWORD
    path = ctypes.create_unicode_buffer(32768)
    # Startup can reuse the numeric slot for a pipe or another kernel object.
    inherited = False
    # A closed slot can report ERROR_INVALID_HANDLE or raise STATUS_INVALID_HANDLE.
    ctypes.set_last_error(0)
    try:
        kind = file_type(number)
    except OSError as exc:
        if exc.winerror != -1073741816:  # STATUS_INVALID_HANDLE (0xC0000008)
            raise
        kind = 0
    else:
        if not kind and ctypes.get_last_error() not in (0, 6):
            raise ctypes.WinError(ctypes.get_last_error())
    if kind == 1:  # FILE_TYPE_DISK
        length = lookup(number, path, len(path), 0)
        if not 0 < length < len(path):
            raise RuntimeError("Cannot identify disk handle")
        inherited = os.path.samefile(path.value, sys.argv[2])
else:
    import errno

    try:
        info = os.fstat(number)
    except OSError as error:
        if error.errno != errno.EBADF:
            raise
        inherited = False
    else:
        inherited = (info.st_dev, info.st_ino) == tuple(map(int, sys.argv[2:]))
sys.stdout.buffer.write(b"present" if inherited else b"absent")
"""
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "probe")
            with open(path, "w+b") as owner:
                fd = owner.fileno()
                os.set_inheritable(fd, True)
                self.assertTrue(os.get_inheritable(fd))
                if os.name == "nt":
                    import msvcrt

                    handle = msvcrt.get_osfhandle(fd)
                    startup = subprocess.STARTUPINFO()
                    startup.lpAttributeList = {"handle_list": [handle]}
                    options = {"startupinfo": startup}
                    identity = [str(handle), path]
                else:
                    info = os.fstat(fd)
                    options = {"pass_fds": (fd,)}
                    identity = [str(fd), str(info.st_dev), str(info.st_ino)]

                command = [*child_command(probe), *identity]
                control = subprocess.run(
                    command, close_fds=True, stdin=subprocess.DEVNULL,
                    capture_output=True, timeout=15, check=True, **options,
                )
                self.assertEqual(control.stdout, b"present")
                self.assertTrue(os.get_inheritable(fd))
                self.assertEqual(channel.exchange(b"", time.monotonic_ns(), command), ("done", b"absent"))
                self.assertTrue(os.path.samestat(os.fstat(fd), os.stat(path)))
                owner.write(b"owned")
                owner.seek(0)
                self.assertEqual(owner.read(), b"owned")


if __name__ == "__main__":
    unittest.main()

"""Exercise GNU timeout with inert Python children and shortened intervals."""
import os
import signal
import subprocess
import sys
import unittest


CHILD = """
import signal
import sys

def received(number, frame):
    print(signal.Signals(number).name, flush=True)
    if sys.argv[1] != 'ignore':
        sys.exit(int(sys.argv[1]))

for number in (signal.SIGINT, signal.SIGTERM):
    signal.signal(number, received)
print('ready', flush=True)
if sys.argv[1] == 'early':
    sys.exit(0)
while True:
    signal.pause()
"""


@unittest.skipUnless(sys.platform == 'linux', 'requires Linux GNU timeout')
class TimerTests(unittest.TestCase):
    def run_child(self, timer, mode):
        # Only shorten the two durations, and only for this fixed stub.
        command = [*timer[:4], '--kill-after=1s', '1s',
                   sys.executable, '-I', '-B', '-c', CHILD, mode]
        with subprocess.Popen(command, start_new_session=True, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            try:
                output, errors = process.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=2)
                self.fail('timer watchdog expired')
        self.assertEqual(errors, b'')
        return process.returncode, output.splitlines()

    def test_service_timers(self):
        for name, duration in (('INT', '3200s'), ('TERM', '3100s')):
            timer = ['/usr/bin/timeout', '--foreground', '--preserve-status',
                     '--signal=' + name, '--kill-after=15s', duration]
            clean = (0, [b'ready', ('SIG' + name).encode('ascii')])
            for mode, status in [('0', 0), ('23', 23), ('early', 0), ('ignore', 137)]:
                with self.subTest(signal=name, mode=mode):
                    result = self.run_child(timer, mode)
                    self.assertEqual(result[0], status)
                    self.assertEqual(result[1], [b'ready'] if mode == 'early' else clean[1])
                    self.assertEqual(result == clean, mode == '0')


if __name__ == '__main__':
    unittest.main(verbosity=2)

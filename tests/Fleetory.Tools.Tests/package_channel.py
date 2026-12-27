"""Pipe exchange for fixed, descendant-free test children and synthetic frames only."""
import os
from pathlib import Path
import queue
import shutil
import subprocess
import threading
import time

_SECOND = 1_000_000_000


def _remaining(deadline):
    return max(0, deadline - time.monotonic_ns()) / _SECOND


def _release(child, workers):
    deadline = time.monotonic_ns() + 3 * _SECOND
    clean = True
    try:
        if child.poll() is None:
            child.kill()
    except OSError:
        clean = False
    try:
        child.wait(timeout=_remaining(deadline))
    except (OSError, subprocess.TimeoutExpired):
        clean = False

    busy = set()
    for worker, stream in workers:
        if worker.ident is not None:
            worker.join(timeout=_remaining(deadline))
        if worker.is_alive():
            # A blocked worker owns its pipe until the operation returns.
            busy.add(stream)
            clean = False
    for stream in (child.stdin, child.stdout, child.stderr):
        if stream in busy or stream.closed:
            continue
        try:
            stream.close()
        except (OSError, ValueError):
            clean = False
    return clean and _remaining(deadline) > 0


def _command(script):
    executable = shutil.which("pwsh")
    if not executable:
        raise RuntimeError("PowerShell required")
    return [executable, "-NoProfile", "-NoLogo", "-NonInteractive", "-File",
            str(Path(__file__).resolve().with_name(script))]


def generated_addresses(started):
    return exchange(b"", started, _command("GeneratedCrl.Tests.ps1"))


def generated_frame(frame, started):
    return exchange(frame, started, _command("GeneratedPackageFrame.ps1"))


def exchange_batch(frame, started):
    """Larger input only for the fixed corpus with the same small reply."""
    command = _command("GeneratedPackageFrame.ps1") + ["-Batch"]
    return _transfer(frame, started, command, 15, 1 << 20)


def exchange(frame, started, command, limit=15):
    return _transfer(frame, started, command, limit, 65536)


def _write_frame(stream, frame, deadline):
    pending = memoryview(frame)
    while pending:
        if not _remaining(deadline):
            return None
        written = stream.write(pending)
        if not written:
            return None
        pending = pending[written:]
    return b""


def _read_reply(stream, maximum, deadline):
    data = bytearray()
    while _remaining(deadline):
        chunk = stream.read(maximum + 1 - len(data))
        if not chunk:
            return bytes(data)
        data.extend(chunk)
        if len(data) > maximum:
            break
    return None


def _transfer(frame, started, command, limit, input_limit):
    if type(limit) is not int or not 1 <= limit <= 15:
        raise ValueError("Invalid channel limit")
    if type(started) is not int or not 0 <= started <= time.monotonic_ns():
        return "expired", b""
    deadline = started + limit * _SECOND
    if not _remaining(deadline):
        return "expired", b""
    if type(frame) is not bytes or len(frame) > input_limit:
        return "size", b""
    if (type(command) not in (list, tuple) or not command
            or any(type(arg) is not str for arg in command)
            or not os.path.isabs(command[0])
            or (os.name == "nt" and not command[0].lower().endswith(".exe"))):
        return "transfer", b""

    env = {name: os.environ[name] for name in ("WINDIR", "SystemRoot", "TEMP", "TMP", "TMPDIR")
           if name in os.environ}
    env.update(POWERSHELL_TELEMETRY_OPTOUT="1", POWERSHELL_UPDATECHECK="Off",
               DOTNET_CLI_TELEMETRY_OPTOUT="1")
    replies = queue.SimpleQueue()
    workers = []
    output = b""
    verdict = "transfer"

    def transfer(role, stream, maximum):
        data = None
        try:
            with stream:
                if role == "input":
                    data = _write_frame(stream, frame, deadline)
                else:
                    data = _read_reply(stream, maximum, deadline)
        except (OSError, ValueError, TypeError):
            data = None
        finally:
            replies.put((role, data))

    if not _remaining(deadline):
        return "expired", b""
    try:
        child = subprocess.Popen(tuple(command), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, env=env, close_fds=True,
                                 shell=False, bufsize=0)
    except (OSError, ValueError, TypeError, OverflowError):
        return ("transfer" if _remaining(deadline) else "expired"), b""

    try:
        for role, stream, maximum in (("output", child.stdout, 16384),
                                      ("error", child.stderr, 0),
                                      ("input", child.stdin, 0)):
            if not _remaining(deadline):
                raise queue.Empty
            worker = threading.Thread(target=transfer, args=(role, stream, maximum), daemon=True)
            workers.append((worker, stream))
            worker.start()
        for _ in workers:
            role, data = replies.get(timeout=_remaining(deadline))
            if data is None:
                verdict = role
                break
            if role == "output":
                output = data
        else:
            status = child.wait(timeout=_remaining(deadline))
            if status == 0 and output:
                verdict = "done"
            elif status == 41 and not output:
                verdict = "frame"
    except (queue.Empty, subprocess.TimeoutExpired):
        verdict = "expired"
    except (OSError, RuntimeError, ValueError):
        verdict = "transfer"
    finally:
        if not _release(child, workers):
            verdict = "transfer"
    if not _remaining(deadline):
        return "expired", b""
    return verdict, output if verdict == "done" else b""

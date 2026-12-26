"""Local loopback to a fixed, synthetic stdin/stdio peer. Never uses Docker."""
import hashlib
import io
import json
import os
from pathlib import Path
import queue
import socket
import sys
import tempfile
import threading
import time
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import historical_create_gate_tests as fixture
from historical_audit_observation import _creator_frame
from historical import historical_create_gate as gate

REFUSALS = {
    "empty": "response-status",
    "partial": "response-length",
    "chunk": "response-chunk",
    "exit": "native-exit",
    "stderr": "native-stderr",
    "trailing": "native-trailing",
    "warning": "response-warnings",
    "bad-id": "response-id",
}


def check(ok):
    if not ok:
        raise ValueError("Generated exchange failed")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def remaining(start, seconds=15):
    left = seconds - (time.monotonic_ns() - start) / 1_000_000_000
    check(0 < left <= seconds)
    return left


class Reports:
    def __init__(self):
        self.frames = queue.Queue(maxsize=2)
        self.bound = False

    def write(self, packet):
        check(4 < len(packet) <= 516 and int.from_bytes(packet[:4], "big") == len(packet) - 4)
        self.frames.put_nowait(json.loads(packet[4:]))
        self.bound = True

    def flush(self):
        pass


def exchange_case(mode):
    started = time.monotonic_ns()
    check(mode in (*REFUSALS, "valid", "denied"))
    model = fixture.policy()
    target = "/v1.56/containers/create?name=" + model.name
    body = fixture.raw(fixture.body())
    method = "POST"
    start = f"{method} {target} HTTP/1.1\r\n"
    end = f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
    upstream = (start + "Host: docker\r\nConnection: close\r\n" + end).encode("ascii") + body
    token = "0" * 64 if mode == "denied" else fixture.TOKEN
    request = (start + f"X-Fleetory-Create-Nonce: {token}\r\n" + end).encode("ascii") + body
    expected = digest(upstream)
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "TMP", "TEMP", "TMPDIR") if k in os.environ}
    source = io.BytesIO(_creator_frame(("release:" + model.nonce).encode("ascii")))
    sink = Reports()
    errors, calls = [], []

    def exchange(verb, path, data):
        check(model.attempted and not calls and (verb, path, data) == (method, target, body))
        calls.append(verb)
        command = [sys.executable, "-I", "-B", "-S", str(HERE / "synthetic_daemon.py"),
                   mode, expected, str(marker)]
        return gate.daemon_exchange(command, env, verb, path, data)

    def serve():
        try:
            gate.serve_gate(model, exchange, source, sink)
        except Exception as error:
            errors.append(error)
            if not sink.bound:
                sink.frames.put_nowait(error)

    with tempfile.TemporaryDirectory(prefix="fleetory-generated-reply-") as tmp:
        folder = Path(tmp).resolve(strict=True)
        marker = folder / "delivered.bin"
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        bound = sink.frames.get(timeout=remaining(started, 5))
        if isinstance(bound, Exception):
            raise AssertionError("Synthetic gate failed before binding") from bound
        check(bound == {"stage": "bound", "pid": os.getpid(), "port": bound["port"], "version": "1.56"})
        with socket.create_connection(("127.0.0.1", bound["port"]), timeout=remaining(started, 5)) as client:
            client.sendall(request)
            client.settimeout(remaining(started))
            with client.makefile("rb") as reply:
                received = reply.read(4097)
        thread.join(remaining(started))
        check(not thread.is_alive() and model.attempted)
        if mode == "denied":
            check(not calls and not list(folder.iterdir()))
        else:
            check(calls == [method] and list(folder.iterdir()) == [marker])
            check(marker.read_bytes() == expected.encode("ascii"))
        if mode == "valid":
            payload = fixture.raw({"Id": "c" * 64, "Warnings": []})
            wire = f"HTTP/1.1 201 Created\r\nContent-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload
            check(not errors and received == wire and source.tell() == len(source.getvalue()))
            check(sink.frames.get_nowait() == {
                "stage": "held", "pid": os.getpid(), "responseSha256": digest(wire), "nativeDaemonStreamExited": True,
            })
        else:
            check(received == b"" and source.tell() == 0)
            check(len(errors) == 1 and type(errors[0]) is gate.GateRefusal)
            reason = "request-auth" if mode == "denied" else REFUSALS[mode]
            check(str(errors[0]) == f"Historical create gate refused: {reason}.")
        check(sink.frames.empty())
        try:
            model.authorize(method, target, fixture.headers(), body)
        except gate.GateRefusal as error:
            check(str(error) == "Historical create gate refused: policy.")
        else:
            raise AssertionError("Mutation permit reused")
    check(not folder.exists())
    remaining(started)


class LostReceiptTests(unittest.TestCase):
    def test_full_wire_and_private_receipt(self):
        exchange_case("valid")

    def test_rejected_before_delivery(self):
        exchange_case("denied")

    def test_consumed_without_private_or_public_receipt(self):
        for case in REFUSALS:
            with self.subTest(case=case):
                exchange_case(case)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--case":
        case = sys.argv[2]
        check(case in REFUSALS)
        exchange_case(case)
        sys.stdout.buffer.write(f"UNRESOLVED {case}\n".encode("ascii"))
        sys.exit(41)
    unittest.main(verbosity=2)

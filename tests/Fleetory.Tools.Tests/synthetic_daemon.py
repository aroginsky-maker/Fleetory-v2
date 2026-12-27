"""Fixed subprocess for the generated receipt tests. No daemon or network access."""
import hashlib
import re
import sys
import tempfile
from pathlib import Path


REQUEST_LINE = (
    b"POST /v1.56/containers/create?name=fleetory-immu-store-"
    b"5ad88fc08a8340d3b5b3da80e89dc064 HTTP/1.1"
)
MODES = {"valid", "empty", "partial", "chunk", "exit", "stderr", "trailing", "warning", "bad-id"}


def read_wire():
    stream = sys.stdin.buffer
    header = bytearray()
    while not header.endswith(b"\r\n\r\n"):
        line = stream.readline(8193 - len(header))
        if not line.endswith(b"\r\n"):
            raise SystemExit(2)
        header.extend(line)
        if len(header) > 8192:
            raise SystemExit(2)

    request, *fields = header[:-4].split(b"\r\n")
    if request != REQUEST_LINE:
        raise SystemExit(2)
    lengths = []
    for field in fields:
        name, sep, value = field.partition(b":")
        if not sep or not re.fullmatch(rb"[a-zA-Z0-9-]+", name):
            raise SystemExit(2)
        if name.lower() == b"transfer-encoding":
            raise SystemExit(2)
        if name.lower() == b"content-length":
            lengths.append(value.strip(b" \t"))
    if len(lengths) != 1 or not re.fullmatch(rb"[1-9][0-9]{0,4}", lengths[0]):
        raise SystemExit(2)
    size = int(lengths[0])
    if size > 16384:
        raise SystemExit(2)
    body = stream.read(size)
    if len(body) != size:
        raise SystemExit(2)
    return header + body


def response(mode):
    if mode == "empty":
        return b""
    identifier = b"c" * (63 if mode == "bad-id" else 64)
    warnings = b'["synthetic warning"]' if mode == "warning" else b"[]"
    payload = b'{"Id":"' + identifier + b'","Warnings":' + warnings + b"}"
    status = b"HTTP/1.1 201 Created\r\n"
    if mode == "chunk":
        return (
            status + b"Transfer-Encoding: chunked\r\n\r\n"
            + b"%x\r\n" % len(payload) + payload + b"\r\n"
        )
    wire = status + b"Content-Length: %d\r\n\r\n" % len(payload) + payload
    if mode == "partial":
        return wire[:-1]
    if mode == "trailing":
        return wire + b"!"
    return wire


def main():
    if not (sys.flags.isolated and sys.dont_write_bytecode and sys.flags.no_site and len(sys.argv) == 4):
        raise SystemExit(2)
    mode, expected, path = sys.argv[1:]
    marker = Path(path)
    base = Path(tempfile.gettempdir()).resolve(strict=True)
    if (mode not in MODES or marker.name != "delivered.bin" or not marker.is_absolute()
            or marker.parent.parent != base or not marker.parent.name.startswith("fleetory-generated-reply-")
            or marker.parent.resolve(strict=True) != marker.parent):
        raise SystemExit(2)
    digest = hashlib.sha256(read_wire()).hexdigest()
    if digest != expected:
        raise SystemExit(2)
    with marker.open("xb") as output:
        output.write(digest.encode("ascii"))
    sys.stdout.buffer.write(response(mode))
    sys.stdout.buffer.flush()
    if mode == "stderr":
        sys.stderr.buffer.write(b"synthetic-stderr-canary")
    return 7 if mode == "exit" else 0


if __name__ == "__main__":
    sys.exit(main())

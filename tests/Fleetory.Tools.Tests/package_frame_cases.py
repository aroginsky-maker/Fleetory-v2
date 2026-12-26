"""Create inert package records and independent DER and wire expectations."""

from hashlib import sha256
import json

HEADER = b"FLEETORY-MODEL-1\n"
ROLES = ("repository", "timestamp")
COUNT = 35


def address(index, role):
    if role not in ROLES:
        raise ValueError("Unknown model role")
    return f"https://crl.example.org/{index}/{role}.crl"


def _tlv(tag, body):
    size = len(body)
    if size < 128:
        length = bytes([size])
    else:
        raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + body


def extension(url):
    uri = _tlv(0x86, url.encode("ascii"))
    full_name = _tlv(0xA0, uri)
    point = _tlv(0x30, _tlv(0xA0, full_name))
    value = _tlv(0x04, _tlv(0x30, point))
    oid = b"\x06\x03\x55\x1d\x1f"  # 2.5.29.31
    return _tlv(0xA3, _tlv(0x30, _tlv(0x30, oid + value)))


def _field(der):
    return len(der).to_bytes(2, "big") + der


def _padded(value, size):
    assert value[1] < 128 and value[2] == 0x30 and value[3] < 128

    def encode(width):
        ordinary = _tlv(0x30, b"\x06\x03\x2a\x03\x08" + _tlv(4, b"m" * width))
        return _tlv(0xA3, _tlv(0x30, ordinary + value[4:]))

    result = encode(size - (len(encode(500)) - 500))
    assert len(result) == size
    return result


def _record(index, urls, sizes=None):
    fields = []
    for offset, url in enumerate(urls):
        value = extension(url)
        if sizes:
            value = _padded(value, sizes[index * 2 + offset])
        fields.append(_field(value))
    return bytes([index]) + b"".join(fields)


def record(index):
    return _record(index, (address(index, role) for role in ROLES))


def frame():
    return HEADER + b"".join(record(index) for index in range(COUNT))


def _large_output():
    # Each 512-character URI has valid path segments and needs no JSON escaping.
    records = []
    for index in range(COUNT):
        urls = []
        for role in ROLES:
            prefix = f"https://crl.example.org/{index}/{role}/"
            prefix += ("a" * 126 + "/") * 3
            url = prefix + "b" * (512 - len(prefix) - 4) + ".crl"
            urls.append(url)
        records.append(_record(index, urls))
    return HEADER + b"".join(records)


def mutations():
    records = [record(index) for index in range(COUNT)]
    valid = HEADER + b"".join(records)
    result = {
        "empty": b"",
        "header_only": HEADER,
        "header_truncated": HEADER[:-1],
        "header_version": valid.replace(b"MODEL-1", b"MODEL-2", 1),
        "header_crlf": valid.replace(b"\n", b"\r\n", 1),
        "missing_first": HEADER + b"".join(records[1:]),
        "missing_last": valid[:-len(records[-1])],
        "index_only_last": valid[:-len(records[-1]) + 1],
        "out_of_order": HEADER + records[1] + records[0] + b"".join(records[2:]),
        "repeated_index": HEADER + records[0] + records[0] + b"".join(records[2:]),
        "extra_record": valid + records[-1],
        "trailing_octet": valid + b"\x00",
        "over_65536": valid.ljust(65537, b"\x00"),
        "output_over_16384": _large_output(),
    }
    for index in (0, COUNT - 1):
        start = len(HEADER) + sum(map(len, records[:index]))
        result[f"index_{index}_out_of_range"] = valid[:start] + b"\xff" + valid[start + 1:]
        cursor = start + 1
        for role in ROLES:
            label = f"{index}_{role}"
            der = extension(address(index, role))
            first = cursor + 2
            end = first + len(der)
            result[f"{label}_partial_length"] = valid[:cursor + 1]
            result[f"{label}_partial_der"] = valid[:end - 1]
            for name, length in (
                ("zero", 0), ("short", len(der) - 1), ("long", len(der) + 1),
                ("over_field_limit", 1025), ("over_der_limit", 32769), ("max_uint16", 65535),
            ):
                result[f"{label}_length_{name}"] = (
                    valid[:cursor] + length.to_bytes(2, "big") + valid[first:]
                )
            result[f"{label}_tag"] = valid[:first] + b"\xa2" + valid[first + 1:]
            oid = first + der.index(b"\x06\x03\x55\x1d\x1f") + 4
            result[f"{label}_oid"] = valid[:oid] + b"\x1e" + valid[oid + 1:]
            result[f"{label}_extra_der_byte"] = valid[:cursor] + _field(der + b"\x00") + valid[end:]
            cursor = end
    return result


def make_frame(*, sizes=None, extra=0):
    blocks = []
    observed = []
    width, remainder = divmod(extra, COUNT * len(ROLES))
    for index in range(COUNT):
        urls = []
        for offset, role in enumerate(ROLES):
            url = address(index, role)
            count = width + int(index * 2 + offset < remainder)
            if count:
                assert 4 <= count <= 254
                left = "z" * (count // 2 - 1)
                right = "q" * (count - count // 2 - 1)
                url = f"{url[:-4]}/{left}/{right}.crl"
            urls.append(url)
        block = _record(index, urls, sizes)
        blocks.append(block)
        row = dict(index=index, blockSha256=sha256(block).hexdigest())
        row.update((role, [url]) for role, url in zip(ROLES, urls, strict=True))
        observed.append(row)
    return HEADER + b"".join(blocks), json.dumps(observed, separators=(",", ":")).encode()


def matched_boundaries():
    normal, expected = make_frame()
    assert normal == frame() and len(expected) == 7321
    # The remaining fields use opaque padding to hit the input cap with short replies.
    others = COUNT * len(ROLES) - 1
    width, extra = divmod(65536 - len(HEADER) - COUNT * 5 - 1024, others)
    max_sizes = [1024] + [width + (i < extra) for i in range(others)]
    cap, cap_json = make_frame(sizes=max_sizes)
    assert len(cap) == 65536 and max(max_sizes) == 1024
    out, out_json = make_frame(extra=16384 - len(expected))
    over_out, over_json = make_frame(extra=16385 - len(expected))
    assert len(out_json) == 16384 and len(over_json) == 16385 and len(over_out) < 65536
    good = {"input-65536": (cap, cap_json), "reply-16384": (out, out_json)}
    bad = {
        "reply-16385": over_out,
        "input-65537": make_frame(sizes=max_sizes[:-1] + [max_sizes[-1] + 1])[0],
    }
    assert len(bad["input-65537"]) == 65537
    for index in (0, 1, 68, 69):
        sizes = [500] * 70
        sizes[index] = 1025
        value, _ = make_frame(sizes=sizes)
        assert len(value) < 65536
        bad[f"field-1025-{index}"] = value
    return good, bad


def corpus():
    good, bad = matched_boundaries()
    positive = [make_frame(), *good.values()]
    negative = [*mutations().values(), *bad.values()]
    samples = [value for value, _ in positive] + negative
    if len(positive) != 3 or len(negative) != 66 or len(set(samples)) != 69:
        raise ValueError("Incomplete generated corpus")
    packet = b"FLEETORY-CASES-1\n" + b"".join(len(value).to_bytes(4, "big") + value for value in samples)
    return packet, [sha256(expected).hexdigest() for _, expected in positive]

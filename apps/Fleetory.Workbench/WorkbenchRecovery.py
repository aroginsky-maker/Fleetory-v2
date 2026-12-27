"""Offline recovery drill for synthetic --check data only."""

import hashlib
import importlib.util
import json
from pathlib import Path
import socket
import sys
import tempfile
from time import get_clock_info, perf_counter_ns
from urllib.parse import urlsplit


def load_checks():
    # Isolated Python excludes the script directory from sys.path.
    spec = importlib.util.spec_from_file_location(
        "WorkbenchChecks", Path(__file__).with_name("WorkbenchChecks.py")
    )
    checks = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checks)
    return checks


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def digest(data):
    return hashlib.sha256(data).digest()


def restore(candidate, expected, target):
    require(target.is_dir() and not any(target.iterdir()), "Target must be empty")
    data = candidate.read_bytes()
    if digest(data) != expected:
        return False
    destination = target / "fixture.db"
    with destination.open("xb") as stream:
        stream.write(data)
    require(digest(destination.read_bytes()) == expected, "Restored bytes differ")
    return True


def reject_damage(root, backup, expected):
    data = backup.read_bytes()
    changed = bytearray(data)
    changed[-1] ^= 1
    for label, contents in (("truncated", data[:-1]), ("changed", changed)):
        candidate = root / label
        candidate.write_bytes(contents)
        target = root / (label + "-target")
        target.mkdir()
        require(not restore(candidate, expected, target) and not any(target.iterdir()),
                "Damaged copy accepted")


def edit(request, device, notes):
    payload = {key: device[key] for key in ("name", "site", "status", "version")}
    payload["notes"] = notes
    result = request("/api/devices/" + str(device["id"]), payload)
    updated = next(item for item in result["devices"] if item["id"] == device["id"])
    require(updated["notes"] == notes and updated["version"] == device["version"] + 1,
            "Edit not acknowledged")
    return result


def drill(dll, root, checks):
    source = root / "source"
    source.mkdir()
    with checks.workbench(dll, str(source)) as request:
        request("/api/devices", dict(name="Fixture", site="Lab", status="active",
                                     notes="baseline", version=0))
        registered = request("/api/local", {})
        local = next(item for item in registered["devices"] if item["isLocal"])
        request("/api/local/" + str(local["id"]), {"version": local["version"]})
        baseline = request("/api/desk")
        manual = next(item for item in baseline["devices"] if not item["isLocal"])
        require(len(baseline["devices"]) == 2 and baseline["events"] and
                any(item["inventory"] and item["collectedAt"] for item in baseline["devices"]),
                "Incomplete baseline")

    database = source / "fixture.db"
    backup = root / "backup.db"
    capture_start = perf_counter_ns()
    require(not any(source.glob("fixture.db-*")), "SQLite sidecar remains after stop")
    contents = database.read_bytes()
    require(contents.startswith(b"SQLite format 3\x00"), "Missing SQLite database")
    expected = digest(contents)
    backup.write_bytes(contents)
    require(digest(backup.read_bytes()) == expected, "Backup verification failed")
    captured = perf_counter_ns()
    reject_damage(root, backup, expected)

    with checks.workbench(dll, str(source), interrupt=True) as request:
        require(request("/api/desk") == baseline, "Source changed before edit")
        origin = urlsplit(request.origin)
        require(origin.hostname == "127.0.0.1" and origin.port, "Unexpected endpoint")
        later = edit(request, manual, "after capture")
        require(len(later["events"]) == len(baseline["events"]) + 1, "Missing edit history")
        fault = perf_counter_ns()
    stopped = perf_counter_ns()
    # Probe only the former listener, without sending credentials or HTTP data.
    try:
        with socket.create_connection(("127.0.0.1", origin.port), timeout=6):
            raise AssertionError("Old listener still reachable")
    except ConnectionRefusedError:
        pass

    recovered = root / "recovered"
    recovered.mkdir()
    require(restore(backup, expected, recovered), "Recovery digest mismatch")
    with checks.workbench(dll, str(recovered)) as request:
        snapshot = request("/api/desk")
        readback = perf_counter_ns()
        require(snapshot == baseline and snapshot != later, "Recovery snapshot mismatch")
        changed = edit(request, manual, "after recovery")
        require(request("/api/desk") == changed and changed != baseline, "Target edit missing")

    rollback_start = perf_counter_ns()
    rollback = root / "rollback"
    rollback.mkdir()
    require(restore(backup, expected, rollback), "Rollback digest mismatch")
    with checks.workbench(dll, str(rollback)) as request:
        original = request("/api/desk")
        rollback_readback = perf_counter_ns()
        require(original == baseline and original != changed, "Rollback snapshot mismatch")

    return {
        "ok": True,
        "scope": "Synthetic --check fixture only, offline SQLite copy, one process kill",
        "sha256_verified": True,
        "rejected_before_start": ["truncated", "same-length changed"],
        "old_listener": "connection refused",
        "recovery_snapshot_equal": True,
        "whole_system_verified": False,
        "rollback_snapshot_equal": True,
        "devices": len(baseline["devices"]),
        "events": len(baseline["events"]),
        "acknowledged_source_edits_missing_from_restored_copy": 1,
        "loss_scope": "Only the edit after backup, no inference about source durability",
        "clock": {"name": "perf_counter", "resolution_seconds": get_clock_info("perf_counter").resolution},
        "intervals_ns": {
            "offline_capture_through_digest_verification": captured - capture_start,
            "verified_backup_age_at_kill_request": fault - captured,
            "kill_request_to_process_exit": stopped - fault,
            "kill_request_to_recovery_get": readback - fault,
            "rollback_start_to_get": rollback_readback - rollback_start,
        },
    }


def main():
    try:
        require(len(sys.argv) == 2, "Expected published DLL path")
        dll = Path(sys.argv[1]).resolve(strict=True)
        checks = load_checks()
        with tempfile.TemporaryDirectory() as directory:
            report = drill(dll, Path(directory).resolve(), checks)
    except Exception as error:
        # Exceptions may contain paths, endpoint details or response data.
        print(json.dumps({"ok": False, "error": type(error).__name__}))
        return 1
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())

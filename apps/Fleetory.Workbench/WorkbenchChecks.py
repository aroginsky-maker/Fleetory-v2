"""Run with python -I -B WorkbenchChecks.py <published DLL>."""

import base64
import concurrent.futures
import contextlib
import hashlib
import http.client
import json
import pathlib
import queue
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def read_startup(stream, ready):
    for line in stream:
        match = re.fullmatch(
            rb"FLEETORY_CHECK http://127\.0\.0\.1:([0-9]{1,5})/#([a-f0-9]+)\r?\n?",
            line,
        )
        if match:
            ready.put((int(match[1]), match[2].decode("ascii")))
    ready.put(None)


@contextlib.contextmanager
def workbench(dll, directory, interrupt=False):
    ready = queue.Queue()
    process = subprocess.Popen(
        ["dotnet", str(dll), "--check", directory],
        cwd=directory,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        threading.Thread(target=read_startup, args=(process.stdout, ready), daemon=True).start()
        address = ready.get(timeout=30)
        require(address is not None, "Missing startup line")
        port, nonce = address
        origin = f"http://127.0.0.1:{port}"

        def request(path, body=None, expected=200, *, session=True, source=origin, host=None):
            headers = {}
            if session:
                headers["X-Fleetory-Session"] = nonce
            if host:
                headers["Host"] = host
            method = "GET"
            if body is not None:
                method = "POST"
                headers.update({"Origin": source, "Content-Type": "application/json"})
                body = json.dumps(body).encode("utf-8")
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
            try:
                connection.request(method, path, body, headers)
                response = connection.getresponse()
                status = response.status
                require(not any(key.lower().startswith("access-control-allow-")
                                for key, _ in response.getheaders()), "Unexpected CORS")
                limit = (6 if path == "/api/backup" else 4) * 1024 * 1024
                data = response.read(limit + 1)
                require(len(data) <= limit, "Oversized response")
            finally:
                connection.close()
            allowed = (expected,) if isinstance(expected, int) else expected
            require(status in allowed, f"{method} {path} expected {allowed}, got {status}")
            if status != 200:
                return None
            if path == "/":
                require(b"<html" in data.lower(), "Missing HTML app")
                return None
            if path == "/api/stop":
                return None
            snapshot = json.loads(data)
            if path not in ("/api/backup", "/api/backup/check"):
                validate(snapshot)
            return snapshot

        request.origin = origin
        yield request
        if interrupt:
            process.kill()
            require(process.wait(timeout=10) != 0, "Expected interrupted process")
        else:
            request("/api/stop", {})
            require(process.wait(timeout=10) == 0, "Workbench stopped with error")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        process.stdout.close()


def validate(snapshot):
    devices = snapshot["devices"]
    events = snapshot["events"]
    require(isinstance(devices, list) and isinstance(events, list), "Invalid snapshot")
    ids = set()
    for device in devices:
        require(device["id"] and device["id"] not in ids, "Invalid device ID")
        ids.add(device["id"])
        require(device["name"] and device["site"] and device["updatedAt"], "Missing details")
        require(device["status"] in ("active", "maintenance", "retired"), "Invalid status")
        require(isinstance(device["notes"], str) and type(device["version"]) is int
                and type(device["isLocal"]) is bool, "Invalid device fields")
        inventory = device["inventory"]
        if inventory is None:
            require(device["collectedAt"] is None, "Unexpected collection time")
        else:
            require(device["collectedAt"] and inventory["os"] and inventory["architecture"]
                    and inventory["processors"] > 0 and inventory["memoryMb"] > 0,
                    "Incomplete inventory")
    for event in events:
        require(event["deviceId"] in ids and event["name"] and event["action"] and event["at"],
                "Invalid history entry")


def device_for(snapshot, device_id):
    return next(device for device in snapshot["devices"] if device["id"] == device_id)


def exercise(request, report):
    request("/")
    desk = "/api/desk"
    devices = "/api/devices"
    empty = request(desk)
    require(empty == {"devices": [], "events": []}, "Expected empty desk")
    payload = dict(name="Станция", site="Склад", status="active", notes="Тест", version=0)
    denied = (400, 401, 403, 421)
    request(desk, expected=denied, session=False)
    request(devices, payload, denied, session=False)
    request(devices, payload, denied, source="https://other.invalid")
    request(desk, expected=denied, host="other.invalid")
    request(devices, payload, denied, host="other.invalid")
    require(request(desk) == empty, "Denied requests changed data")
    report.append("app and request isolation")

    created = request(devices, payload)
    require(len(created["devices"]) == 1 and created["events"], "Missing creation or history")
    device = created["devices"][0]
    require(not device["isLocal"] and device["inventory"] is None and
            all(device[key] == payload[key] for key in ("name", "site", "status", "notes")),
            "Incorrect manual device")
    path = f"{devices}/{device['id']}"
    update = dict(payload, version=device["version"])
    for field, value in (("name", " "), ("site", ""), ("name", "x" * 81),
                         ("site", "x" * 81), ("notes", "x" * 1001), ("status", "unknown")):
        request(devices, dict(payload, **{field: value}), 400)
        request(path, dict(update, **{field: value}), 400)
    request(devices, payload, 409)
    request(devices, dict(payload, name="СТАНЦИЯ"), 409)
    request(devices, dict(payload, name="Другая", version=5), 400)
    request(devices, dict(payload, name="Контроль\x00"), 400)
    request(devices + "/00000000-0000-4000-8000-000000000001", update, 404)
    request(f"/api/local/{device['id']}", {"version": device["version"]}, 409)
    require(request(desk) == created, "Rejected operations changed data or history")
    report.append("validation, duplicates, unknown ID and local target")

    barrier = threading.Barrier(2, timeout=5)

    def compete(status):
        barrier.wait()
        return request(path, dict(update, status=status), (200, 409))

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(compete, ("maintenance", "retired")))
    winners = [result for result in results if result is not None]
    require(len(winners) == 1, "Expected one winning update")
    winner = winners[0]
    saved = device_for(winner, device["id"])
    require(saved["version"] == device["version"] + 1 and
            saved["status"] == ("maintenance", "retired")[results.index(winner)] and
            len(winner["events"]) == len(created["events"]) + 1, "Incorrect winning update")
    require("→" in winner["events"][0]["action"], "Missing status transition")
    request(path, update, 409)
    require(request(desk) == winner, "Stale update changed data or history")
    report.append("concurrent updates and stale version")

    registered = request("/api/local", {})
    require(registered.pop("registeredNow") is True, "Missing first registration flag")
    locals_found = [item for item in registered["devices"] if item["isLocal"]]
    require(len(locals_found) == 1 and len(registered["devices"]) == 2, "Local registration")
    require(len(registered["events"]) == len(winner["events"]) + 1, "Registration history")
    retry = request("/api/local", {})
    require(retry.pop("registeredNow") is False and retry == registered
            and request(desk) == registered, "Local registration changed on retry")
    local = locals_found[0]
    local_path = f"/api/local/{local['id']}"
    version = {"version": local["version"]}
    collected = request(local_path, version)
    refreshed = device_for(collected, local["id"])
    require(refreshed["inventory"] and refreshed["version"] == local["version"] + 1
            and len(collected["events"]) > len(registered["events"]), "Local collection")
    request(local_path, version, 409)
    require(request(desk) == collected, "Stale collection changed data or history")
    report.append("local registration and inventory")
    return collected


def backup_checks(dll, request, saved, report):
    backup = "/api/backup"
    check = backup + "/check"
    restore = "/api/restore"
    desk = "/api/desk"
    denied = (400, 401, 403, 421)
    request(backup, expected=denied, session=False)
    envelope = request(backup)
    raw = base64.b64decode(envelope["payload"], validate=True)
    require(envelope["format"] == "fleetory.workbench/1"
            and envelope["sha256"] == hashlib.sha256(raw).hexdigest()
            and json.loads(raw.decode("utf-8")) == saved, "Incorrect backup")
    report.append("backup format, digest and full snapshot")

    def rehash(snapshot):
        data = json.dumps(snapshot, ensure_ascii=False).encode("utf-8")
        return dict(envelope, payload=base64.b64encode(data).decode("ascii"),
                    sha256=hashlib.sha256(data).hexdigest())

    devices = saved["devices"]
    events = saved["events"]
    bad_id = dict(devices[0], id="invalid")
    duplicate = dict(devices[0], id=devices[1]["id"])
    dangling = dict(events[0], deviceId="00000000-0000-4000-8000-000000000001")
    invalid = (
        dict(envelope, format="fleetory.workbench/2"),
        dict(envelope, unexpected=True),
        dict(envelope, sha256="0" * 64),
        dict(envelope, payload="!"),
        rehash(dict(saved, devices=[bad_id, devices[1]])),
        rehash(dict(saved, devices=[duplicate, devices[1]])),
        rehash(dict(saved, events=[dangling, *events[1:]])),
        rehash(dict(saved, events=events[:-1])),
        rehash(dict(saved, events=[dict(events[0], action="unknown"), *events[1:]])),
        rehash(dict(saved, devices=[None, devices[1]])),
        rehash(dict(saved, devices=[dict(devices[0], name=devices[1]["name"].lower()), devices[1]])),
        rehash(dict(saved, devices=[dict(devices[0], isLocal=devices[1]["isLocal"]), devices[1]])),
        rehash(dict(saved, devices=[dict(devices[0], version=-1), devices[1]])),
    )
    with tempfile.TemporaryDirectory() as directory:
        with workbench(dll, directory) as target:
            empty = target(desk)
            target(backup, expected=409)
            for path in (check, restore):
                target(path, envelope, denied, session=False)
                target(path, envelope, denied, source="https://other.invalid")
                for candidate in invalid:
                    target(path, candidate, 400)
                    require(target(desk) == empty, "Invalid backup changed destination")
            summary = target(check, envelope)
            require(summary == dict(devices=len(devices), events=len(events), local=True)
                    and type(summary["devices"]) is int and type(summary["events"]) is int
                    and summary["local"] is True and target(desk) == empty,
                    "Incorrect backup preview or unexpected write")
            report.append("backup isolation, rejection and read-only preview")

            # Fail on the first event after writing devices. No card may survive a rollback.
            with contextlib.closing(sqlite3.connect(pathlib.Path(directory) / "fixture.db")) as fixture:
                fixture.execute("CREATE TRIGGER stop_event BEFORE INSERT ON events "
                                "BEGIN SELECT RAISE(ABORT, 'fixture'); END")
                target(restore, envelope, 500)
                require(target(desk) == empty, "Partial restore survived transaction rollback")
                fixture.execute("DROP TRIGGER stop_event")
            report.append("rollback on interrupted restore transaction")

            barrier = threading.Barrier(2, timeout=5)

            def compete(_):
                barrier.wait()
                return target(restore, envelope, (200, 409))

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(compete, range(2)))
            require(results.count(saved) == 1 and results.count(None) == 1
                    and target(desk) == saved, "Concurrent restore changed snapshot")
        with workbench(dll, directory) as target:
            require(target(desk) == saved, "Restored snapshot changed after restart")
            manual = next(item for item in devices if not item["isLocal"])
            path = f"/api/devices/{manual['id']}"
            edit = {key: manual[key] for key in ("name", "site", "status", "version")}
            edit["notes"] = "After restore"
            changed = target(path, edit)
            updated = device_for(changed, manual["id"])
            require(updated["version"] == manual["version"] + 1
                    and updated["notes"] == edit["notes"]
                    and len(changed["events"]) == len(events) + 1, "Restore edit failed")
            target(path, edit, 409)
            target(restore, envelope, 409)
            require(target(desk) == changed, "Rejected restore or stale edit changed data")
        report.append("concurrent restore, restart, versioned edit and overwrite protection")


def retained_history(dll, request, report):
    desk = request("/api/desk")
    row = next(device for device in desk["devices"] if not device["isLocal"])
    path = "/api/devices/" + row["id"]
    edit = {key: row[key] for key in ("name", "site", "status", "version")}
    for number in range(201):
        saved = request(path, dict(edit, notes=str(number)))
        edit["version"] += 1
    require(len(saved["events"]) == 200, "Incorrect history limit")
    archive = request("/api/backup")
    require(len(archive["payload"]) > 16384, "Expected a large copy")
    with tempfile.TemporaryDirectory() as directory:
        with workbench(dll, directory) as target:
            require(target("/api/backup/check", archive)["events"] == 200, "Truncated preview")
            require(target("/api/restore", archive) == saved, "Lost or reordered retained events")
    report.append("restore after history truncation with over 16 KiB of JSON")


def main():
    report = []
    try:
        require(len(sys.argv) == 2, "Expected published DLL path")
        dll = pathlib.Path(sys.argv[1]).resolve(strict=True)
        with tempfile.TemporaryDirectory() as directory:
            directory = str(pathlib.Path(directory).resolve())
            with workbench(dll, directory, interrupt=True) as request:
                saved = exercise(request, report)
                backup_checks(dll, request, saved, report)
            with workbench(dll, directory) as request:
                require(request("/api/desk") == saved, "Restart changed devices or history")
            report.append("restart after abrupt exit and persistence")
            with workbench(dll, directory) as request:
                require(request("/api/desk") == saved, "Clean restart lost data")
                row = request("/api/devices", dict(name="Камера", site="Склад", notes="Учёт",
                                                   version=0, status="active"))
                require(len(row["events"]) == 5, "Database not writable after restart")
                retained_history(dll, request, report)
            report.append("restart after orderly exit and new write")
    except Exception as error:
        # Never include process output, headers or arbitrary exception text.
        detail = str(error) if isinstance(error, AssertionError) else type(error).__name__
        print(json.dumps({"ok": False, "passed": report, "error": detail}))
        return 1
    print(json.dumps({"ok": True, "passed": report, "devices": len(saved["devices"]),
                      "events": len(saved["events"])}))
    return 0


if __name__ == "__main__":
    sys.exit(main())

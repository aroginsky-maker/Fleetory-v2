"""Run with python -I -B WorkbenchChecks.py <published DLL>."""

import concurrent.futures
import contextlib
import http.client
import json
import pathlib
import queue
import re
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
                data = response.read(4 * 1024 * 1024 + 1)
                require(len(data) <= 4 * 1024 * 1024, "Oversized response")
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
    locals_found = [item for item in registered["devices"] if item["isLocal"]]
    require(len(locals_found) == 1 and len(registered["devices"]) == 2, "Local registration")
    require(request("/api/local", {}) == registered, "Local registration changed on retry")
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


def main():
    report = []
    try:
        require(len(sys.argv) == 2, "Expected published DLL path")
        dll = pathlib.Path(sys.argv[1]).resolve(strict=True)
        with tempfile.TemporaryDirectory() as directory:
            directory = str(pathlib.Path(directory).resolve())
            with workbench(dll, directory, interrupt=True) as request:
                saved = exercise(request, report)
            with workbench(dll, directory) as request:
                require(request("/api/desk") == saved, "Restart changed devices or history")
            report.append("restart after abrupt exit and persistence")
            with workbench(dll, directory) as request:
                require(request("/api/desk") == saved, "Clean restart lost data")
                row = request("/api/devices", dict(name="Камера", site="Склад", notes="Учёт",
                                                   version=0, status="active"))
                require(len(row["events"]) == 5, "Database not writable after restart")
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

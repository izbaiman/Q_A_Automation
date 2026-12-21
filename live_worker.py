"""
Server-side live worker (legacy mode).

Normally the live tests run on each tester's own computer through qa_agent.py.
This script is only used when the server is started with QA_SERVER_DEVICES=1 and
the tester has no agent online: it then tests on phones plugged into the SERVER,
exactly as before. The test engine itself lives in qa_agent.py and is shared.
"""
import json
import os
import sys

import requests

from qa_agent import Adb, DeviceRunner, find_adb

os.environ["PYTHONUTF8"] = "1"

if len(sys.argv) < 3:
    print("Usage: live_worker.py <APK_PATH> <META_JSON>")
    sys.exit(1)

APK_PATH = sys.argv[1]
try:
    META = json.loads(sys.argv[2])
except Exception as e:
    print(f"JSON Error: {e}")
    sys.exit(1)

SERVER_URL    = os.environ.get("QA_SERVER_URL", "http://127.0.0.1:5000").rstrip("/")
HEADERS       = {"X-Internal-Key": os.environ.get("QA_INTERNAL_KEY", "")}
API_URL       = f"{SERVER_URL}/event"
BENCHMARK_URL = f"{SERVER_URL}/benchmark"

PKG        = META.get("pkg", "unknown.package")
ACTIVITIES = META.get("activities", [])
RUN_ID     = META.get("run_id", "unknown_run")


def emit(data):
    """Sends status updates to the dashboard server."""
    data["run_id"] = RUN_ID
    try:
        requests.post(API_URL, json=data, headers=HEADERS, timeout=5)
    except Exception as e:
        print(f"[emit] failed: {e}")


def main():
    peak_ram = peak_cpu = 0.0
    adb_path = find_adb(os.environ.get("QA_ADB"))
    devices = []
    if adb_path:
        adb = Adb(adb_path)
        devices = [serial for serial, state in adb.devices() if state == "device"]

    if not devices:
        emit({"type": "SYSTEM", "device": "ALL", "activity": "LIVE", "status": "FAIL",
              "note": "No physical devices detected via ADB on the server"
                      if adb_path else "adb not found on the server"})
    else:
        def upload(png):
            resp = requests.post(f"{SERVER_URL}/internal/screenshot/{RUN_ID}", data=png, timeout=60,
                                 headers=dict(HEADERS, **{"Content-Type": "image/png"}))
            return resp.json().get("file") if resp.ok else None

        # keep_app=True preserves the old behaviour of leaving the build installed
        runner = DeviceRunner(adb, APK_PATH, PKG, ACTIVITIES, emit, keep_app=True,
                              options=META.get("options"), upload_screenshot=upload)
        peak_ram, peak_cpu = runner.run(devices)
        emit({"type": "SYSTEM", "device": "ALL", "activity": "LIVE", "status": "INFO",
              "note": "All physical device tests complete — starting static simulation"})

    # One benchmark per run (peak across all devices) triggers the static simulation.
    try:
        resp = requests.post(BENCHMARK_URL, headers=HEADERS, timeout=10, json={
            "run_id": RUN_ID, "peak_ram": peak_ram, "peak_cpu": peak_cpu,
            "references": runner.reference_list() if devices else []})
        print(f"[BENCHMARK] {peak_ram:.1f}MB / {peak_cpu:.1f}% -> HTTP {resp.status_code}")
    except Exception as e:
        # The server starts the static simulation itself once this process exits.
        print(f"[BENCHMARK] POST failed: {e}")


if __name__ == "__main__":
    main()

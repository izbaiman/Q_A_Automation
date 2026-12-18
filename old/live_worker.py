import sys
import json
import subprocess
import time
import requests
import re
import os
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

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

API_URL       = "http://192.168.92.71:5000/event"
BENCHMARK_URL = "http://192.168.92.71:5000/benchmark"

PKG        = META.get("pkg", "unknown.package")
ACTIVITIES = META.get("activities", [])
RUN_ID     = META.get("run_id", "unknown_run")

# Activities to skip — 3rd-party SDKs that cannot be independently launched
SKIP_LIST = [
    "vungle", "adcolony", "google", "playcore", "billing",
    "proxy", "ironsource", "applovin", "facebook", "adjust",
    "crashlytics", "firebase", "androidx", "stub", "trampoline",
    "placeholder", "alias", "errordialog", "dialog"
]


# ============================================================
# UTILITIES
# ============================================================

def emit(data):
    """Sends status updates to the dashboard server — no truncation so full errors are visible."""
    data["run_id"] = RUN_ID
    try:
        requests.post(API_URL, json=data, timeout=5)
    except Exception as e:
        print(f"[emit] failed: {e}")


def run_adb(device, cmd, timeout=40):
    full_cmd = f"adb -s {device} {cmd}"
    try:
        res = subprocess.run(
            full_cmd, shell=True, capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=timeout
        )
        return (res.stdout + res.stderr).strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    except Exception as e:
        return f"ERROR: {e}"


def get_pid(device):
    """Returns the first numeric PID token for the app process, or None if not running."""
    out = run_adb(device, f"shell pidof {PKG}")
    if not out or "not found" in out.lower() or "error" in out.lower():
        return None
    for token in out.strip().split():
        if token.isdigit():
            return token
    return None


# ============================================================
# CRASH LOG PARSER — full detail, no truncation
# ============================================================

def parse_crash_logs(device):
    """
    Reads logcat and extracts the complete FATAL EXCEPTION block plus
    the exact source file / line number of the first app-code frame.
    Returns (crash_message, culprit_location, full_stacktrace_string).
    """
    raw_logs = run_adb(device, "logcat -d -v threadtime", timeout=15)
    lines    = raw_logs.splitlines()

    crash_msg   = "Process died — no FATAL EXCEPTION found in logcat"
    culprit_loc = "Unknown Source"
    full_trace  = ""

    found_fatal = False
    trace_lines = []

    # Walk backwards to find the most recent crash
    for i in range(len(lines) - 1, -1, -1):
        line = lines[i]
        if "FATAL EXCEPTION" in line:
            found_fatal = True
            # Collect 80 lines after the FATAL marker for the complete trace
            trace_lines = lines[i: i + 80]
            # First non-empty line after FATAL is the exception type + message
            if i + 1 < len(lines):
                crash_msg = lines[i + 1].strip()
            break

    if found_fatal and trace_lines:
        full_trace = "\n".join(trace_lines)
        # Find first frame in app code for pinpoint location
        for tl in trace_lines:
            if ("at " + PKG in tl) or ("at com.topedge" in tl) or ("at com.psma" in tl):
                m = re.search(r'\((.*?\.(?:kt|java):\d+)\)', tl)
                if m:
                    culprit_loc = m.group(1)
                    break
    else:
        # Fallback: grab last 30 E-level lines as context
        err_lines = [l for l in lines[-200:] if " E " in l or "Exception" in l or "Error" in l]
        full_trace = "\n".join(err_lines[-30:]) if err_lines else raw_logs[-3000:]

    return crash_msg, culprit_loc, full_trace


def detect_anr(device):
    """Checks both logcat and /data/anr/ for ANR evidence."""
    snapshot = run_adb(device, "logcat -d -s ActivityManager:E", timeout=10)
    anr_lines = [l for l in snapshot.splitlines() if "ANR" in l and PKG in l]
    if anr_lines:
        return True, "\n".join(anr_lines[:20])
    ls = run_adb(device, "shell ls /data/anr/ 2>/dev/null")
    if ls and "traces" in ls.lower():
        return True, f"ANR trace file found:\n{ls}"
    return False, ""


# ============================================================
# PERFORMANCE SNAPSHOT — parallel fetch
# ============================================================

def get_performance_snapshot(device):
    ram_mb = 0.0; cpu_pct = 0.0

    def fetch_ram():
        nonlocal ram_mb
        out = run_adb(device, f"shell dumpsys meminfo {PKG}")
        for line in out.splitlines():
            if "TOTAL PSS:" in line or ("TOTAL" in line and "PSS" in line):
                nums = re.findall(r'\d+', line)
                if nums:
                    ram_mb = int(nums[0]) / 1024
                    break

    def fetch_cpu():
        nonlocal cpu_pct
        out = run_adb(device, "shell dumpsys cpuinfo")
        for line in out.splitlines():
            if PKG in line:
                m = re.search(r'(\d+\.?\d*)%', line)
                if m:
                    cpu_pct = float(m.group(1))
                    break

    t1 = threading.Thread(target=fetch_ram)
    t2 = threading.Thread(target=fetch_cpu)
    t1.start(); t2.start()
    t1.join();  t2.join()
    return ram_mb, cpu_pct


# ============================================================
# ACTIVITY TESTER
# ============================================================

def is_launchable(act_name):
    lower = act_name.lower()
    return not any(kw in lower for kw in SKIP_LIST)


def normalize_activity_name(pkg, activity):
    """
    Always returns a fully-qualified class name regardless of input format.
      ".MainActivity"        → "com.pkg.MainActivity"
      "MainActivity"         → "com.pkg.MainActivity"
      "com.pkg.MainActivity" → unchanged
    """
    if activity.startswith("."):
        return pkg + activity
    if "." not in activity:
        return f"{pkg}.{activity}"
    return activity


def build_am_start(device, pkg, activity):
    """
    Uses FULL component format: pkg/com.pkg.Activity (not short pkg/.Activity).
    Short form causes Error Type 3 on patched APKs when the binary class name
    cannot be resolved from the relative short form after apktool rebuild.
    FLAG_ACTIVITY_NEW_TASK (-f 0x10000000) ensures clean launch from adb context.
    """
    full_class = normalize_activity_name(pkg, activity)
    return f"shell am start -W -n {pkg}/{full_class} -f 0x10000000"


def test_activity(device, activity):
    short = activity.split(".")[-1]

    if not is_launchable(activity):
        return 0.0, 0.0

    full_class = normalize_activity_name(PKG, activity)
    component  = f"{PKG}/{full_class}"

    emit({"type": "LIVE", "device": device, "activity": short,
          "status": "⏳ TESTING", "note": f"Launching {component}"})

    # Clear logcat before this specific test so we capture only this activity's logs
    run_adb(device, "logcat -c")
    launch_output = run_adb(device, build_am_start(device, PKG, activity))

    # Immediate launch failure — show exact component + ADB output for diagnosis
    if "Error type 3" in launch_output or "does not exist" in launch_output:
        emit({"type": "LIVE", "device": device, "activity": short,
              "status": "❌ CRASH",
              "note": f"Component not found: {component}",
              "stacktrace": (
                  f"Component tried: {component}\n"
                  f"am start output:\n{launch_output}\n\n"
                  f"Possible causes:\n"
                  f"  1. apktool rebuild changed the binary class entry\n"
                  f"  2. Activity in library manifest not merged by apktool\n"
                  f"  3. APK installed under different package name\n"
              )})
        return 0.0, 0.0

    if "SecurityException" in launch_output or "Permission Denial" in launch_output:
        emit({"type": "LIVE", "device": device, "activity": short,
              "status": "❌ CRASH",
              "note": f"SecurityException — {component} requires permission",
              "stacktrace": f"Component: {component}\nFull ADB output:\n{launch_output}"})
        return 0.0, 0.0

    # Wait for Compose/app to fully render
    time.sleep(6.0)

    pid = get_pid(device)

    if not pid:
        # Check for ANR first
        is_anr, anr_trace = detect_anr(device)
        if is_anr:
            emit({"type": "LIVE", "device": device, "activity": short,
                  "status": "🚨 ANR",
                  "note": f"App Not Responding detected while launching {short}",
                  "stacktrace": anr_trace})
        else:
            crash_msg, culprit_loc, full_trace = parse_crash_logs(device)
            emit({"type": "LIVE", "device": device, "activity": short,
                  "status": "❌ CRASH",
                  "note": f"CRASH: {crash_msg}  |  Source: {culprit_loc}",
                  "stacktrace": full_trace})
        run_adb(device, f"shell am force-stop {PKG}")
        run_adb(device, "logcat -c")
        return 0.0, 0.0

    # Success path — collect performance data over 4 heartbeat ticks
    peak_ram = 0.0; peak_cpu = 0.0
    for _ in range(4):
        pid = get_pid(device)
        if not pid:
            # App died mid-profile
            crash_msg, culprit_loc, full_trace = parse_crash_logs(device)
            emit({"type": "LIVE", "device": device, "activity": short,
                  "status": "❌ CRASH",
                  "note": f"Crashed during profiling: {crash_msg}  |  {culprit_loc}",
                  "stacktrace": full_trace})
            run_adb(device, f"shell am force-stop {PKG}")
            run_adb(device, "logcat -c")
            return 0.0, 0.0
        ram, cpu = get_performance_snapshot(device)
        peak_ram = max(peak_ram, ram)
        peak_cpu = max(peak_cpu, cpu)
        time.sleep(1.0)

    emit({"type": "LIVE", "device": device, "activity": short,
          "status": "✅ PROFILED",
          "note": f"Peak RAM: {peak_ram:.1f} MB | Peak CPU: {peak_cpu:.1f}%"})

    run_adb(device, f"shell am force-stop {PKG}")
    time.sleep(0.3)
    run_adb(device, "logcat -c")
    return peak_ram, peak_cpu


# ============================================================
# DEVICE LIFECYCLE
# ============================================================

def run_on_device(device):
    emit({"type": "LIVE", "device": device, "activity": "INIT",
          "status": "INFO", "note": f"Starting test on {device}"})

    run_adb(device, f"uninstall {PKG}")
    run_adb(device, "logcat -c")

    emit({"type": "LIVE", "device": device, "activity": "INSTALL",
          "status": "⏳ BUSY", "note": "Installing APK..."})
    # -g grants all runtime permissions automatically
    install_res = run_adb(device, f'install -r -g "{APK_PATH}"', timeout=180)

    if "Success" not in install_res:
        emit({"type": "LIVE", "device": device, "activity": "INSTALL",
              "status": "❌ FAIL",
              "note": f"APK install failed — check ADB output",
              "stacktrace": install_res})
        _post_benchmark(device, 0.0, 0.0)
        return

    # Verify the package is actually present after install
    # (silent install failures can still return "Success" on some ROMs)
    pkg_check = run_adb(device, f"shell pm list packages {PKG}")
    if PKG not in pkg_check:
        emit({"type": "LIVE", "device": device, "activity": "INSTALL",
              "status": "❌ FAIL",
              "note": f"Package {PKG} not found after install — possible signing or package conflict",
              "stacktrace": f"pm list packages output:\n{pkg_check}\n\nInstall output:\n{install_res}"})
        _post_benchmark(device, 0.0, 0.0)
        return

    emit({"type": "LIVE", "device": device, "activity": "INSTALL",
          "status": "✅ PROFILED",
          "note": f"Installed {PKG} successfully"})

    launchable = [a for a in ACTIVITIES if is_launchable(a)]
    skipped    = [a for a in ACTIVITIES if not is_launchable(a)]

    if skipped:
        emit({"type": "LIVE", "device": device, "activity": "FILTER",
              "status": "⏭️ SKIPPED",
              "note": f"Skipped {len(skipped)} 3rd-party / internal activities: "
                      + ", ".join(a.split(".")[-1] for a in skipped[:10])})

    emit({"type": "LIVE", "device": device, "activity": "SCAN",
          "status": "INFO",
          "note": f"Testing {len(launchable)} activities sequentially..."})

    peak_ram = 0.0; peak_cpu = 0.0
    for act in launchable:
        try:
            r, c = test_activity(device, act)
            peak_ram = max(peak_ram, r)
            peak_cpu = max(peak_cpu, c)
        except Exception as e:
            emit({"type": "LIVE", "device": device,
                  "activity": act.split(".")[-1],
                  "status": "❌ ERROR",
                  "note": f"Unexpected error: {type(e).__name__}",
                  "stacktrace": str(e)})

    _post_benchmark(device, peak_ram, peak_cpu)


def _post_benchmark(device, peak_ram, peak_cpu):
    """Always called from the finally path — triggers static_worker via /benchmark."""
    try:
        resp = requests.post(BENCHMARK_URL, json={
            "run_id":   RUN_ID,
            "peak_ram": peak_ram,
            "peak_cpu": peak_cpu
        }, timeout=10)
        print(f"[BENCHMARK] {device}: {peak_ram:.1f}MB / {peak_cpu:.1f}% → HTTP {resp.status_code}")
    except Exception as e:
        print(f"[BENCHMARK] POST failed for {device}: {e} — launching static_worker directly")
        try:
            subprocess.Popen([sys.executable, "static_worker.py",
                              APK_PATH, RUN_ID, str(peak_ram), str(peak_cpu)])
        except Exception as e2:
            print(f"[BENCHMARK] Direct fallback also failed: {e2}")


# ============================================================
# ENTRY POINT
# ============================================================

def main():
    raw_adb = subprocess.run("adb devices", shell=True, capture_output=True, text=True).stdout
    devices = [
        line.split()[0] for line in raw_adb.splitlines()[1:]
        if line.strip() and "\tdevice" in line
        and "offline"      not in line
        and "unauthorized" not in line
        and not line.startswith("*")
    ]

    if not devices:
        emit({"type": "SYSTEM", "device": "ALL", "activity": "LIVE",
              "status": "FAIL", "note": "No physical devices detected via ADB"})
        return

    emit({"type": "SYSTEM", "device": "ALL", "activity": "LIVE",
          "status": "START",
          "note": f"Found {len(devices)} device(s): {', '.join(devices)}"})

    # Devices run in parallel; activities are sequential within each device
    with ThreadPoolExecutor(max_workers=len(devices)) as pool:
        futures = [pool.submit(run_on_device, d) for d in devices]
        for f in as_completed(futures):
            try:
                f.result()
            except Exception as e:
                print(f"[ERROR] Device thread crashed: {e}")

    emit({"type": "SYSTEM", "device": "ALL", "activity": "DONE",
          "status": "DONE", "note": "All physical device tests complete"})


if __name__ == "__main__":
    main()

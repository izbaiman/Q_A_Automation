"""
Central configuration for the QA server.

Nothing machine-specific is hardcoded any more. Every setting is resolved in
this order:

    1. environment variable            (e.g.  set QA_PORT=8080)
    2. qa_config.json next to this file (e.g.  {"QA_PORT": 8080})
    3. auto-detection / built-in default

Settings
--------
QA_BASE               workspace folder (DB, uploaded APKs, reports)
QA_HOST / QA_PORT     address the server listens on (default 0.0.0.0:5000)
QA_JAVA               path to java(.exe)                    (auto-detected)
QA_APKTOOL_JAR        path to apktool jar                   (auto-detected)
QA_SIGNER_JAR         path to uber-apk-signer jar           (auto-detected)
QA_ADMINS             extra admin usernames, comma separated
QA_AGENT_WAIT_SECONDS how long a run waits for the tester's agent (default 600)
QA_SERVER_DEVICES     "1" = if the tester has no agent online, fall back to
                      phones plugged into the SERVER machine (the old behaviour)
QA_VIRTUAL_PHONES     how many virtual phones the server may run at once for the
                      dashboard's "Virtual phone" panel (default 1, 0 = off)
QA_VIRTUAL_IDLE_MINUTES  stop an unused virtual phone after this long (default 30)
QA_POLICY_ASSISTANT   folder of the Google Play policy assistant (default: policy_assistant/
                      in this project; "off" turns the Google Play policy check off)
QA_POLICY_CONFIG      optional app config for that check (privacy policy URL, audience,
                      features: see policy_assistant/examples/sample_app_config.json)
HRANGO_LOGIN_URL      login API
"""
import glob
import json
import os
import shutil
import socket

ROOT = os.path.dirname(os.path.abspath(__file__))
TOOLS_DIR = os.path.join(ROOT, "tools")
IS_WINDOWS = os.name == "nt"


def _load_file():
    path = os.path.join(ROOT, "qa_config.json")
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception as e:
        print(f"[config] Ignoring unreadable qa_config.json: {e}")
        return {}


_FILE = _load_file()


def setting(name, default=None):
    val = os.environ.get(name)
    if val is None or val == "":
        val = _FILE.get(name)
    return default if val is None or val == "" else val


def _first_existing(paths):
    for p in paths:
        if p and os.path.isfile(p):
            return p
    return None


def _glob_latest(patterns):
    """Newest match across several glob patterns (sorted by name, so higher versions win)."""
    for pattern in patterns:
        hits = sorted(glob.glob(pattern), reverse=True)
        if hits:
            return hits[0]
    return None


# ------------------------------------------------------------------ tools --

def find_java():
    exe = "java.exe" if IS_WINDOWS else "java"
    explicit = setting("QA_JAVA")
    if explicit and os.path.isfile(explicit):
        return explicit
    java_home = os.environ.get("JAVA_HOME")
    found = _first_existing([os.path.join(java_home, "bin", exe)] if java_home else [])
    if found:
        return found
    found = shutil.which("java")
    if found:
        return found
    if IS_WINDOWS:
        local = os.environ.get("LOCALAPPDATA", "")
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        return _glob_latest([
            os.path.join(local, "Programs", "Microsoft", "jdk-*", "bin", exe),
            os.path.join(local, "Programs", "Eclipse Adoptium", "*", "bin", exe),
            os.path.join(pf, "Microsoft", "jdk-*", "bin", exe),
            os.path.join(pf, "Eclipse Adoptium", "*", "bin", exe),
            os.path.join(pf, "Java", "*", "bin", exe),
            os.path.join(pf, "Android", "Android Studio", "jbr", "bin", exe),
        ])
    return _glob_latest(["/usr/lib/jvm/*/bin/java",
                         "/Library/Java/JavaVirtualMachines/*/Contents/Home/bin/java"])


def find_apktool_jar():
    explicit = setting("QA_APKTOOL_JAR")
    if explicit and os.path.isfile(explicit):
        return explicit
    patterns = [os.path.join(TOOLS_DIR, "apktool*.jar"), os.path.join(ROOT, "apktool*.jar")]
    wrapper = shutil.which("apktool")
    if wrapper:
        patterns.append(os.path.join(os.path.dirname(wrapper), "apktool*.jar"))
    if IS_WINDOWS:
        patterns.append(r"C:\apktool\apktool*.jar")
    else:
        patterns.append("/usr/local/bin/apktool*.jar")
    return _glob_latest(patterns)


def find_signer_jar():
    explicit = setting("QA_SIGNER_JAR")
    if explicit and os.path.isfile(explicit):
        return explicit
    return _glob_latest([os.path.join(TOOLS_DIR, "uber-apk-signer*.jar"),
                         os.path.join(ROOT, "uber-apk-signer*.jar")])


def android_sdk_dirs():
    dirs = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")]
    if IS_WINDOWS:
        dirs.append(os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk"))
    else:
        dirs += [os.path.expanduser("~/Android/Sdk"), os.path.expanduser("~/Library/Android/sdk")]
    return [d for d in dirs if d and os.path.isdir(d)]


def find_build_tool(name):
    """apksigner / zipalign from the Android SDK build-tools (fallback signer)."""
    names = [name + ".bat", name + ".exe", name] if IS_WINDOWS else [name]
    for n in names:
        hit = shutil.which(n)
        if hit:
            return hit
    for sdk in android_sdk_dirs():
        for n in names:
            hit = _glob_latest([os.path.join(sdk, "build-tools", "*", n)])
            if hit:
                return hit
    return None


def find_adb():
    exe = "adb.exe" if IS_WINDOWS else "adb"
    explicit = setting("QA_ADB") or os.environ.get("ADB_PATH")
    if explicit and os.path.isfile(explicit):
        return explicit
    hit = shutil.which("adb")
    if hit:
        return hit
    return _first_existing([os.path.join(sdk, "platform-tools", exe) for sdk in android_sdk_dirs()]
                           + [os.path.join(ROOT, "platform-tools", exe)])


# --------------------------------------------------------------- settings --

# Workspace. The Windows default stays C:\qa_ws so an existing database keeps working.
BASE = setting("QA_BASE", r"C:\qa_ws" if IS_WINDOWS else os.path.expanduser("~/qa_ws"))
DB_PATH = os.path.join(BASE, "qa_users.db")

HOST = setting("QA_HOST", "0.0.0.0")
PORT = int(setting("QA_PORT", 5000))

# Workers started by the server always talk to it over loopback.
LOCAL_SERVER_URL = f"http://127.0.0.1:{PORT}"

JAVA_BIN = find_java()
APKTOOL_JAR = find_apktool_jar()
SIGNER_JAR = find_signer_jar()

HRANGO_LOGIN_URL = setting("HRANGO_LOGIN_URL", "http://app.hrango.com:7154/api/User/Login")

_DEFAULT_ADMINS = {"admin", "izba_iman@topedgetechnologies.com", "shahkar_raza@topedgetechnologies.com"}
ADMIN_USERNAMES = _DEFAULT_ADMINS | {
    a.strip().lower() for a in str(setting("QA_ADMINS", "")).split(",") if a.strip()
}

DEFAULT_DAILY_TRIALS = int(setting("QA_DEFAULT_DAILY_TRIALS", 2))
PIPELINE_TIMEOUT_SECONDS = int(setting("QA_PIPELINE_TIMEOUT_SECONDS", 600))

# How long a run waits for the tester's own agent before giving up on live tests.
AGENT_WAIT_SECONDS = int(setting("QA_AGENT_WAIT_SECONDS", 600))
# An agent that has not polled for this long is considered offline.
AGENT_ONLINE_SECONDS = 20
# A claimed run whose agent has been silent this long is abandoned (static only).
AGENT_LOST_SECONDS = 120

SERVER_DEVICES = str(setting("QA_SERVER_DEVICES", "0")).lower() in ("1", "true", "yes", "on")

# Virtual phones run on this server and are used from the dashboard (each needs ~3 GB RAM).
VIRTUAL_PHONES = int(setting("QA_VIRTUAL_PHONES", 1))
VIRTUAL_IDLE_MINUTES = int(setting("QA_VIRTUAL_IDLE_MINUTES", 30))

# Google Play policy pre-check of each uploaded APK (play_policy.py).
POLICY_ASSISTANT = setting("QA_POLICY_ASSISTANT", os.path.join(ROOT, "policy_assistant"))
POLICY_CONFIG = setting("QA_POLICY_CONFIG", "") or ""


def lan_addresses():
    """Addresses testers on the network can use to reach this server."""
    addrs = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addrs.add(info[4][0])
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        addrs.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    return sorted(a for a in addrs if not a.startswith("127."))


def preflight():
    """Human-readable tool check, printed when the server starts."""
    lines, ok = [], True

    def row(label, value, required=True, hint=""):
        nonlocal ok
        if value:
            lines.append(f"  [ok]      {label:<16} {value}")
        else:
            if required:
                ok = False
            lines.append(f"  [{'MISSING' if required else 'absent '}] {label:<16} {hint}")

    row("Java", JAVA_BIN, hint="install a JDK 11+ or set QA_JAVA")
    row("apktool", APKTOOL_JAR, hint=f"put apktool_x.y.z.jar in {TOOLS_DIR} or set QA_APKTOOL_JAR")
    signer_fallback = find_build_tool("apksigner")
    if SIGNER_JAR:
        row("APK signer", SIGNER_JAR)
    elif signer_fallback:
        row("APK signer", f"{signer_fallback} (Android SDK apksigner)")
    else:
        row("APK signer", None,
            hint=f"put uber-apk-signer-x.y.z.jar in {TOOLS_DIR}, or install Android SDK build-tools")
    row("Workspace", BASE)
    if SERVER_DEVICES:
        row("adb (server)", find_adb(), required=False, hint="needed only for QA_SERVER_DEVICES=1")
    return ok, "\n".join(lines)

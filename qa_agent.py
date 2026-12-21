#!/usr/bin/env python3
"""
QA Agent — runs on the TESTER's own computer.

Plug an Android phone (USB debugging on) into this computer, start the agent,
then upload an APK in the QA dashboard as usual. The server prepares the APK,
this agent installs and tests it on the phone(s) attached HERE and streams the
results back to the dashboard.

    python qa_agent.py                      (uses agent_config.json next to this file)
    python qa_agent.py --server http://QA-SERVER:5000
    python qa_agent.py --server http://QA-SERVER:5000 --devices R58N123ABC

Needs only Python 3.8+ (standard library) and adb. If adb is missing the agent
offers to download Google's platform-tools into its own folder.

No phone? `--virtual` starts the agent's own virtual phone: Google's Android emulator,
downloaded once (~2 GB) - Android Studio is not needed.
"""
import argparse
import getpass
import hashlib
import json
import os
import platform
import queue
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed

AGENT_VERSION = "2.0"
# Packaged as qa_agent.exe (PyInstaller) the agent's "own folder" is where the .exe sits,
# not the temporary folder it unpacks itself into.
FROZEN = bool(getattr(sys, "frozen", False))
HERE = os.path.dirname(os.path.abspath(sys.executable if FROZEN else __file__))
IS_WINDOWS = os.name == "nt"
POLL_SECONDS = 3

# Activities to skip — 3rd-party SDKs that cannot be independently launched
SKIP_LIST = [
    "vungle", "adcolony", "google", "playcore", "billing",
    "proxy", "ironsource", "applovin", "facebook", "adjust",
    "crashlytics", "firebase", "androidx", "stub", "trampoline",
    "placeholder", "alias", "errordialog", "dialog",
    # more advertising / payment SDKs whose screens are not the app's own
    "mbridge", "bytedance", "pangle", "unity3d", "inmobi", "chartboost", "tapjoy",
    "startapp", "yandex", "smaato", "fyber", "revenuecat", "amazon", "leakcanary"
]

_print_lock = threading.Lock()


def log(msg):
    """Console output that never dies on a non-UTF8 Windows console."""
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    with _print_lock:
        try:
            print(line, flush=True)
        except UnicodeEncodeError:
            print(line.encode("ascii", "replace").decode(), flush=True)


def ask(question):
    """A yes/no question on the console; no answer possible (no keyboard attached) counts as no."""
    try:
        return input(question).strip().lower()
    except (EOFError, KeyboardInterrupt):
        log("(no answer - taking that as no; start with --yes to agree in advance)")
        return "n"


def ascii_only(text):
    return str(text).encode("ascii", "ignore").decode().strip()


# ============================================================
# ADB
# ============================================================

def find_adb(explicit=None):
    exe = "adb.exe" if IS_WINDOWS else "adb"
    candidates = [explicit, os.environ.get("ADB_PATH"),
                  os.path.join(HERE, "platform-tools", exe), shutil.which("adb")]
    sdk_roots = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")]
    if IS_WINDOWS:
        sdk_roots.append(os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk"))
    else:
        sdk_roots += [os.path.expanduser("~/Android/Sdk"), os.path.expanduser("~/Library/Android/sdk")]
    candidates += [os.path.join(r, "platform-tools", exe) for r in sdk_roots if r]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return None


def install_platform_tools():
    """Downloads Google's official platform-tools (adb) next to the agent."""
    key = {"Windows": "windows", "Darwin": "darwin", "Linux": "linux"}.get(platform.system())
    if not key:
        raise RuntimeError(f"Unsupported OS: {platform.system()}")
    url = f"https://dl.google.com/android/repository/platform-tools-latest-{key}.zip"
    log(f"Downloading {url} ...")
    fd, tmp = tempfile.mkstemp(suffix=".zip")
    os.close(fd)
    try:
        with urllib.request.urlopen(url, timeout=120) as resp, open(tmp, "wb") as out:
            shutil.copyfileobj(resp, out)
        with zipfile.ZipFile(tmp) as z:
            z.extractall(HERE)
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass
    adb = os.path.join(HERE, "platform-tools", "adb.exe" if IS_WINDOWS else "adb")
    if not IS_WINDOWS:
        os.chmod(adb, 0o755)
    return adb


# ============================================================
# VIRTUAL PHONE  (Google's Android emulator, without Android Studio)
# ============================================================

REPO = "https://dl.google.com/android/repository/"
SDK_LICENSE_URL = "https://developer.android.com/studio/terms"
VIRTUAL_DIR = os.path.join(HERE, "virtual_phone")
AVD_NAME = "QA_Virtual_Phone"
VIRTUAL_PORT = 5580                       # adb serial emulator-5580, clear of Android Studio's 5554
VIRTUAL_SERIAL = f"emulator-{VIRTUAL_PORT}"
VIRTUAL_API = 34                          # Android 14: the smallest current Google image


def _host():
    """(host-os, host-arch, image abi) as Google's package index names them."""
    system, machine = platform.system(), platform.machine().lower()
    os_name = {"Windows": "windows", "Darwin": "macosx", "Linux": "linux"}.get(system)
    arm = machine in ("arm64", "aarch64")
    return os_name, ("aarch64" if arm else "x64"), ("arm64-v8a" if arm else "x86_64")


def _emulator_exe(root):
    exe = os.path.join(root, "emulator", "emulator.exe" if IS_WINDOWS else "emulator")
    return exe if os.path.isfile(exe) else None


def _find_image(root, abi):
    """Relative folder of a usable Google system image in this SDK, newest Android first."""
    base = os.path.join(root, "system-images")
    found = []
    if os.path.isdir(base):
        for api_dir in os.listdir(base):
            m = re.match(r"android-(\d+)(?:\.\d+)?$", api_dir)          # android-34, android-36.1
            if not m or int(m.group(1)) < 28:
                continue
            for tag in os.listdir(os.path.join(base, api_dir)):
                img = os.path.join(base, api_dir, tag, abi)
                if os.path.isfile(os.path.join(img, "system.img")) and "ps16k" not in tag:
                    found.append((int(m.group(1)), tag not in ("google_apis", "google_apis_playstore"),
                                  f"system-images/{api_dir}/{tag}/{abi}/"))
    found.sort(key=lambda t: (-t[0], t[1]))
    return (found[0][2], found[0][0]) if found else (None, None)


def find_virtual_sdk():
    """An SDK on this computer that already has the emulator and a phone image: (root, image, api)."""
    _, _, abi = _host()
    roots = [os.path.join(VIRTUAL_DIR, "sdk"), os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")]
    roots.append(os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk") if IS_WINDOWS
                 else os.path.expanduser("~/Library/Android/sdk" if platform.system() == "Darwin" else "~/Android/Sdk"))
    for root in roots:
        if root and _emulator_exe(root):
            image, api = _find_image(root, abi)
            if image:
                return root, image, api
    return None, None, None


def _index(url):
    with urllib.request.urlopen(url, timeout=60) as resp:
        root = ET.fromstring(resp.read())
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root


def virtual_downloads():
    """[(what, url, size_bytes, sha1, extract_to_relative)] for the emulator and one phone image."""
    os_name, arch, abi = _host()
    if not os_name:
        raise RuntimeError(f"Virtual phones are not supported on {platform.system()}")
    stable = "channel-0"
    out = []
    repo = _index(REPO + "repository2-3.xml")
    for pkg in repo.findall("remotePackage"):
        if pkg.get("path") != "emulator" or pkg.find("channelRef").get("ref") != stable:
            continue
        for a in pkg.find("archives").findall("archive"):
            if a.findtext("host-os") == os_name and a.findtext("host-arch") in (arch, None):
                c = a.find("complete")
                out.append(("Android emulator", REPO + c.findtext("url"), int(c.findtext("size")),
                            c.findtext("checksum"), ""))
                break
        if out:
            break
    images = _index(REPO + "sys-img/google_apis/sys-img2-3.xml")
    want = f"system-images;android-{VIRTUAL_API};google_apis;{abi}"
    for pkg in images.findall("remotePackage"):
        if pkg.get("path") == want:
            c = pkg.find("archives").find("archive").find("complete")
            out.append((f"Android {VIRTUAL_API - 20} phone image", REPO + "sys-img/google_apis/" + c.findtext("url"),
                        int(c.findtext("size")), c.findtext("checksum"),
                        f"system-images/android-{VIRTUAL_API}/google_apis"))
    if len(out) != 2:
        raise RuntimeError("Google's download index did not list the emulator and phone image for this computer")
    return out


def _download(url, dest, size, sha1, what):
    digest = hashlib.sha1()
    done, last = 0, -1
    with urllib.request.urlopen(url, timeout=120) as resp, open(dest, "wb") as out:
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            out.write(chunk)
            digest.update(chunk)
            done += len(chunk)
            pct = int(done * 100 / size) if size else 0
            if pct // 10 != last:
                last = pct // 10
                log(f"  {what}: {pct}% of {size / 1e9:.2f} GB")
    if sha1 and digest.hexdigest().lower() != sha1.lower():
        raise RuntimeError(f"{what} download is corrupted (checksum mismatch) - try again")


def install_virtual_sdk(items):
    root = os.path.join(VIRTUAL_DIR, "sdk")
    os.makedirs(root, exist_ok=True)
    for what, url, size, sha1, rel in items:
        fd, tmp = tempfile.mkstemp(suffix=".zip", dir=VIRTUAL_DIR)
        os.close(fd)
        try:
            log(f"Downloading {what} from Google...")
            _download(url, tmp, size, sha1, what)
            log(f"Unpacking {what}...")
            dest = os.path.join(root, rel)
            os.makedirs(dest, exist_ok=True)
            with zipfile.ZipFile(tmp) as z:
                for info in z.infolist():
                    target = os.path.realpath(os.path.join(dest, info.filename))
                    if not target.startswith(os.path.realpath(dest)):
                        raise RuntimeError("Unsafe path in download")      # never write outside the folder
                    z.extract(info, dest)
                    mode = info.external_attr >> 16
                    if mode and not IS_WINDOWS:
                        os.chmod(target, mode)
        finally:
            try:
                os.remove(tmp)
            except OSError:
                pass
    return root


class VirtualPhone:
    """Creates (once) and runs a virtual phone.

    clean=True starts every session from the same fresh phone: after the very first boot a
    "qa_clean" snapshot is saved, later starts load it and never save over it."""

    CLEAN_SNAPSHOT = "qa_clean"

    def __init__(self, adb, show_window=False, port=VIRTUAL_PORT, name=AVD_NAME, clean=False):
        self.adb = adb
        self.show_window = show_window
        self.port = port
        self.name = name
        self.serial = f"emulator-{port}"
        self.clean = clean
        self.proc = None
        self.root = self.image = self.api = None
        self.avd_home = os.path.join(VIRTUAL_DIR, "avd")
        self.status = ""                      # last progress message, for a dashboard

    def available(self):
        self.root, self.image, self.api = find_virtual_sdk()
        return bool(self.root)

    def acceleration_problem(self):
        """None when this PC can run the emulator at a usable speed, else what to switch on."""
        res = subprocess.run([_emulator_exe(self.root), "-accel-check"], capture_output=True, text=True,
                             errors="replace", timeout=60, env=self._env())
        out = (res.stdout + res.stderr).strip()
        if res.returncode == 0:
            return None
        hint = ("Turn on virtualization (Intel VT-x / AMD-V / SVM) in the BIOS, then in Windows open "
                "'Turn Windows features on or off', tick 'Windows Hypervisor Platform' and restart."
                if IS_WINDOWS else "Turn on virtualization in the BIOS (and KVM on Linux).")
        return f"{hint}\n  Emulator says: {out.splitlines()[-1] if out else 'acceleration not available'}"

    def _env(self):
        env = dict(os.environ)
        env.update(ANDROID_SDK_ROOT=self.root, ANDROID_HOME=self.root, ANDROID_AVD_HOME=self.avd_home)
        return env

    def ensure_avd(self):
        _, _, abi = _host()
        avd_dir = os.path.join(self.avd_home, self.name + ".avd")
        os.makedirs(avd_dir, exist_ok=True)
        _, api_dir, tag, _ = self.image.strip("/").split("/")          # system-images/<api>/<tag>/<abi>
        with open(os.path.join(self.avd_home, self.name + ".ini"), "w", encoding="utf-8") as f:
            f.write(f"avd.ini.encoding=UTF-8\npath={avd_dir}\npath.rel=avd/{self.name}.avd\n"
                    f"target={api_dir}\n")
        cfg_path = os.path.join(avd_dir, "config.ini")
        if not os.path.exists(cfg_path):                  # keep the phone's data between starts
            with open(cfg_path, "w", encoding="utf-8") as f:
                f.write("\n".join([
                    "avd.ini.encoding=UTF-8", f"AvdId={self.name}", f"avd.ini.displayname=QA Virtual Phone",
                    f"image.sysdir.1={self.image}", f"abi.type={abi}",
                    f"hw.cpu.arch={'arm64' if abi.startswith('arm') else 'x86_64'}", "hw.cpu.ncore=4",
                    "hw.ramSize=2048", "vm.heapSize=256", "disk.dataPartition.size=6G",
                    "hw.lcd.width=1080", "hw.lcd.height=2400", "hw.lcd.density=420",
                    "hw.keyboard=yes", "hw.gpu.enabled=yes", "hw.gpu.mode=auto",
                    "hw.mainKeys=no", "hw.sdCard=no", "showDeviceFrame=no",
                    f"tag.id={tag}", f"PlayStore.enabled={'true' if 'playstore' in tag else 'false'}",
                    "fastboot.forceColdBoot=no", ""]))

    def running(self):
        return any(s == self.serial and st == "device" for s, st in self.adb.devices())

    def _has_clean_snapshot(self):
        return os.path.isdir(os.path.join(self.avd_home, self.name + ".avd", "snapshots", self.CLEAN_SNAPSHOT))

    def _say(self, msg):
        self.status = msg
        log(msg)

    def start(self, wait_seconds=600):
        """Starts the phone and waits until Android has finished booting. Returns True when ready."""
        if self.running():
            return True
        self.ensure_avd()
        cmd = [_emulator_exe(self.root), "-avd", self.name, "-port", str(self.port),
               "-no-audio", "-no-boot-anim", "-gpu", "auto"]
        first_clean_boot = False
        if self.clean:
            if self._has_clean_snapshot():
                cmd += ["-snapshot", self.CLEAN_SNAPSHOT, "-no-snapshot-save"]
            else:
                cmd += ["-no-snapshot-load", "-no-snapshot-save"]
                first_clean_boot = True
        if not self.show_window:
            cmd.append("-no-window")
        log_path = os.path.join(VIRTUAL_DIR, self.name + ".log")
        self._log = open(log_path, "w", encoding="utf-8", errors="replace")
        flags = subprocess.CREATE_NO_WINDOW if IS_WINDOWS else 0
        self.proc = subprocess.Popen(cmd, stdout=self._log, stderr=subprocess.STDOUT, env=self._env(),
                                     creationflags=flags)
        self._say(f"Starting the virtual phone (Android {self.api - 20 if self.api >= 30 else self.api})"
                  + (" - the first start takes a few minutes..." if first_clean_boot or not self.clean else "..."))
        deadline = time.time() + wait_seconds
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self._say(f"The virtual phone stopped while starting (see {log_path}).")
                return False
            if self.adb.shell(self.serial, "getprop sys.boot_completed", timeout=10).strip() == "1":
                self.adb.shell(self.serial, "settings put global window_animation_scale 0; "
                               "settings put global transition_animation_scale 0; "
                               "settings put global animator_duration_scale 0; "
                               "input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard", timeout=20)
                if first_clean_boot:
                    time.sleep(20)                     # let first-boot setup settle before freezing it
                    self._say("Saving a clean copy of the phone for fast, fresh starts...")
                    self.adb.run(self.serial, ["emu", "avd", "snapshot", "save", self.CLEAN_SNAPSHOT], timeout=180)
                self._say(f"Virtual phone ready ({self.serial}).")
                return True
            time.sleep(3)
        self._say("The virtual phone did not finish starting in time.")
        return False

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.adb.run(self.serial, ["emu", "kill"], timeout=20)      # (clean phones are not saved)
            try:
                self.proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            log("Virtual phone stopped.")


def setup_virtual_phone(adb, assume_yes=False, show_window=False):
    """Finds or (with the tester's OK) downloads the emulator, then starts the virtual phone.
    Returns the running VirtualPhone, or None."""
    phone = VirtualPhone(adb, show_window=show_window)
    if not phone.available():
        try:
            items = virtual_downloads()
        except Exception as e:
            log(f"Could not look up the virtual phone download: {e}")
            return None
        total = sum(i[2] for i in items)
        log("A virtual phone needs Google's Android emulator and a phone image:")
        for what, url, size, _, _ in items:
            log(f"  {what}: {size / 1e9:.2f} GB  ({url})")
        log(f"Total {total / 1e9:.1f} GB, downloaded once into {VIRTUAL_DIR}. You also need ~4 GB of free RAM "
            f"while it runs. By continuing you accept Google's Android SDK License: {SDK_LICENSE_URL}")
        answer = "y" if assume_yes else ask("Download and set up the virtual phone? [y/N] ")
        if answer not in ("y", "yes"):
            log("No virtual phone. Plug in a real phone instead.")
            return None
        free = shutil.disk_usage(HERE).free
        if free < total * 2.5:
            log(f"Not enough disk space: {free / 1e9:.1f} GB free here, about {total * 2.5 / 1e9:.0f} GB needed.")
            return None
        try:
            install_virtual_sdk(items)
        except Exception as e:
            log(f"Virtual phone download failed: {e}")
            return None
        if not phone.available():
            log("The download finished but the emulator or phone image is missing.")
            return None
    problem = phone.acceleration_problem()
    if problem:
        log("This computer cannot run the virtual phone yet:\n  " + problem)
        return None
    return phone if phone.start() else None


class Adb:
    def __init__(self, path):
        self.path = path
        self._info = {}

    def raw(self, args, timeout=40):
        try:
            res = subprocess.run([self.path] + list(args), capture_output=True, text=True,
                                 encoding="utf-8", errors="replace", timeout=timeout)
            return (res.stdout + res.stderr).strip()
        except subprocess.TimeoutExpired:
            return "TIMEOUT"
        except Exception as e:
            return f"ERROR: {e}"

    def run(self, serial, args, timeout=40):
        return self.raw(["-s", serial] + list(args), timeout)

    def shell(self, serial, command, timeout=40):
        return self.run(serial, ["shell", command], timeout)

    def screencap(self, serial):
        """PNG bytes of the current screen, or None."""
        try:
            res = subprocess.run([self.path, "-s", serial, "exec-out", "screencap", "-p"],
                                 capture_output=True, timeout=25)
        except Exception:
            return None
        return res.stdout if res.stdout[:8] == b"\x89PNG\r\n\x1a\n" else None

    def devices(self):
        """[(serial, state)] — state is 'device', 'unauthorized', 'offline', ..."""
        out = self.raw(["devices"], timeout=15)
        found = []
        for line in out.splitlines():
            line = line.strip()
            if not line or line.startswith("*") or line.lower().startswith("list of devices"):
                continue
            parts = line.split()
            if len(parts) >= 2:
                found.append((parts[0], parts[1]))
        return found

    def describe(self, serial):
        """Brand / model / Android version for a ready device (cached)."""
        if serial in self._info:
            return self._info[serial]
        out = self.shell(serial, "getprop ro.product.brand; getprop ro.product.model; "
                                 "getprop ro.build.version.release; getprop ro.build.version.sdk; "
                                 "getprop ro.product.cpu.abi", timeout=10)
        if out == "TIMEOUT" or out.startswith("ERROR"):
            return {"serial": serial, "brand": "", "model": "", "android": "", "sdk": "", "abi": ""}
        vals = [l.strip() for l in out.splitlines()] + [""] * 5
        info = {"serial": serial, "brand": vals[0], "model": vals[1],
                "android": vals[2], "sdk": vals[3], "abi": vals[4]}
        self._info[serial] = info
        return info

    def label(self, serial):
        info = self.describe(serial)
        name = " ".join(p for p in (info["brand"], info["model"]) if p).strip()
        return f"{name} ({serial})" if name else serial


# ============================================================
# DEVICE TEST ENGINE  (install -> launch every activity -> profile)
# ============================================================

def is_launchable(act_name):
    lower = act_name.lower()
    return not any(kw in lower for kw in SKIP_LIST)


# ---- reading the screen (what a manual tester would look at) ------------

# Buttons the explorer never taps: destructive, costs money, or leaves the app.
RISKY = re.compile(r"\b(delete|remove|erase|wipe|pay|buy|purchase|subscribe|checkout|place order|"
                   r"log ?out|sign ?out|uninstall|reset|deactivate|send|call|share|rate us|donate|"
                   r"upgrade|trial|restore purchases?)\b|[$\u20ac\u00a3\u20b9]\s?\d", re.I)
BOUNDS_RE = re.compile(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]")
UI_DUMP = "/data/local/tmp/qa_ui.xml"
MAX_SHOTS_PER_DEVICE = 120
MAX_ELEMENTS = 40                       # buttons per screen the explorer will try
SLOW_COLD_START_MS = 5000


def _first_text(node):
    for child in node.iter("node"):
        t = (child.get("text") or child.get("content-desc") or "").strip()
        if t:
            return t
    return ""


# Full-screen ads are somebody else's screen: close them, never explore them.
AD_SCREEN = re.compile(
    r"^(com\.google\.android\.gms\.ads\.|com\.google\.android\.libraries\.ads\.|com\.facebook\.ads\.|"
    r"com\.applovin\.|com\.unity3d\.(ads|services)\.|com\.ironsource\.|com\.vungle\.|com\.mbridge\.|"
    r"com\.bytedance\.sdk\.|com\.inmobi\.|com\.chartboost\.|com\.adcolony\.|com\.startapp\.|"
    r"com\.yandex\.mobile\.ads\.|com\.tapjoy\.|com\.fyber\.|com\.smaato\.|com\.pangle\.|com\.my\.target\.)"
    r"|\.(Ad|Ads|AdUnit|AudienceNetwork|\w*Interstitial\w*|\w*Rewarded\w*|\w*Full[Ss]creenAd\w*)Activity$")
AD_CLOSE = re.compile(r"(^|\b)(close|skip|dismiss|no thanks|continue to app)(\b|$)|^[x\u00d7\u2715]$", re.I)


def is_backish(label):
    """Back / close / cancel buttons: tried last, so a screen is explored before leaving it."""
    low = label.strip().lower()
    return bool(re.search(r"(^|[\s_])(back|close|cancel|dismiss|exit|navigate up)([\s_(]|$)", low)
                or re.search(r"^(iv|btn|img|ic|image|button)?_?(Back|Close|Cancel)", label.strip())
                or re.search(r"^(back|close)[A-Z]", label.strip())
                or low in ("x", "\u00d7", "\u2715") or low.startswith("unlabelled button (top-left)"))


FORWARD = re.compile(r"^(next|continue|done|get started|start|let'?s go|ok|okay|got it|skip|finish|save|"
                     r"apply|confirm|agree|accept|proceed|yes)\b", re.I)


def tap_order(el):
    """Which button a tester would try first: the way forward, then the rest, then rows of
    look-alikes (calendar days, list rows), and Back / Close last."""
    if is_backish(el["label"]):
        return 3
    if FORWARD.search(el["label"]):
        return 0
    return 2 if el.get("crowd") else 1


def test_value(hint):
    """What a tester would type into a field with this hint / id. None = leave it alone."""
    h = hint.lower().replace("_", " ")
    if re.search(r"date|birth|dob|otp|code|captcha|card|cvv|iban|account", h):
        return None
    if re.search(r"e-?mail", h):
        return "qa.tester@example.com"
    if re.search(r"phone|mobile|\btel\b", h):
        return "5550100123"
    if re.search(r"\b(age|weight|height|number|amount|qty|quantity|days?|length|cycle|year|zip|postal|"
                 r"count|price|kg|cm|lbs?|km|miles?)\b", h):
        return "25"
    if re.search(r"url|website|link", h):
        return "https://example.com"
    if re.search(r"city|place|location|address|destination|where|street|country", h):
        return "London"
    if re.search(r"search|find|query", h):
        return "test"
    if re.search(r"name", h):
        return "Test User"
    return "Test"


AD_BADGE = re.compile(r"^(ad|ads|test ad|sponsored|advertisement|adchoices|why this ad\??)$", re.I)
_AD_ID_WORD = re.compile(r"(^|_)(ad|ads|adview|advert\w*|admob\w*|native_?ad\w*|banner_?ad\w*|ad_?banner\w*|"
                         r"ad(container|frame|layout|holder|placeholder|view|choices)\w*)(_|$)")
_AD_ID_CAMEL = re.compile(r"(?<![a-z])ad[A-Z]|[a-z]Ad(s|View|Container|Layout|Frame|Holder|Placeholder|Choices|Banner)?$")


def _is_ad_view(rid_tail, cls):
    """True for the container of a banner / native advert (by its id or class)."""
    if "AdView" in cls or ".ads." in cls:
        return True
    return bool(rid_tail) and bool(_AD_ID_WORD.search(rid_tail.lower()) or _AD_ID_CAMEL.search(rid_tail))


def _area(node):
    m = BOUNDS_RE.match(node.get("bounds", ""))
    if not m:
        return 0
    x1, y1, x2, y2 = map(int, m.groups())
    return max(0, x2 - x1) * max(0, y2 - y1)


def _ad_nodes(root):
    """Every node that belongs to an advert shown inside one of the app's own screens.
    Tapping those only opens a browser or the Play Store, so the explorer leaves them alone."""
    nodes = list(root.iter("node"))
    parent = {child: par for par in root.iter("node") for child in par}
    screen = max((_area(n) for n in nodes), default=0) or 1
    roots = []
    for n in nodes:
        if _is_ad_view((n.get("resource-id") or "").rsplit("/", 1)[-1], n.get("class", "")):
            roots.append(n)
        elif AD_BADGE.match((n.get("text") or n.get("content-desc") or "").strip()):
            top = n                                 # the "Ad" label: take the card around it
            while top in parent and _area(parent[top]) <= 0.6 * screen:
                top = parent[top]
            roots.append(top)
    found = set()
    for r in roots:
        found.update(r.iter("node"))
    return found


def parse_ui(xml_text):
    """
    Turns a `uiautomator dump` into what the explorer needs:
      package   - app that owns the screen
      elements  - tappable things (top to bottom), risky ones left out
      skipped   - labels deliberately not tapped
      texts     - every visible text (used to spot system crash / ANR dialogs)
      structure - fingerprint of the screen, so the explorer knows where it is
    Works for classic layouts and for Jetpack Compose / single-activity apps, where
    buttons have no ids and many icons share one description.
    Returns None when the dump is unusable (e.g. a screen that never goes idle).
    """
    start = xml_text.find("<hierarchy")
    if start < 0:
        return None
    try:
        root = ET.fromstring(xml_text[start:])
    except ET.ParseError:
        return None
    pkgs, texts, skipped, raw, marks = {}, [], [], [], set()
    fields, has_password, titles = [], False, []
    scrollable = False
    width = height = 0
    adverts = _ad_nodes(root)
    for n in root.iter("node"):
        pkg = n.get("package", "")
        pkgs[pkg] = pkgs.get(pkg, 0) + 1
        text = (n.get("text") or "").strip()
        cls = n.get("class", "")
        if text:
            texts.append(text)
            if len(titles) < 5 and n not in adverts and "EditText" not in cls and len(text) <= 60:
                titles.append(re.sub(r"[0-9]+", "#", text))    # headings tell look-alike pages apart
        rid = n.get("resource-id", "")
        m = BOUNDS_RE.match(n.get("bounds", ""))
        if m:
            x1, y1, x2, y2 = map(int, m.groups())
            width, height = max(width, x2), max(height, y2)
        if n.get("scrollable") == "true":
            scrollable = True
        if "EditText" in cls and n.get("enabled") == "true" and n not in adverts and m:
            # A text box: the explorer types test data into it instead of tapping it
            if n.get("password") == "true":
                has_password = True
            else:
                tail = rid.rsplit("/", 1)[-1]
                hint = (n.get("hint") or "").strip()
                fields.append({"id": f"{tail}#{len(fields)}", "x": (x1 + x2) // 2, "y": (y1 + y2) // 2,
                               "hint": " ".join(f"{hint or text} {tail}".split()),
                               "label": " ".join((hint or text or tail or "text box").split())[:40],
                               "empty": not text or text == hint, "sure": n.get("hint") is not None})
            marks.add(f"EditText:{rid.rsplit('/', 1)[-1]}")      # its text must not change the screen id
            continue
        if n.get("clickable") != "true" or n.get("enabled") != "true" or n in adverts:
            continue
        rid_tail = rid.rsplit("/", 1)[-1]
        cls_tail = cls.rsplit(".", 1)[-1]
        label = text or (n.get("content-desc") or "").strip() or _first_text(n) or rid_tail
        label = " ".join(label.split())[:40]
        marks.add(f"{cls_tail}:{rid_tail}:{re.sub(r'[0-9]+', '#', label)}")
        if not m or "EditText" in cls or n.get("password") == "true":
            continue
        if x2 - x1 < 8 or y2 - y1 < 8:
            continue
        if RISKY.search(label) or RISKY.search(rid_tail.replace("_", " ")):
            skipped.append(label or cls_tail)
            continue
        raw.append({"rid": rid, "cls": cls, "label": label, "x": (x1 + x2) // 2, "y": (y1 + y2) // 2})

    def where(e):
        v = "top" if e["y"] < height / 3 else "bottom" if e["y"] > 2 * height / 3 else "middle"
        h = "left" if e["x"] < width / 3 else "right" if e["x"] > 2 * width / 3 else "centre"
        return f"{v}-{h}"

    label_count, seen, per_group = {}, {}, {}
    for r in raw:
        label_count[r["label"]] = label_count.get(r["label"], 0) + 1
    elements, by_key = [], {}
    for r in raw:                                   # document order => stable numbering
        # Numbers in a label change between visits (clock, counters, "3 items"): leave them out of
        # the key, or a button seen before looks new and a button still to try looks gone.
        base = f"{r['rid']}|{r['cls']}|{re.sub(r'[0-9]+', '#', r['label'])}"
        seen[base] = seen.get(base, 0) + 1
        # Long lists: a few rows are enough, not every one of them
        group = (r["rid"], r["cls"]) if r["rid"] else (r["cls"], re.sub(r"[0-9]+", "#", r["label"]))
        per_group[group] = per_group.get(group, 0) + 1
        if per_group[group] > (3 if r["rid"] else 4):
            continue
        label = r["label"] or "unlabelled button"
        if not r["label"] or label_count[r["label"]] > 1:
            label += f" ({where(r)})"               # tell look-alikes apart for the tester
        key = f"{base}#{seen[base]}"
        by_key[key] = {"key": key, "label": label, "x": r["x"], "y": r["y"],
                       "kind": f"{r['rid']}|{r['cls']}" if r["rid"] else key,
                       "family": "|".join(group), "group": group}
        elements.append(by_key[key])
    for e in elements:
        e["crowd"] = per_group[e.pop("group")] >= 4
    elements.sort(key=lambda e: (e["y"], e["x"]))
    if len(elements) > MAX_ELEMENTS:
        # Keep the bars at the top and bottom (tabs, bottom navigation, toolbar actions): they lead to
        # the rest of the app. Cutting the list top to bottom used to drop the bottom navigation first.
        edge = [e for e in elements if height and (e["y"] < height * 0.14 or e["y"] > height * 0.86)]
        middle = [e for e in elements if e not in edge][:max(0, MAX_ELEMENTS - len(edge))]
        elements = sorted(edge[:MAX_ELEMENTS] + middle, key=lambda e: (e["y"], e["x"]))
    # Which screen is this? The set of buttons on it; for button-less screens, its texts.
    basis = sorted(marks) + titles
    return {"package": max(pkgs, key=pkgs.get) if pkgs else "", "elements": elements,
            "by_key": by_key, "skipped": skipped, "texts": texts, "scrollable": scrollable,
            "structure": hashlib.md5("|".join(basis).encode("utf-8", "replace")).hexdigest()[:10],
            "width": width, "height": height, "has_ad": bool(adverts),
            "fields": fields[:6], "has_password": has_password,
            "shape": hashlib.md5("|".join(sorted(marks)).encode("utf-8", "replace")).hexdigest()[:10]}


def steps_text(steps, trace=""):
    out = "Steps to reproduce:\n" + "\n".join(f"  {i}. {s}" for i, s in enumerate(steps, 1))
    return out + ("\n\n" + trace if trace else "")


def normalize_activity_name(pkg, activity):
    """
    Always returns a fully-qualified class name regardless of input format.
      ".MainActivity"        -> "com.pkg.MainActivity"
      "MainActivity"         -> "com.pkg.MainActivity"
      "com.pkg.MainActivity" -> unchanged
    """
    if activity.startswith("."):
        return pkg + activity
    if "." not in activity:
        return f"{pkg}.{activity}"
    return activity


class DeviceRunner:
    """
    Runs the live test on one or more attached devices.

    emit(dict) receives every dashboard event (type/device/activity/status/note
    [/stacktrace]); the caller decides where they go (server API).
    """

    def __init__(self, adb, apk_path, pkg, activities, emit, keep_app=False,
                 options=None, upload_screenshot=None, should_stop=None):
        self.adb = adb
        self.apk_path = apk_path
        self.pkg = pkg
        self.activities = activities
        self._emit_raw = emit
        self.keep_app = keep_app
        options = options or {}
        # How many taps the explorer may spend walking through the app (0 = do not explore)
        self.explore_steps = max(0, min(int(options.get("explore_steps", 150) or 0), 1000))
        # Launch every activity directly as well (the original test)
        self.activity_scan = bool(options.get("activity_scan", True))
        # Pause so the tester can sign in on the phone before the automatic part starts
        self.manual_setup_seconds = max(0, min(int(options.get("manual_setup_seconds", 0) or 0), 300))
        self._stop = should_stop or (lambda: False)   # True once the server dropped the run
        self._sys_pid = {}                    # device -> pid of the phone's system process
        self._upload = upload_screenshot      # callable(png_bytes) -> file name on the server
        self._shots = {}                      # device -> screenshots taken
        self._phase = {}                      # device -> which check is running
        self._peaks = {}                      # device -> [ram_mb, cpu_pct]
        self._launcher = {}
        self.references = {}                  # device -> its specs and what the test measured (for the forecast)

    # ---- helpers -------------------------------------------------------

    def emit(self, device, activity, status, note, stacktrace=None, type_="LIVE", extra=None):
        event = {"type": type_, "device": self.adb.label(device) if device != "ALL" else "ALL",
                 "activity": activity, "status": status, "note": note}
        if stacktrace:
            event["stacktrace"] = stacktrace
        if self._phase.get(device):
            event["check"] = self._phase[device]
        for k, v in (extra or {}).items():
            if v not in (None, "", [], {}):
                event[k] = v
        if "TESTING" not in status:
            log(f"  {device}: {activity} -> {ascii_only(status)}  {ascii_only(note)[:110]}")
        ref = self.references.get(device)
        if ref is not None and type_ == "LIVE":
            up = status.upper()
            if "CRASH" in up or "FAIL" in up:
                ref["crashes"] += 1
            elif "ANR" in up:
                ref["anrs"] += 1
        try:
            self._emit_raw(event)
        except Exception as e:
            log(f"  (could not send event: {e})")

    def get_pid(self, device):
        """First numeric PID token for the app process, or None if not running."""
        out = self.adb.shell(device, f"pidof {self.pkg}")
        if not out or "not found" in out.lower() or "error" in out.lower():
            return None
        for token in out.strip().split():
            if token.isdigit():
                return token
        return None

    # ---- crash / ANR ---------------------------------------------------

    def parse_crash_logs(self, device):
        """
        Reads logcat and extracts the complete FATAL EXCEPTION block plus the
        exact source file / line number of the first app-code frame.
        Returns (crash_message, culprit_location, full_stacktrace_string).
        """
        raw_logs = self.adb.run(device, ["logcat", "-d", "-v", "threadtime"], timeout=15)
        lines = raw_logs.splitlines()

        crash_msg = "Process died — no FATAL EXCEPTION found in logcat"
        culprit_loc = "Unknown Source"
        found_fatal = False
        trace_lines = []

        # Walk backwards to find the most recent crash
        for i in range(len(lines) - 1, -1, -1):
            if "FATAL EXCEPTION" in lines[i]:
                found_fatal = True
                trace_lines = lines[i: i + 80]
                # The exception itself ("java.lang.X: message"), not the "Process: ..." line
                for cand in trace_lines[1:6]:
                    text = re.sub(r"^.*?AndroidRuntime:\s*", "", cand).strip()
                    if text and not text.startswith(("Process:", "PID:")):
                        crash_msg = text
                        break
                causes = [re.sub(r"^.*?Caused by:\s*", "", l).strip()
                          for l in trace_lines if "Caused by:" in l]
                if causes and causes[-1] not in crash_msg:
                    crash_msg += f"  <-  {causes[-1]}"
                break

        if found_fatal and trace_lines:
            full_trace = "\n".join(trace_lines)
            for tl in trace_lines:
                if ("at " + self.pkg in tl) or ("at com.topedge" in tl) or ("at com.psma" in tl):
                    m = re.search(r'\((.*?\.(?:kt|java):\d+)\)', tl)
                    if m:
                        culprit_loc = m.group(1)
                        break
        else:
            # Fallback: grab last 30 E-level lines as context
            err_lines = [l for l in lines[-200:] if " E " in l or "Exception" in l or "Error" in l]
            full_trace = "\n".join(err_lines[-30:]) if err_lines else raw_logs[-3000:]

        return crash_msg, culprit_loc, full_trace

    def detect_anr(self, device):
        """Checks both logcat and /data/anr/ for ANR evidence."""
        snapshot = self.adb.run(device, ["logcat", "-d", "-s", "ActivityManager:E"], timeout=10)
        anr_lines = [l for l in snapshot.splitlines() if "ANR" in l and self.pkg in l]
        if anr_lines:
            return True, "\n".join(anr_lines[:20])
        ls = self.adb.shell(device, "ls /data/anr/ 2>/dev/null")
        if ls and "traces" in ls.lower():
            return True, f"ANR trace file found:\n{ls}"
        return False, ""

    # ---- performance ---------------------------------------------------

    def get_performance_snapshot(self, device):
        result = {"ram": 0.0, "cpu": 0.0}

        def fetch_ram():
            out = self.adb.shell(device, f"dumpsys meminfo {self.pkg}")
            for line in out.splitlines():
                if "TOTAL PSS:" in line or ("TOTAL" in line and "PSS" in line):
                    nums = re.findall(r'\d+', line)
                    if nums:
                        result["ram"] = int(nums[0]) / 1024
                        break

        def fetch_cpu():
            out = self.adb.shell(device, "dumpsys cpuinfo")
            for line in out.splitlines():
                if self.pkg in line:
                    m = re.search(r'(\d+\.?\d*)%', line)
                    if m:
                        result["cpu"] = float(m.group(1))
                        break

        t1 = threading.Thread(target=fetch_ram)
        t2 = threading.Thread(target=fetch_cpu)
        t1.start(); t2.start()
        t1.join(); t2.join()
        return result["ram"], result["cpu"]

    # ---- one activity --------------------------------------------------

    def test_activity(self, device, activity, retry=True):
        short = activity.split(".")[-1]
        pkg = self.pkg
        full_class = normalize_activity_name(pkg, activity)
        component = f"{pkg}/{full_class}"

        self.emit(device, short, "⏳ TESTING", f"Launching {component}")

        # Clear logcat so we capture only this activity's logs
        self.clear_logs(device)
        # FULL component form (pkg/com.pkg.Activity): the short form causes
        # "Error type 3" on apktool-rebuilt APKs. 0x10000000 = FLAG_ACTIVITY_NEW_TASK.
        launch_output = self.adb.shell(device, f"am start -W -n {component} -f 0x10000000")

        if "Error type 3" in launch_output or "does not exist" in launch_output:
            if retry and self.recover_device(device):
                return self.test_activity(device, activity, retry=False)
            self.emit(device, short, "❌ CRASH", f"Component not found: {component}", (
                f"Component tried: {component}\n"
                f"am start output:\n{launch_output}\n\n"
                f"Possible causes:\n"
                f"  1. apktool rebuild changed the binary class entry\n"
                f"  2. Activity in library manifest not merged by apktool\n"
                f"  3. APK installed under different package name\n"))
            return 0.0, 0.0

        if "SecurityException" in launch_output or "Permission Denial" in launch_output:
            self.emit(device, short, "❌ CRASH",
                      f"SecurityException — {component} requires permission",
                      f"Component: {component}\nFull ADB output:\n{launch_output}")
            return 0.0, 0.0

        # Wait for Compose/app to fully render
        time.sleep(3.5)

        steps = [f"Open {short} directly (adb shell am start -n {component})"]
        if not self.get_pid(device):
            if retry and self.recover_device(device):
                return self.test_activity(device, activity, retry=False)
            is_anr, anr_trace = self.detect_anr(device)
            if is_anr:
                self.emit(device, short, "🚨 ANR",
                          f"App Not Responding detected while launching {short}", anr_trace,
                          extra={"steps": steps})
                self.adb.shell(device, f"am force-stop {pkg}")
                self.clear_logs(device)
                return 0.0, 0.0
        # Android often restarts the previous screen after a crash, so a live process proves
        # nothing: the crash log is what counts.
        if self._report_if_broken(device, short, steps, need_process=False):
            return 0.0, 0.0
        if not self.get_pid(device):
            # No crash in the log, yet the app is not running: it closed itself (or Android
            # stopped it). Worth a look, but not proof of a bug.
            self.emit(device, short, "⚠️ WARNING",
                      "The app was not running after this screen was opened, and Android logged no crash. "
                      "The screen may close itself when opened without its usual data - check by hand.",
                      extra={"steps": steps})
            self.adb.shell(device, f"am force-stop {pkg}")
            return 0.0, 0.0

        # Success path — collect performance data over 4 heartbeat ticks
        peak_ram = 0.0
        peak_cpu = 0.0
        for _ in range(3):
            if self._report_if_broken(device, short, steps + ["Leave it open for a few seconds"],
                                      need_process=False):
                return 0.0, 0.0
            ram, cpu = self.get_performance_snapshot(device)
            peak_ram = max(peak_ram, ram)
            peak_cpu = max(peak_cpu, cpu)
            time.sleep(1.0)

        self.emit(device, short, "✅ PROFILED",
                  f"Peak RAM: {peak_ram:.1f} MB | Peak CPU: {peak_cpu:.1f}%")

        self.adb.shell(device, f"am force-stop {pkg}")
        time.sleep(0.3)
        self.clear_logs(device)
        return peak_ram, peak_cpu

    # ---- one device ----------------------------------------------------

    def run_on_device(self, device):
        pkg = self.pkg
        self._phase[device] = "install"
        self.emit(device, "INIT", "INFO", f"Starting test on {self.adb.label(device)}")

        self.adb.run(device, ["uninstall", pkg])
        self.adb.run(device, ["logcat", "-c"])

        self.emit(device, "INSTALL", "⏳ BUSY", "Installing APK...")
        # -g grants all runtime permissions automatically
        install_res = self.adb.run(device, ["install", "-r", "-g", self.apk_path], timeout=300)

        if "Success" not in install_res:
            self.emit(device, "INSTALL", "❌ FAIL", "APK install failed — check ADB output", install_res)
            return 0.0, 0.0

        # Silent install failures can still return "Success" on some ROMs
        pkg_check = self.adb.shell(device, f"pm list packages {pkg}")
        if pkg not in pkg_check:
            self.emit(device, "INSTALL", "❌ FAIL",
                      f"Package {pkg} not found after install — possible signing or package conflict",
                      f"pm list packages output:\n{pkg_check}\n\nInstall output:\n{install_res}")
            return 0.0, 0.0

        self.emit(device, "INSTALL", "✅ PROFILED", f"Installed {pkg} successfully")
        self._sys_pid[device] = self.system_pid(device)
        try:
            self.references[device] = self.device_specs(device)
        except Exception as e:
            log(f"  (could not read the phone's specs: {e})")

        try:
            # 0) optional: let the tester sign in by hand before the automatic part
            if self.manual_setup_seconds:
                self._phase[device] = "setup"
                self.launch_app(device)
                self.emit(device, "MANUAL SETUP", "⏳ BUSY",
                          f"Sign in / set up the app on the phone now — automatic testing starts in "
                          f"{self.manual_setup_seconds} s")
                time.sleep(self.manual_setup_seconds)

            # 1) what a tester checks first: does it start, rotate and come back from background
            try:
                self.lifecycle_checks(device)
            except Exception as e:
                self.emit(device, "LIFECYCLE", "❌ ERROR", f"Check aborted: {type(e).__name__}", str(e))

            # 2) walk through the app like a tester would
            if self.explore_steps and not self._stop():
                self._phase[device] = "explore"
                try:
                    self.explore(device)
                except Exception as e:
                    self.emit(device, "EXPLORE", "❌ ERROR", f"Exploration aborted: {type(e).__name__}", str(e))

            # 3) launch every activity directly (the original scan)
            if self.activity_scan and not self._stop():
                self._phase[device] = "activity"
                self.adb.shell(device, f"am force-stop {pkg}")
                launchable = [a for a in self.activities if is_launchable(a)]
                skipped = [a for a in self.activities if not is_launchable(a)]
                if skipped:
                    self.emit(device, "FILTER", "⏭️ SKIPPED",
                              f"Skipped {len(skipped)} 3rd-party / internal activities: "
                              + ", ".join(a.split(".")[-1] for a in skipped[:10]))
                self.emit(device, "SCAN", "INFO", f"Launching {len(launchable)} activities directly...")
                for act in launchable:
                    if self._stop():
                        break
                    try:
                        r, c = self.test_activity(device, act)
                        self._bump(device, r, c)
                    except Exception as e:
                        self.emit(device, act.split(".")[-1], "❌ ERROR",
                                  f"Unexpected error: {type(e).__name__}", str(e))
        finally:
            self._phase[device] = None
            if not self.keep_app:
                self.adb.run(device, ["uninstall", pkg])
        peak = self._peaks.get(device, [0.0, 0.0])
        return peak[0], peak[1]

    # ---- what the forecast needs to know about the tested phone -------------

    def device_specs(self, device):
        """The tested phone's hardware, so the forecast can scale what was measured here to other phones."""
        info = self.adb.describe(device)
        # One KEY=value line each, so a value the phone does not give (e.g. a hidden CPU clock) shifts nothing
        out = self.adb.shell(device, (
            'echo "ABIS=$(getprop ro.product.cpu.abilist)"; echo "QEMU=$(getprop ro.kernel.qemu)"; '
            'echo "HW=$(getprop ro.hardware)"; echo "SOC=$(getprop ro.soc.model)"; '
            'echo "MEM=$(grep MemTotal /proc/meminfo)"; '
            'echo "CORES=$(ls -d /sys/devices/system/cpu/cpu[0-9]* 2>/dev/null | wc -l)"; '
            'echo "FREQ=$(cat /sys/devices/system/cpu/cpu*/cpufreq/cpuinfo_max_freq 2>/dev/null | sort -n | tail -1)"; '
            'echo "SIZE=$(wm size | tail -1)"'), timeout=20)
        kv = dict(l.strip().split("=", 1) for l in out.splitlines() if "=" in l)
        mem = re.search(r"(\d+)", kv.get("MEM", ""))
        cores = re.search(r"^(\d+)$", kv.get("CORES", "").strip())
        freq = re.search(r"^(\d+)$", kv.get("FREQ", "").strip())
        size = re.search(r"(\d+)x(\d+)", kv.get("SIZE", ""))
        hw = kv.get("HW", "").lower()
        return {
            "brand": info.get("brand", ""), "model": info.get("model", ""),
            "sdk": int(info["sdk"]) if str(info.get("sdk", "")).isdigit() else None,
            "abis": [a for a in kv.get("ABIS", "").split(",") if a],
            "emulator": kv.get("QEMU") == "1" or hw in ("ranchu", "goldfish")
                        or "sdk_gphone" in info.get("model", "").lower(),
            "soc": kv.get("SOC", ""),
            "ram_mb": round(int(mem.group(1)) / 1024) if mem else None,
            "cores": int(cores.group(1)) if cores else None,
            "cpu_mhz": round(int(freq.group(1)) / 1000) if freq else None,
            "width": int(size.group(1)) if size else None, "height": int(size.group(2)) if size else None,
            "cold_start_ms": None, "peak_ram_mb": 0.0, "peak_cpu_pct": 0.0, "crashes": 0, "anrs": 0,
        }

    def reference_list(self):
        """Specs + measurements of every tested phone, sent to the server with the results."""
        out = []
        for device, ref in self.references.items():
            peak = self._peaks.get(device, [0.0, 0.0])
            out.append(dict(ref, peak_ram_mb=round(peak[0], 1), peak_cpu_pct=round(peak[1], 1)))
        return out

    # ---- screen helpers --------------------------------------------------

    def _bump(self, device, ram, cpu):
        peak = self._peaks.setdefault(device, [0.0, 0.0])
        peak[0] = max(peak[0], ram)
        peak[1] = max(peak[1], cpu)

    def capture(self, device):
        """Screenshot -> uploaded to the server -> file name for the event (or None)."""
        if not self._upload or self._shots.get(device, 0) >= MAX_SHOTS_PER_DEVICE:
            return None
        png = self.adb.screencap(device)
        if not png:
            return None
        try:
            name = self._upload(png)
        except Exception as e:
            log(f"  (screenshot upload failed: {e})")
            return None
        if name:
            self._shots[device] = self._shots.get(device, 0) + 1
        return name

    def type_text(self, device, field, value):
        """Types into one text box and puts the keyboard away again."""
        self.adb.shell(device, f"input tap {field['x']} {field['y']}")
        time.sleep(1.5)                             # the keyboard needs a moment to come up
        safe = re.sub(r"[^A-Za-z0-9@.:/_ -]", "", value).replace(" ", "%s")
        self.adb.shell(device, f"input text '{safe}'", timeout=30)
        time.sleep(0.6)
        if "mInputShown=true" in self.adb.shell(device, "dumpsys input_method | grep mInputShown", timeout=15):
            self.adb.shell(device, "input keyevent KEYCODE_BACK")       # only closes the keyboard
            time.sleep(0.6)

    @staticmethod
    def _next_hop(edges, screens, start):
        """Button to tap on screen `start` to get (eventually) to a screen with untried buttons."""
        seen, queue = {start}, [(start, None)]
        while queue:
            fp, first = queue.pop(0)
            for key, dest in edges.get(fp, {}).items():
                if dest in seen:
                    continue
                seen.add(dest)
                hop = first or key
                if dest in screens and screens[dest]["todo"]:
                    return hop
                queue.append((dest, hop))
        return None

    def system_pid(self, device):
        return self.adb.shell(device, "pidof system_server", timeout=15).strip().split(" ")[0]

    def recover_device(self, device):
        """
        Phones (emulators especially) sometimes restart their system in the middle of a test.
        That is not an app crash. Waits for the phone, puts the app back if it was lost and
        returns True so the caller can repeat the step. False when nothing happened.
        """
        before = self._sys_pid.get(device)
        now = self.system_pid(device)
        installed = self.pkg in self.adb.shell(device, f"pm list packages {self.pkg}", timeout=20)
        if now and now == before and installed:
            return False
        phase = self._phase.get(device)
        self._phase[device] = "device"
        deadline = time.time() + 180
        while time.time() < deadline and not self._stop():
            now = self.system_pid(device)
            if now and self.adb.shell(device, "getprop sys.boot_completed", timeout=15).strip() == "1" \
                    and "package:" in self.adb.shell(device, "pm path android", timeout=20):
                break
            time.sleep(5.0)
        time.sleep(8.0)                             # let the launcher settle
        self._sys_pid[device] = self.system_pid(device)
        note = "The phone restarted its system during the test (this is not an app crash)."
        if self.pkg not in self.adb.shell(device, f"pm list packages {self.pkg}", timeout=20):
            res = self.adb.run(device, ["install", "-r", "-g", self.apk_path], timeout=300)
            note += (" The app was gone afterwards and was installed again."
                     if "Success" in res else " The app was gone afterwards and could not be reinstalled.")
        self.emit(device, "DEVICE", "⚠️ WARNING", note + " Testing continued; app data was reset.")
        self._phase[device] = phase
        self.clear_logs(device)
        return True

    def observe(self, device):
        out = self.adb.shell(device, f"rm -f {UI_DUMP}; uiautomator dump {UI_DUMP} >/dev/null 2>&1; "
                                     f"cat {UI_DUMP} 2>/dev/null", timeout=30)
        return parse_ui(out)

    def foreground_component(self, device):
        """Full class name of the screen in front, e.g. com.example.app.MainActivity."""
        out = self.adb.shell(device, "dumpsys activity activities | grep -E "
                                     "'topResumedActivity|mResumedActivity' | head -1", timeout=15)
        m = re.search(r"u\d+ ([\w.]+)/([\w.$]+)", out)
        if not m:
            return ""
        return m.group(1) + m.group(2) if m.group(2).startswith(".") else m.group(2)

    def foreground_activity(self, device):
        return self.foreground_component(device).rsplit(".", 1)[-1]

    def clear_logs(self, device):
        self.adb.run(device, ["logcat", "-b", "main,system,crash", "-c"])

    def launcher_component(self, device):
        if device not in self._launcher:
            out = self.adb.shell(device, "cmd package resolve-activity --brief -c "
                                         f"android.intent.category.LAUNCHER {self.pkg}")
            last = out.strip().splitlines()[-1].strip() if out.strip() else ""
            self._launcher[device] = last if "/" in last and " " not in last else None
        return self._launcher[device]

    def launch_app(self, device, wait=False):
        """Starts (or brings back) the app exactly as tapping its icon would."""
        comp = self.launcher_component(device)
        if comp:
            return self.adb.shell(device, f"am start {'-W ' if wait else ''}-a android.intent.action.MAIN "
                                          f"-c android.intent.category.LAUNCHER -n {comp}", timeout=60)
        return self.adb.shell(device, f"monkey -p {self.pkg} -c android.intent.category.LAUNCHER 1", timeout=60)

    def health_problem(self, device, ui=None, need_process=False):
        """None while the app is fine, else (status, message, trace)."""
        if ui and ui["package"] != self.pkg:
            shown = " | ".join(ui["texts"]).lower()
            if "isn't responding" in shown or "is not responding" in shown:
                _, trace = self.detect_anr(device)
                return "🚨 ANR", "App Not Responding dialog shown", trace or shown
        crash_buf = self.adb.run(device, ["logcat", "-b", "crash", "-d", "-v", "threadtime"], timeout=15)
        crashed = self.pkg in crash_buf and ("FATAL EXCEPTION" in crash_buf or "Fatal signal" in crash_buf)
        if crashed or (need_process and not self.get_pid(device)):
            msg, loc, trace = self.parse_crash_logs(device)
            if crashed and "FATAL EXCEPTION" not in trace:
                trace = crash_buf[-6000:]
            return "❌ CRASH", f"{msg}  |  Source: {loc}", trace
        return None

    def _report_if_broken(self, device, activity, steps, ui=None, need_process=True, shot=None):
        problem = self.health_problem(device, ui, need_process)
        if not problem:
            return False
        status, msg, trace = problem
        self.emit(device, activity, status, f"{msg}  —  after: {' > '.join(steps[-4:])}",
                  steps_text(steps, trace), extra={"steps": steps[-40:], "screenshot": shot})
        self.adb.shell(device, f"am force-stop {self.pkg}")
        self.clear_logs(device)
        return True

    def _dismiss_system_dialog(self, device, ui):
        """Closes an 'app keeps stopping' style dialog if one is on screen."""
        for el in ui["elements"]:
            if re.search(r"close app|^ok$|^close$", el["label"], re.I):
                self.adb.shell(device, f"input tap {el['x']} {el['y']}")
                return True
        return False

    # ---- lifecycle checks ------------------------------------------------

    def lifecycle_checks(self, device):
        pkg = self.pkg
        base = ["Launch the app (cold start)"]

        # Cold start
        self._phase[device] = "cold_start"
        self.adb.shell(device, f"am force-stop {pkg}")
        self.clear_logs(device)
        out = self.launch_app(device, wait=True)
        time.sleep(3.0)
        if self._report_if_broken(device, "COLD START", base):
            return
        m = re.search(r"TotalTime:\s*(\d+)", out)
        ms = int(m.group(1)) if m else None
        if ms and device in self.references:
            self.references[device]["cold_start_ms"] = ms
        shot = self.capture(device)
        if ms is None:
            status, note = "✅ OK", "App launched"
        elif ms > SLOW_COLD_START_MS:
            status, note = "⚠️ WARNING", f"Slow cold start: {ms} ms (over {SLOW_COLD_START_MS} ms)"
        else:
            status, note = "✅ OK", f"Cold start in {ms} ms"
        self.emit(device, "COLD START", status, note,
                  extra={"screenshot": shot, "metrics": {"cold_start_ms": ms} if ms else None})
        self._bump(device, *self.get_performance_snapshot(device))

        # Rotation (the phone's own rotation settings are restored afterwards)
        self._phase[device] = "rotation"
        old_auto = self.adb.shell(device, "settings get system accelerometer_rotation").strip()
        old_rot = self.adb.shell(device, "settings get system user_rotation").strip()
        broken = False
        land_shot = None
        try:
            self.adb.shell(device, "settings put system accelerometer_rotation 0; "
                                   "settings put system user_rotation 1")
            time.sleep(2.5)
            broken = self._report_if_broken(device, "ROTATION", base + ["Rotate the phone to landscape"])
            if not broken:
                land_shot = self.capture(device)
                self.adb.shell(device, "settings put system user_rotation 0")
                time.sleep(2.0)
                broken = self._report_if_broken(device, "ROTATION", base + [
                    "Rotate the phone to landscape", "Rotate back to portrait"])
        finally:
            self.adb.shell(device, f"settings put system user_rotation {old_rot if old_rot.isdigit() else 0}; "
                                   f"settings put system accelerometer_rotation "
                                   f"{old_auto if old_auto.isdigit() else 1}")
        if broken:
            self.launch_app(device)
            time.sleep(2.5)
        else:
            self.emit(device, "ROTATION", "✅ OK", "Survived landscape and back to portrait",
                      extra={"screenshot": land_shot})

        # Background / resume
        self._phase[device] = "resume"
        self.adb.shell(device, "input keyevent KEYCODE_HOME")
        time.sleep(2.0)
        self.launch_app(device)
        time.sleep(2.5)
        if not self._report_if_broken(device, "BACKGROUND / RESUME", base + [
                "Press Home", "Open the app again from the launcher"]):
            self.emit(device, "BACKGROUND / RESUME", "✅ OK", "Came back from the background correctly")

    # ---- exploration -----------------------------------------------------

    def explore(self, device):
        """
        Taps through the app the way a manual tester would: every button on every
        screen it can reach, a screenshot of each new screen, and for any crash the
        exact steps that caused it.
        """
        pkg = self.pkg
        max_taps = self.explore_steps
        budget = max_taps * 14 + 120             # slow phones still get their full number of taps
        started = time.time()
        screens = {}            # fingerprint -> {"name", "todo", "shot", "scrolled"}
        path = ["Launch the app"]
        taps = crashes = idle = relaunches = outside = ads = ad_tries = 0
        never_tapped = set()
        tapped = {}             # (activity, button) -> times tapped, so toggles cannot trap us
        leavers = set()         # (activity, kind of button) that opened another app: not again
        last_tap = None
        typed = {}              # (activity, text box) -> times filled in
        login_seen = False
        edges = {}              # screen -> {button: screen it led to}, to walk back to unfinished screens
        prev = None             # (screen, button) of the last tap
        nav = useless_backs = 0
        back_from = None
        taps_at_relaunch = -1
        shapes = set()          # screen layouts seen so far
        dull = {}               # (activity, kind of button) -> taps that only led to a known layout

        self.emit(device, "EXPLORE", "INFO",
                  f"Exploring the app automatically (up to {max_taps} taps)...")
        self.adb.shell(device, f"am force-stop {pkg}")
        self.clear_logs(device)
        self.launch_app(device)
        time.sleep(3.0)
        last_shot = None
        where = "App start"

        while taps < max_taps and time.time() - started < budget \
                and idle < 8 and crashes < 6 and relaunches < 8 and not self._stop():
            ui = self.observe(device)
            if self._report_if_broken(device, where, path, ui, need_process=False, shot=last_shot):
                crashes += 1
                if ui and ui["package"] != pkg:
                    self._dismiss_system_dialog(device, ui)
                self.launch_app(device)
                time.sleep(3.0)
                after = self.observe(device)
                if after and after["package"] != pkg and self._dismiss_system_dialog(device, after):
                    self.launch_app(device)
                    time.sleep(2.0)
                path = ["Launch the app"]
                for s in screens.values():
                    s["waits"] = 0
                continue
            if ui is None:
                idle += 1
                if self.recover_device(device):
                    self.launch_app(device)
                    path = ["Launch the app"]
                    time.sleep(3.0)
                time.sleep(1.0)
                continue

            if ui["package"] != pkg:
                # A tap took us out of the app (browser, share sheet, system dialog, home screen)
                outside += 1
                idle += 1
                if all(not s["todo"] for s in screens.values()) and screens:
                    break
                if outside == 1:
                    if last_tap:
                        leavers.add(last_tap)
                        last_tap = None
                    if not self._dismiss_system_dialog(device, ui):
                        self.adb.shell(device, "input keyevent KEYCODE_BACK")
                        path.append(f"(left the app for {ui['package']} — pressed Back)")
                    time.sleep(1.2)
                else:
                    self.launch_app(device)
                    relaunches += 1
                    path = ["Launch the app"]
                    for s in screens.values():
                        s["waits"] = 0
                    time.sleep(2.5)
                continue
            outside = 0

            component = self.foreground_component(device)
            activity = component.rsplit(".", 1)[-1] or "Screen"
            if AD_SCREEN.search(component):
                # A full-screen ad: not the app's own screen. Close it and carry on.
                ad_tries += 1
                if ad_tries == 1:
                    ads += 1
                    path.append("(a full-screen ad appeared - closed it)")
                if ad_tries > 8:
                    self.adb.shell(device, f"am force-stop {pkg}")
                    self.launch_app(device)
                    relaunches += 1
                    ad_tries = 0
                    path = ["Launch the app"]
                    for s in screens.values():
                        s["waits"] = 0
                    time.sleep(3.0)
                    continue
                close = next((e for e in ui["elements"] if AD_CLOSE.search(e["label"])), None)
                if close:
                    self.adb.shell(device, f"input tap {close['x']} {close['y']}")
                else:
                    self.adb.shell(device, "input keyevent KEYCODE_BACK")
                time.sleep(2.5)                     # many ads only allow closing after a countdown
                continue
            ad_tries = 0
            fingerprint = f"{activity}|{ui['structure']}"
            if prev and prev[0] != fingerprint:
                edges.setdefault(prev[0], {})[prev[1]] = fingerprint
            if prev and prev[2] and ui["shape"] in shapes:
                dull[prev[2]] = dull.get(prev[2], 0) + 1    # e.g. one more calendar day: nothing new
            shapes.add(ui["shape"])
            prev = None
            useless_backs = useless_backs + 1 if back_from == fingerprint else 0
            back_from = None
            screen = screens.get(fingerprint)
            if screen is None:
                shot = self.capture(device)
                screen = screens[fingerprint] = {"name": activity,
                                                 "todo": sorted(ui["elements"], key=tap_order),
                                                 "shot": shot, "scrolled": False, "route": list(path),
                                                 "waits": 0}
                never_tapped.update(ui["skipped"])
                note = f"Screen {len(screens)} — reached by: {path[-1]} — {len(ui['elements'])} tappable item(s)"
                if ui["skipped"]:
                    note += f" (not tapped on purpose: {', '.join(ui['skipped'][:4])})"
                self._phase[device] = "screen"
                self.emit(device, activity, "✅ SCREEN OK", note,
                          extra={"screenshot": shot, "steps": path[-40:]})
                self._phase[device] = "explore"
                idle = 0
            last_shot = screen["shot"]
            where = screen["name"]
            # Report problems with the shortest route we know to this screen, not our wanderings
            path = list(screen["route"])

            # Text boxes first: a form usually keeps its button disabled until they are filled
            if ui["has_password"]:
                if not login_seen:
                    login_seen = True
                    self.emit(device, activity, "INFO",
                              "Sign-in screen found (it has a password box) - nothing was typed into it. "
                              "Tick 'App needs sign-in' when starting the run to test what is behind it.")
            else:
                wrote = False
                for f in ui["fields"]:
                    done = typed.get((activity, f["id"]), 0)
                    value = test_value(f["hint"])
                    # refill a box that is empty again (e.g. after a restart), but never endlessly
                    if value is None or done >= (3 if f["sure"] else 1) or (f["sure"] and not f["empty"]):
                        continue
                    typed[(activity, f["id"])] = done + 1
                    self.type_text(device, f, value)
                    path.append(f"Type \"{value}\" into \"{f['label']}\" on {screen['name']}")
                    wrote = True
                if wrote:
                    screen["route"] = list(path)
                    idle = 0
                    continue

            # next thing on this screen that has not been tried yet (and is still visible)
            target = None
            later = []
            while screen["todo"]:
                cand = screen["todo"].pop(0)
                if tapped.get((activity, cand["key"]), 0) >= 6 or (activity, cand["kind"]) in leavers \
                        or dull.get((activity, cand["family"]), 0) >= 2:
                    continue
                if cand["key"] in ui["by_key"]:
                    target = ui["by_key"][cand["key"]]
                    break
                # Not on screen right now (a dialog or the keyboard covers it, the list moved, it is
                # still loading): keep it for a later visit instead of giving it up for good.
                cand["missed"] = cand.get("missed", 0) + 1
                if cand["missed"] < 3:
                    later.append(cand)
            screen["todo"].extend(later)
            if target is None:
                if not ui["elements"] and not ui["skipped"] and screen["waits"] < 8:
                    # Splash / loading screen: nothing to tap yet, let it move on by itself
                    screen["waits"] += 1
                    time.sleep(3.0)
                    continue
                # Nothing new here: walk to a screen that still has untried buttons
                hop = self._next_hop(edges, screens, fingerprint)
                if hop and hop in ui["by_key"] and nav < max_taps * 2:
                    el = ui["by_key"][hop]
                    self.adb.shell(device, f"input tap {el['x']} {el['y']}")
                    nav += 1
                    prev = (fingerprint, hop, None)
                    path.append(f"Tap \"{el['label']}\" on {screen['name']}")
                    time.sleep(1.4)
                    continue
                if ui["scrollable"] and not screen["scrolled"]:
                    screen["scrolled"] = True
                    w, h = ui["width"] or 1080, ui["height"] or 1920
                    self.adb.shell(device, f"input swipe {w // 2} {int(h * 0.72)} {w // 2} {int(h * 0.30)} 350")
                    path.append("Scroll down")
                    time.sleep(1.2)
                    continue
                if all(not s["todo"] for s in screens.values()) and len(path) <= 1:
                    break
                if useless_backs >= 2:
                    # Back does nothing on this screen. Start the app again if anything is left to try.
                    if relaunches >= 8 or all(not s["todo"] for s in screens.values()) \
                            or taps == taps_at_relaunch:        # the last restart found nothing new
                        break
                    taps_at_relaunch = taps
                    self.adb.shell(device, f"am force-stop {pkg}")
                    self.launch_app(device)
                    relaunches += 1
                    useless_backs = 0
                    path = ["Launch the app"]
                    for s in screens.values():
                        s["waits"] = 0
                    time.sleep(3.0)
                    continue
                self.adb.shell(device, "input keyevent KEYCODE_BACK")
                back_from = fingerprint
                path.append("Press Back")
                idle += 1
                time.sleep(1.2)
                continue

            self.adb.shell(device, f"input tap {target['x']} {target['y']}")
            taps += 1
            idle = 0
            tapped[(activity, target["key"])] = tapped.get((activity, target["key"]), 0) + 1
            last_tap = (activity, target["kind"])
            prev = (fingerprint, target["key"], (activity, target["family"]))
            path.append(f"Tap \"{target['label']}\" on {screen['name']}")
            time.sleep(1.4)
            if taps % 8 == 0:
                self._bump(device, *self.get_performance_snapshot(device))

        self._bump(device, *self.get_performance_snapshot(device))
        seconds = int(time.time() - started)
        note = (f"Explored {len(screens)} screen(s) with {taps} tap(s) in {seconds} s — "
                f"{crashes} crash/ANR found")
        if ads:
            note += f". {ads} full-screen ad(s) appeared and were closed"
        if never_tapped:
            note += f". Not tapped on purpose: {', '.join(sorted(never_tapped)[:8])}"
        left = sum(len(s["todo"]) for s in screens.values())
        unfinished = sum(1 for s in screens.values() if s["todo"])
        if left:
            why = ("the tap limit was reached" if taps >= max_taps else
                   "the time limit was reached" if time.time() - started >= budget else
                   "the app kept crashing" if crashes >= 6 else
                   "the explorer could not get back to them")
            note += (f". Stopped with {left} button(s) on {unfinished} screen(s) not tried yet: {why}"
                     + (" - choose Deep to explore further" if taps >= max_taps else ""))
        else:
            note += ". Every reachable button was tried"
        self._phase[device] = "explore_summary"
        self.emit(device, "EXPLORE", "INFO", note,
                  extra={"metrics": {"screens": len(screens), "taps": taps,
                                     "crashes": crashes, "seconds": seconds}})
        self._phase[device] = "explore"

    # ---- all devices ---------------------------------------------------

    def run(self, devices):
        """Devices run in parallel; activities are sequential within each device.
        Returns the peak (ram_mb, cpu_pct) seen across all devices."""
        self.emit("ALL", "LIVE", "START",
                  f"Found {len(devices)} device(s): {', '.join(self.adb.label(d) for d in devices)}",
                  type_="SYSTEM")
        peak_ram = 0.0
        peak_cpu = 0.0
        with ThreadPoolExecutor(max_workers=max(1, len(devices))) as pool:
            futures = {pool.submit(self.run_on_device, d): d for d in devices}
            for f in as_completed(futures):
                try:
                    r, c = f.result()
                    peak_ram = max(peak_ram, r)
                    peak_cpu = max(peak_cpu, c)
                except Exception as e:
                    log(f"[ERROR] Device thread crashed ({futures[f]}): {e}")
        return peak_ram, peak_cpu


# ============================================================
# SERVER API
# ============================================================

class AuthError(Exception):
    pass


class ServerError(Exception):
    pass


class RunGone(ServerError):
    """The server no longer has this run (it was restarted, or gave up waiting)."""


class Server:
    def __init__(self, base_url, token=None, agent_id=""):
        self.base = base_url.rstrip("/")
        self.token = token
        self.agent_id = agent_id

    def _open(self, method, path, body=None, timeout=15):
        headers = {"X-Agent-Id": self.agent_id, "User-Agent": f"qa-agent/{AGENT_VERSION}"}
        if self.token:
            headers["X-Auth-Token"] = self.token
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            return urllib.request.urlopen(req, timeout=timeout)
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                detail = json.loads(e.read().decode("utf-8", "replace")).get("error", "")
            except Exception:
                pass
            if e.code == 401:
                raise AuthError(detail or "Not authorized")
            if e.code == 404:
                raise RunGone(f"HTTP 404 {detail}".strip())
            raise ServerError(f"HTTP {e.code} {detail}".strip())

    def json(self, method, path, body=None, timeout=15):
        with self._open(method, path, body, timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def login(self, username, password):
        data = self.json("POST", "/auth/login", {"username": username, "password": password, "agent": True})
        self.token = data["token"]
        return data

    def poll(self, payload):
        return self.json("POST", "/agent/poll", payload)

    def download_apk(self, run_id, dest):
        with self._open("GET", f"/agent/apk/{run_id}", timeout=300) as resp, open(dest, "wb") as out:
            shutil.copyfileobj(resp, out)

    def upload_screenshot(self, run_id, png_bytes):
        """Stores a screenshot on the server; returns the file name to reference in an event."""
        headers = {"X-Agent-Id": self.agent_id, "X-Auth-Token": self.token or "",
                   "Content-Type": "image/png", "User-Agent": f"qa-agent/{AGENT_VERSION}"}
        req = urllib.request.Request(f"{self.base}/agent/screenshot/{run_id}", data=png_bytes,
                                     headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.loads(resp.read().decode("utf-8")).get("file")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise RunGone("HTTP 404")
            raise

    def upload_live(self, run_id, serial, label, png_bytes):
        """Latest picture of a phone's screen, for the dashboard's live view."""
        q = urllib.parse.urlencode({"device": serial, "label": label})
        headers = {"X-Agent-Id": self.agent_id, "X-Auth-Token": self.token or "",
                   "Content-Type": "image/png", "User-Agent": f"qa-agent/{AGENT_VERSION}"}
        req = urllib.request.Request(f"{self.base}/agent/live/{run_id}?{q}", data=png_bytes,
                                     headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                resp.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise RunGone("HTTP 404")
            raise

    def send_events(self, run_id, events):
        last = None
        for attempt in range(3):
            try:
                return self.json("POST", "/agent/event", {"run_id": run_id, "events": events})
            except (AuthError, RunGone):
                raise
            except Exception as e:
                last = e
                time.sleep(1 + attempt)
        raise last

    def complete(self, run_id, peak_ram, peak_cpu, devices_tested, error=None, references=None):
        body = {"run_id": run_id, "peak_ram": peak_ram, "peak_cpu": peak_cpu,
                "devices_tested": devices_tested, "error": error, "references": references or []}
        last = None
        for attempt in range(5):
            try:
                return self.json("POST", "/agent/complete", body)
            except (AuthError, RunGone):
                raise
            except Exception as e:
                last = e
                time.sleep(2 + attempt * 2)
        raise last


# ============================================================
# AGENT LOOP
# ============================================================

class Agent:
    def __init__(self, server, adb, only_serials=None, keep_app=False, live=True, hostname=None):
        self.server = server
        self.live = live
        self.hostname = hostname or socket.gethostname()
        self.adb = adb
        self.only = set(only_serials or [])
        self.keep_app = keep_app
        self.busy_run = None
        self.jobs = queue.Queue()
        self.stop = threading.Event()
        self.fatal = None
        self._online = None
        self._last_device_line = None

    def snapshot_devices(self):
        devices = []
        for serial, state in self.adb.devices():
            if self.only and serial not in self.only:
                continue
            if state == "device":
                info = dict(self.adb.describe(serial))
            else:
                info = {"serial": serial, "brand": "", "model": "", "android": "", "sdk": "", "abi": ""}
            info["state"] = state
            devices.append(info)
        return devices

    def _announce_devices(self, devices):
        parts = []
        for d in devices:
            name = " ".join(p for p in (d["brand"], d["model"]) if p) or d["serial"]
            if d["state"] == "device":
                parts.append(f"{name} [{d['serial']}] Android {d['android']}")
            elif d["state"] == "unauthorized":
                parts.append(f"{d['serial']} UNAUTHORIZED - unlock the phone and tap 'Allow USB debugging'")
            else:
                parts.append(f"{d['serial']} {d['state']}")
        line = "; ".join(parts) if parts else \
            "none - plug in a phone with USB debugging enabled (Settings > Developer options)"
        if line != self._last_device_line:
            self._last_device_line = line
            log(f"Devices: {line}")

    def heartbeat_loop(self):
        while not self.stop.is_set():
            try:
                devices = self.snapshot_devices()
                self._announce_devices(devices)
                resp = self.server.poll({
                    "agent_id": self.server.agent_id, "hostname": self.hostname,
                    "platform": f"{platform.system()} {platform.release()}",
                    "version": AGENT_VERSION, "devices": devices, "busy": self.busy_run,
                })
                if self._online is not True:
                    self._online = True
                    log(f"Connected to {self.server.base} as {resp.get('username', '?')}. "
                        f"Waiting for a run - upload an APK in the dashboard.")
                job = resp.get("job")
                if job and self.busy_run is None:
                    self.busy_run = job["run_id"]
                    self.jobs.put(job)
            except AuthError as e:
                self.fatal = f"Server rejected this agent's login ({e}). " \
                             f"Download a fresh agent from the dashboard or run with --login."
                self.stop.set()
                return
            except Exception as e:
                if self._online is not False:
                    self._online = False
                    log(f"Cannot reach server {self.server.base} ({e}). Retrying...")
            self.stop.wait(POLL_SECONDS)

    def _stream_screen(self, run_id, serial, done):
        """Sends the phone's screen to the dashboard about once a second while a run is going."""
        label = self.adb.label(serial)
        failures = 0
        while not done.is_set():
            started = time.time()
            png = self.adb.screencap(serial)
            if png:
                try:
                    self.server.upload_live(run_id, serial, label, png)
                    failures = 0
                except RunGone:
                    return
                except Exception:
                    failures += 1
                    if failures >= 20:                  # server does not take live pictures: stop trying
                        return
            done.wait(max(0.3, 1.0 - (time.time() - started)))

    def execute(self, job):
        run_id = job["run_id"]
        pkg = job["pkg"]
        activities = job.get("activities", [])
        log(f"=== Run {run_id}: {job.get('apk_name', 'apk')} ({pkg}, {len(activities)} activities) ===")

        gone = {"yes": False}

        def emit(event):
            if gone["yes"]:
                return
            try:
                self.server.send_events(run_id, [event])
            except RunGone:
                gone["yes"] = True
                raise

        def upload(png):
            if gone["yes"]:
                return None
            try:
                return self.server.upload_screenshot(run_id, png)
            except RunGone:
                gone["yes"] = True
                raise

        serials = [d["serial"] for d in self.snapshot_devices() if d["state"] == "device"]
        if not serials:
            emit({"type": "SYSTEM", "device": "ALL", "activity": "LIVE", "status": "❌ FAIL",
                  "note": f"No authorized device attached to {socket.gethostname()} any more"})
            self.server.complete(run_id, 0.0, 0.0, 0, error="no devices")
            return

        workdir = tempfile.mkdtemp(prefix="qa_agent_")
        apk_path = os.path.join(workdir, f"{run_id}.apk")
        peak_ram = peak_cpu = 0.0
        error = None
        runner = None
        live_done = threading.Event()
        try:
            log("Downloading prepared APK from server...")
            self.server.download_apk(run_id, apk_path)
            if self.live:
                for serial in serials:
                    threading.Thread(target=self._stream_screen, args=(run_id, serial, live_done),
                                     daemon=True).start()
            runner = DeviceRunner(self.adb, apk_path, pkg, activities, emit, keep_app=self.keep_app,
                                  options=job.get("options"), upload_screenshot=upload,
                                  should_stop=lambda: gone["yes"])
            peak_ram, peak_cpu = runner.run(serials)
        except AuthError:
            raise
        except Exception as e:
            error = f"{type(e).__name__}: {e}"
            log(f"Run {run_id} failed: {error}")
            try:
                emit({"type": "SYSTEM", "device": "ALL", "activity": "LIVE", "status": "❌ FAIL",
                      "note": f"Agent error on {socket.gethostname()}: {error}"})
            except Exception:
                pass
        finally:
            live_done.set()
            shutil.rmtree(workdir, ignore_errors=True)

        if gone["yes"]:
            log(f"=== Run {run_id} stopped: the server no longer has it (it was restarted or stopped "
                f"waiting). Start the run again from the dashboard. ===")
            return
        self.server.complete(run_id, peak_ram, peak_cpu, len(serials), error=error,
                             references=runner.reference_list() if runner else [])
        log(f"=== Run {run_id} finished on {len(serials)} device(s): "
            f"peak {peak_ram:.1f} MB RAM / {peak_cpu:.1f}% CPU. Waiting for the next run. ===")

    def run_forever(self):
        threading.Thread(target=self.heartbeat_loop, daemon=True).start()
        while not self.stop.is_set():
            try:
                job = self.jobs.get(timeout=1)
            except queue.Empty:
                continue
            try:
                self.execute(job)
            except AuthError as e:
                self.fatal = f"Server rejected this agent's login ({e})."
                self.stop.set()
            except Exception as e:
                log(f"Run {job.get('run_id')} could not be reported: {e}")
            finally:
                self.busy_run = None
        if self.fatal:
            log(self.fatal)
            return 1
        return 0


# ============================================================
# CONFIG + ENTRY POINT
# ============================================================

def config_paths():
    return [os.path.join(HERE, "agent_config.json"),
            os.path.join(os.path.expanduser("~"), ".qa_agent.json")]


def load_config():
    for path in config_paths():
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                if isinstance(data, dict):
                    return data, path
            except Exception as e:
                log(f"Ignoring unreadable {path}: {e}")
    return {}, None


def save_config(cfg, preferred=None):
    for path in ([preferred] if preferred else []) + config_paths():
        try:
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(cfg, fh, indent=2)
            return path
        except OSError:
            continue
    return None


def main():
    ap = argparse.ArgumentParser(description="QA Agent - tests APKs on phones attached to THIS computer.")
    ap.add_argument("--server", help="QA server address, e.g. http://192.168.1.20:5000")
    ap.add_argument("--token", help="agent token (already inside agent_config.json if you downloaded "
                                    "the agent from the dashboard)")
    ap.add_argument("--login", action="store_true", help="sign in with username/password instead of a token")
    ap.add_argument("--user", help="username for --login")
    ap.add_argument("--adb", help="path to adb if it is not on PATH")
    ap.add_argument("--devices", help="only use these serials (comma separated). Default: every attached phone")
    ap.add_argument("--keep-app", action="store_true", help="leave the tested app installed afterwards")
    ap.add_argument("--yes", action="store_true", help="answer yes to prompts (download adb if missing)")
    ap.add_argument("--virtual", action="store_true",
                    help="start the agent's own virtual phone (downloads Google's emulator once, ~2 GB)")
    ap.add_argument("--no-virtual", action="store_true", help="never start the virtual phone")
    ap.add_argument("--show-phone", action="store_true", help="show the virtual phone in its own window")
    ap.add_argument("--no-live", action="store_true", help="do not stream the phone screen to the dashboard")
    args = ap.parse_args()

    log(f"QA Agent {AGENT_VERSION} on {socket.gethostname()}")
    cfg, cfg_path = load_config()

    # ---- adb ----
    adb_path = find_adb(args.adb or cfg.get("adb"))
    if not adb_path:
        log("adb (Android platform-tools) was not found on this computer.")
        answer = "y" if args.yes else input(
            "Download Google's Android platform-tools (~10 MB) into this folder? [Y/n] ").strip().lower()
        if answer in ("", "y", "yes"):
            try:
                adb_path = install_platform_tools()
            except Exception as e:
                log(f"Download failed: {e}")
        if not adb_path:
            log("Install platform-tools from https://developer.android.com/tools/releases/platform-tools "
                "and re-run, or pass --adb PATH.")
            return 1
    log(f"Using adb: {adb_path}")
    adb = Adb(adb_path)
    adb.raw(["start-server"], timeout=30)

    # ---- server + login ----
    server_url = args.server or cfg.get("server")
    if not server_url:
        server_url = input("QA server address (e.g. http://192.168.1.20:5000): ").strip()
    if not server_url:
        log("No server address given.")
        return 1
    if not re.match(r"^https?://", server_url):
        server_url = "http://" + server_url
    if not cfg.get("agent_id"):
        cfg["agent_id"] = uuid.uuid4().hex[:12]
    cfg["server"] = server_url.rstrip("/")

    token = args.token or (None if args.login else cfg.get("token"))
    server = Server(cfg["server"], token, cfg["agent_id"])
    if not token:
        user = args.user or input("Username / email: ").strip()
        password = getpass.getpass("Password: ")
        try:
            server.login(user, password)
        except Exception as e:
            log(f"Login failed: {e}")
            return 1
    cfg["token"] = server.token
    saved = save_config(cfg, cfg_path)
    if saved:
        log(f"Settings saved to {saved}")

    only = [s.strip() for s in (args.devices or "").split(",") if s.strip()]

    # ---- virtual phone (no Android Studio needed) ----
    phone = None
    if args.no_virtual:
        cfg["virtual_phone"] = False
    want_virtual = args.virtual or cfg.get("virtual_phone") is True
    if not want_virtual and not args.no_virtual and cfg.get("virtual_phone") is None:
        real = [s for s, st in adb.devices() if st == "device"]
        if not real and sys.stdin and sys.stdin.isatty():
            log("No phone is connected to this computer.")
            answer = ask("Use a virtual phone instead (runs on this computer, no Android Studio needed)? [y/N] ")
            want_virtual = answer in ("y", "yes")
            cfg["virtual_phone"] = want_virtual          # remembered; change with --virtual / --no-virtual
    if want_virtual:
        phone = setup_virtual_phone(adb, assume_yes=args.yes, show_window=args.show_phone)
        if phone:
            cfg["virtual_phone"] = True
            if only and VIRTUAL_SERIAL not in only:
                only.append(VIRTUAL_SERIAL)
    save_config(cfg, cfg_path)

    agent = Agent(server, adb, only_serials=only, keep_app=args.keep_app, live=not args.no_live)
    log("Agent is running. Keep this window open. Press Ctrl+C to stop.")
    try:
        return agent.run_forever()
    except KeyboardInterrupt:
        log("Stopped.")
        return 0
    finally:
        if phone:
            phone.stop()


if __name__ == "__main__":
    exit_code = 1
    try:
        exit_code = main() or 0
    except KeyboardInterrupt:
        exit_code = 0
    except Exception as e:
        log(f"Unexpected error: {type(e).__name__}: {e}")
    if FROZEN and exit_code:
        # Double-clicked .exe: keep the window open so the tester can read what went wrong.
        try:
            input("\nPress Enter to close this window...")
        except (EOFError, KeyboardInterrupt):
            pass
    sys.exit(exit_code)

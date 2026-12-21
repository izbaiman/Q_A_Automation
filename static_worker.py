import sys
import json
import pandas as pd
import numpy as np
import requests
import re
import os
import zipfile
# androguard 4 logs every parsed method at DEBUG level, which makes analysing a real app
# take many minutes and fills the console. Switch that off.
try:
    from loguru import logger as _androguard_log
    _androguard_log.disable("androguard")
except Exception:
    pass
from androguard.misc import AnalyzeAPK

# ========== CONFIG & ARGS ==========
if len(sys.argv) < 3:
    print("Usage: static_worker.py <APK_PATH> <RUN_ID> [PEAK_RAM] [PEAK_CPU]")
    sys.exit(1)

APK_PATH = sys.argv[1]
RUN_ID = sys.argv[2]

# If arguments are missing or <= 0, they evaluate to None and will be auto-detected based on the APK's features.
ARG_RAM = float(sys.argv[3]) if (len(sys.argv) > 3 and float(sys.argv[3]) > 0) else None
ARG_CPU = float(sys.argv[4]) if (len(sys.argv) > 4 and float(sys.argv[4]) > 0) else None

# The server passes its own address + a shared key when it starts this worker.
SERVER_URL = os.environ.get("QA_SERVER_URL", "http://127.0.0.1:5000").rstrip("/")
HEADERS = {"X-Internal-Key": os.environ.get("QA_INTERNAL_KEY", "")}
API_URL = f"{SERVER_URL}/event_batch"
CSV_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mobile.csv")


# ============================================================
# -------------------- HELPERS --------------------------------
# ============================================================

def extract_first_number(series: pd.Series) -> pd.Series:
    return pd.to_numeric(
        series.astype(str).str.extract(r'(\d+\.?\d*)', expand=False),
        errors='coerce'
    ).fillna(0.0)


ANDROID_API = {
    (16, 0): 36, (15, 0): 35, (14, 0): 34, (13, 0): 33, (12, 1): 32, (12, 0): 31,
    (11, 0): 30, (10, 0): 29, (9, 0): 28, (8, 1): 27, (8, 0): 26, (7, 1): 25, (7, 0): 24,
    (6, 0): 23, (5, 1): 22, (5, 0): 21, (4, 4): 19, (4, 3): 18, (4, 2): 17, (4, 1): 16, (4, 0): 14,
}
# HarmonyOS 2-4 phones run Android apps (they are built on Android 10 / 12)
HARMONY_API = {2: 29, 3: 31, 4: 31}


def phone_api_level(os_text):
    """
    Android API level a phone can run apps at, or None when the phone cannot install an
    APK at all (iPhone, KaiOS, Firefox OS, Windows, HarmonyOS NEXT...) or its version is unknown.
    "Google Android 8.1 (Oreo)" -> 27, "Android 12L" -> 32, "Huawei HarmonyOS 2.0" -> 29.
    """
    t = str(os_text).lower()
    m = re.search(r"android\s+(\d+)(?:\.(\d+))?(l\b)?", t)
    if m:
        major, minor = int(m.group(1)), int(m.group(2) or 0)
        if m.group(3):
            minor = 1                                   # 12L
        if (major, minor) in ANDROID_API:
            return ANDROID_API[(major, minor)]
        if (major, 0) in ANDROID_API:                   # 7.1.2 -> 7.1 handled above; 9.5 -> 9
            return ANDROID_API[(major, 0)]
        return 36 if major > 16 else (7 if major < 4 else None)     # Android 2.x / 3.x: very old
    m = re.search(r"harmonyos\s+(\d+)", t)
    if m:
        return HARMONY_API.get(int(m.group(1)))
    return None


def safe_sdk_version(val, default):
    """Safely extracts integer SDK versions even if they are returned as Android version code letters."""
    if not val:
        return default
    try:
        val_str = str(val).strip().upper()
        if val_str.isdigit():
            return int(val_str)
        # Map common letter codes
        codes = {'L': 21, 'M': 23, 'N': 24, 'O': 26, 'P': 28, 'Q': 29, 'R': 30, 'S': 31, 'T': 33, 'U': 34, 'V': 35}
        return codes.get(val_str, default)
    except Exception:
        return default


# Chips that cannot run 32-bit apps at all (no 32-bit cores, or the maker removed 32-bit support).
# On these a 32-bit-only app does not even install: a near-certain answer, not a guess.
ONLY_64BIT_CHIP = re.compile(r"tensor\s*g[2-9]|snapdragon\s*8\s*(?:gen\s*[3-9]|elite)|dimensity\s*9[3-9]00|"
                             r"exynos\s*2[4-9]\d\d|xring", re.I)
# Android refuses to install apps whose targetSdk is too old: (phone API from, lowest targetSdk it installs)
INSTALL_FLOOR = [(35, 24), (34, 23)]
# A word after a model name that makes it a different phone, not a variant of the same one
SIBLING_WORD = r"^(pro|plus|max|ultra|lite|mini|fe|neo|xl|prime|power|play|edge|note|fold|flip|go|\+|\d+\b)"
CORE_WORDS = {"single": 1, "dual": 2, "tri": 3, "quad": 4, "hexa": 6, "octa": 8, "deca": 10, "dodeca": 12}


def cpu_cores(cpu_text: pd.Series) -> pd.Series:
    words = cpu_text.str.extract(r"(single|dual|tri|quad|hexa|octa|deca|dodeca)-core", expand=False)
    return words.map(CORE_WORDS).astype(float)


def norm_model(text):
    return re.sub(r"[^a-z0-9]+", " ", str(text).lower()).strip()


def load_references():
    """The phones the app was really tested on (sent by the QA Agent): specs + what was measured."""
    try:
        refs = json.loads(os.environ.get("QA_REFERENCE", "[]") or "[]")
        return [r for r in refs if isinstance(r, dict)]
    except ValueError:
        return []


# ============================================================
# -------------------- APK DEEP ANALYSIS ---------------------
# ============================================================

class APKProfile:
    """
    Extracts every testable property from the APK statically.
    Auto-detects robust parameters for risk thresholds.
    """

    def __init__(self, apk_path):
        self.apk_path = apk_path
        self.apk_size_mb = os.path.getsize(apk_path) / (1024 * 1024)

        # Defaults
        self.min_sdk = 21
        self.target_sdk = 34
        self.is_64bit_only = False
        self.has_32bit = False
        self.app_abis = []          # native code folders in the APK (arm64-v8a, armeabi-v7a, x86...)
        self.framework = "Native"
        self.permissions = []
        self.activity_count = 0
        self.service_count = 0
        self.receiver_count = 0
        self.dex_method_count = 0
        self.native_lib_count = 0
        self.asset_size_mb = 0.0
        self.has_multidex = False
        self.has_webview = False
        self.has_sqlite = False
        self.has_network_calls = False
        self.has_background_svc = False
        self.has_wake_lock = False
        self.has_gps = False
        self.has_camera = False
        self.has_cleartext = False
        self.dangerous_perms = []
        self.custom_views_count = 0

        self._analyze()

    def _analyze(self):
        try:
            a, d, dx = AnalyzeAPK(self.apk_path)

            # ---- AUTO-DETECTED SDK levels from manifest (robust string handling) ----
            self.min_sdk = safe_sdk_version(a.get_min_sdk_version(), 21)
            self.target_sdk = safe_sdk_version(a.get_target_sdk_version(), 34)
            print(f"[APKProfile] Auto-detected minSDK={self.min_sdk}, targetSDK={self.target_sdk}")

            # ---- Permissions ----
            self.permissions = list(a.get_permissions())
            DANGEROUS = {
                "READ_CONTACTS", "WRITE_CONTACTS", "READ_CALL_LOG",
                "PROCESS_OUTGOING_CALLS", "READ_SMS", "RECEIVE_SMS", "SEND_SMS",
                "RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION",
                "ACCESS_COARSE_LOCATION", "READ_EXTERNAL_STORAGE",
                "WRITE_EXTERNAL_STORAGE", "GET_ACCOUNTS", "READ_PHONE_STATE",
                "CALL_PHONE", "USE_BIOMETRIC", "BODY_SENSORS", "ACTIVITY_RECOGNITION",
            }
            self.dangerous_perms = [p.split(".")[-1] for p in self.permissions if p.split(".")[-1] in DANGEROUS]
            self.has_wake_lock = any("WAKE_LOCK" in p for p in self.permissions)
            self.has_gps = any("LOCATION" in p for p in self.permissions)
            self.has_camera = any("CAMERA" in p for p in self.permissions)

            # ---- Component counts ----
            self.activity_count = len(a.get_activities())
            self.service_count = len(a.get_services())
            self.receiver_count = len(a.get_receivers())

            # ---- Cleartext (unencrypted traffic risk) ----
            try:
                manifest_bytes = a.get_android_manifest_axml().get_xml()
                manifest_str = manifest_bytes.decode("utf-8", errors="replace") if isinstance(manifest_bytes,
                                                                                              bytes) else str(
                    manifest_bytes)
                # Allowed when switched on explicitly, or by default for apps targeting Android 8.1 or older
                flag = re.search(r'usesCleartextTraffic="(true|false)"', manifest_str)
                self.has_cleartext = (flag.group(1) == "true") if flag else self.target_sdk < 28
            except Exception:
                self.has_cleartext = self.target_sdk < 28

            # ---- DEX method count ----
            try:
                self.dex_method_count = sum(1 for _ in dx.get_methods())
                self.has_multidex = self.dex_method_count > 65536
            except Exception:
                pass

            # ---- Class usage scan ----
            try:
                classes = [str(c.name) for c in dx.get_classes()]
                self.has_webview = any("WebView" in c for c in classes)
                self.has_sqlite = any("SQLite" in c for c in classes)
                self.has_network_calls = any(kw in c for c in classes for kw in
                                             ("OkHttp", "Retrofit", "Volley", "HttpURLConnection"))
                self.has_background_svc = self.service_count > 0
                self.custom_views_count = sum(1 for c in classes if "View" in c and "android" not in c.lower())
            except Exception:
                pass

        except Exception as e:
            print(f"[APKProfile] Androguard warning: {e}")

        # ---- ZIP-level analysis ----
        try:
            with zipfile.ZipFile(self.apk_path, 'r') as z:
                files = z.namelist()
                libs = [f for f in files if f.startswith("lib/")]
                self.app_abis = sorted({f.split("/")[1] for f in libs if f.endswith(".so") and f.count("/") >= 2})
                has_64 = any("arm64-v8a" in f for f in libs)
                has_32 = any("armeabi-v7a" in f for f in libs)
                self.is_64bit_only = has_64 and not has_32
                self.has_32bit = has_32
                self.native_lib_count = len([f for f in libs if f.endswith(".so")])

                so_names = " ".join(files).lower()
                if "libunity" in so_names:
                    self.framework = "Unity Gaming"
                elif "libflutter" in so_names:
                    self.framework = "Flutter"
                elif "libreactnative" in so_names:
                    self.framework = "React Native"
                elif "libxamarin" in so_names:
                    self.framework = "Xamarin"
                elif "libcordova" in so_names:
                    self.framework = "Cordova"

                self.asset_size_mb = sum(
                    z.getinfo(f).file_size for f in files if f.startswith("assets/")
                ) / (1024 * 1024)

                if not self.has_multidex:
                    self.has_multidex = any(re.match(r"classes\d+\.dex", f) for f in files)

        except Exception as e:
            print(f"[APKProfile] ZIP warning: {e}")

    def estimate_hardware_requirements(self):
        """Auto-estimates reasonable CPU/RAM boundaries if they are not explicitly provided via arguments."""
        base_ram = {
            "Unity Gaming": 450, "Flutter": 300, "React Native": 300,
            "Xamarin": 250, "Cordova": 350, "Native": 200
        }.get(self.framework, 150)

        ram_peak = base_ram + (self.asset_size_mb * 0.5) + (self.dex_method_count / 1000)
        if self.has_webview: ram_peak += 50
        if self.has_multidex: ram_peak += 50

        cpu_pct = 20 + (self.dex_method_count / 2500)
        if self.framework == "Unity Gaming":
            cpu_pct += 25
        elif self.framework != "Native":
            cpu_pct += 15

        return float(ram_peak), min(float(cpu_pct), 95.0)

    def summary(self):
        return (
            f"minSDK={self.min_sdk} | targetSDK={self.target_sdk} | "
            f"framework={self.framework} | methods={self.dex_method_count} | "
            f"multidex={self.has_multidex} | 64bit_only={self.is_64bit_only} | "
            f"assets={self.asset_size_mb:.1f}MB | dangerous_perms={len(self.dangerous_perms)}"
        )


# ============================================================
# -------------------- STATIC WORKER -------------------------
# ============================================================

class StaticWorker:
    """
    Forecasts how the app behaves on every Android phone model in mobile.csv.

    Each prediction says how sure it is:
      tested   - this model (or the same model) was really tested in this run: its real result
      certain  - a hard requirement the phone does not meet (Android version, native code, install rules)
      measured - scaled from what was measured on the tested phone (memory, CPU load, start-up time)
      estimate - only the app's build and the phone's specifications were available
    """

    def __init__(self, apk_path, arg_ram=None, arg_cpu=None):
        print("[*] Performing deep APK static analysis...")
        self.profile = APKProfile(apk_path)

        # Merge manual overrides with auto-detected requirements
        est_ram, est_cpu = self.profile.estimate_hardware_requirements()
        self.benchmark_ram_mb = arg_ram if arg_ram else est_ram
        self.benchmark_cpu_pct = arg_cpu if arg_cpu else est_cpu
        # Was it measured on a real phone? A guessed CPU load says nothing about a given phone.
        self.ram_measured = bool(arg_ram)
        self.cpu_measured = bool(arg_cpu)

        # The phone to scale from: a real phone with a known CPU first; an emulator only tells us memory
        self.references = load_references()
        real = [r for r in self.references if not r.get("emulator") and r.get("cpu_mhz") and r.get("peak_cpu_pct")]
        self.ref = real[0] if real else next((r for r in self.references if r.get("peak_ram_mb")), None)
        self.ref_cpu_ok = bool(real)
        print(f"[*] {self.profile.summary()}")
        if self.ref:
            print(f"[*] Scaling from tested phone: {self.ref.get('brand')} {self.ref.get('model')} "
                  f"({'emulator' if self.ref.get('emulator') else 'real phone'})")

    @staticmethod
    def _rows_for(r, brand, model):
        """Rows of mobile.csv that are this tested phone: the same model, or a regional variant of it
        ("Pixel 7 5G TD-LTE JP"), but not a sibling ("Pixel 7 Pro")."""
        m, b = norm_model(r.get("model")), norm_model(r.get("brand"))
        if not m:
            return pd.Series(False, index=model.index)
        nm = model.map(norm_model)
        rest = nm.str.slice(len(m)).str.strip()
        same = (nm == m) | (nm.str.startswith(m + " ") & ~rest.str.match(SIBLING_WORD))
        if b:
            same &= brand.map(norm_model).str.contains(b.split()[0], regex=False)
        return same

    def analyze(self):
        if not os.path.exists(CSV_PATH):
            print(f"Error: {CSV_PATH} not found.")
            return

        df = pd.read_csv(CSV_PATH, sep=None, engine='python')
        p = self.profile
        ref = self.ref

        # Only phones that can install an APK take part: iPhones and the like are left out
        api_all = df.get('Operating System', pd.Series('', index=df.index)).map(phone_api_level)
        left_out = df.loc[api_all.isna(), 'Operating System'].astype(str).str.strip()
        df = df[api_all.notna()].reset_index(drop=True)
        api_all = api_all[api_all.notna()].astype(int).reset_index(drop=True)

        # ---- phone specifications ----
        col = lambda name, default: df.get(name, pd.Series(default, index=df.index))
        brand = col('Brand', '?').astype(str).str.strip()
        model = col('Model', '?').astype(str).str.strip()
        device_names = brand + ' ' + model
        ram_raw = extract_first_number(col('RAM Capacity (converted)', 0))
        total_ram_mb = pd.Series(np.where(ram_raw < 100, ram_raw * 1024, ram_raw), index=df.index)
        cpu_mhz = extract_first_number(col('CPU Clock', 0))
        gpu_mhz = extract_first_number(col('GPU Clock:', 0))
        display_hz = extract_first_number(col('Display Refresh Rate', 60)).replace(0, 60)
        battery_mah = extract_first_number(col('Nominal Battery Capacity', 3000))
        device_api = api_all
        cpu_text = col('CPU', '').astype(str)
        cpu_arch_str = cpu_text.str.lower()
        cores = cpu_cores(cpu_arch_str)
        display_res = col('Resolution', '').astype(str)

        # Display pixel count
        res_parts = display_res.str.extractall(r'(\d+)')[0].unstack()
        res_parts.columns = range(res_parts.shape[1])
        pixel_count = pd.Series(0.0, index=df.index)
        if res_parts.shape[1] >= 2:
            pixel_count = (pd.to_numeric(res_parts[0], errors='coerce').fillna(0)
                           * pd.to_numeric(res_parts[1], errors='coerce').fillna(0)).reindex(df.index).fillna(0)

        # RAM the app can really use: what is left after the system and the usual background apps
        kernel_reserve = pd.Series(np.where(total_ram_mb <= 2048, 300, 500), index=df.index)
        system_bloat = (total_ram_mb - kernel_reserve) * 0.175
        available_ram = (total_ram_mb - kernel_reserve - system_bloat).clip(lower=0)

        # ============================================================
        # 1. HARD REQUIREMENTS — near-certain answers
        # ============================================================
        mask_incompat = pd.Series(device_api < p.min_sdk, index=df.index)

        # Android 14+ refuses apps built for very old Android versions
        mask_blocked = pd.Series(False, index=df.index)
        floor_for = pd.Series(0, index=df.index)
        for api_from, lowest in INSTALL_FLOOR:
            hit = (device_api >= api_from) & (floor_for == 0)
            floor_for[hit] = lowest
        mask_blocked = (~mask_incompat) & (floor_for > 0) & (p.target_sdk < floor_for)

        # Native code: the phone must run at least one of the ABIs the app ships
        dev_64 = cpu_arch_str.str.contains("64", na=False)
        dev_64_only = cpu_text.str.contains(ONLY_64BIT_CHIP, na=False)
        abis = set(p.app_abis)
        arm64 = "arm64-v8a" in abis
        arm32 = bool(abis & {"armeabi-v7a", "armeabi"})
        if abis and (arm64 or arm32):
            runs = (dev_64 & arm64) | (~dev_64_only & arm32)
            mask_arch = (~mask_incompat) & (~mask_blocked) & ~runs
            arch_note = pd.Series(np.where(
                dev_64_only & ~arm64, "32-bit-only native code on a chip that runs only 64-bit apps",
                "64-bit-only native code on a 32-bit CPU"), index=df.index)
        elif abis:                                           # x86-only native code: no ARM phone runs it
            mask_arch = (~mask_incompat) & (~mask_blocked)
            arch_note = pd.Series(f"Native code only for {', '.join(sorted(abis))}: ARM phones cannot run it",
                                  index=df.index)
        else:
            mask_arch = pd.Series(False, index=df.index)
            arch_note = pd.Series("", index=df.index)
        hard = mask_incompat | mask_blocked | mask_arch

        # ============================================================
        # 2. SCALED FROM THE REAL TEST (when there is one)
        # ============================================================
        # Memory: what the app used on the tested phone, a little more on bigger screens (bigger images)
        ref_px = (ref.get("width") or 0) * (ref.get("height") or 0) if ref else 0
        if ref and ref.get("peak_ram_mb"):
            px_ratio = (pixel_count / ref_px).where(pixel_count > 0, 1.0) if ref_px else pd.Series(1.0, index=df.index)
            ram_need = ref["peak_ram_mb"] * (0.75 + 0.25 * px_ratio.clip(0.4, 3.0))
            ram_source = "measured"
        else:
            ram_need = pd.Series(self.benchmark_ram_mb, index=df.index)
            ram_source = "measured" if self.ram_measured else "estimate"
        mask_low_ram = (~hard) & (total_ram_mb > 0) & (available_ram < ram_need)

        # CPU: the load seen on the tested phone, scaled by each phone's speed. Speed of one core =
        # clock x work per clock tick, which grows about 10% a year with newer core designs.
        known_cpu = (cpu_mhz > 0)
        year = pd.to_numeric(col('Released', '').astype(str).str.extract(r'((?:19|20)\d\d)', expand=False),
                             errors='coerce')
        per_clock = (1.10 ** (year.fillna(year.median()) - 2015)).clip(0.6, 3.5)
        if self.ref_cpu_ok:
            ref_cores = ref.get("cores") or 8
            ref_rows = self._rows_for(ref, brand, model)
            ref_year = year[ref_rows].median() if ref_rows.any() else year.max()
            ref_per_clock = min(3.5, max(0.6, 1.10 ** ((ref_year if ref_year == ref_year else 2022) - 2015)))
            ref_core = ref["cpu_mhz"] * ref_per_clock
            dev_core = cpu_mhz * per_clock
            # Big phones have big + small cores: count all cores at 60% beyond the first four
            eff = lambda n: np.minimum(n, 4) + 0.6 * np.maximum(n - 4, 0)
            cpu_need = (ref["peak_cpu_pct"] * (ref_core * eff(ref_cores))
                        / (dev_core * eff(cores.fillna(ref_cores))).where(known_cpu)).clip(upper=400)
            # Start-up runs mostly on one core: scale it by one core's speed
            start_ms = (ref.get("cold_start_ms") or 0) * ref_core / dev_core.where(known_cpu)
            # A freeze (ANR) comes from the main thread being stuck, not from a busy CPU: only a very slow start
            mask_anr = (~hard) & (~mask_low_ram) & known_cpu & (start_ms > 10000)
            mask_slow = (~hard) & (~mask_low_ram) & (~mask_anr) & known_cpu & (start_ms > 5000)
            mask_ui_lag = (~hard) & (~mask_low_ram) & (~mask_anr) & (~mask_slow) & known_cpu & (cpu_need > 75)
            cpu_source = "measured"
            complexity = anr_cpu_floor = None
            render_floor = None
        else:
            # Only the build is known: the old rules from app size and framework
            import math
            complexity = ((math.log10(max(p.dex_method_count, 1000)) * 1.5) + (p.activity_count * 0.03)
                          + (int(p.has_multidex) * 0.6) + (int(p.has_webview) * 0.2))
            anr_cpu_floor = 400 + (complexity * 25)
            render_floor = {"Unity Gaming": 1250, "Flutter": 950, "React Native": 850,
                            "Native": 650, "Xamarin": 750, "Cordova": 750}.get(p.framework, 600)
            cpu_need = pd.Series(np.nan, index=df.index)
            start_ms = pd.Series(np.nan, index=df.index)
            mask_anr = (~hard) & (~mask_low_ram) & known_cpu & (cpu_mhz < anr_cpu_floor)
            mask_slow = pd.Series(False, index=df.index)
            mask_ui_lag = (~hard) & (~mask_low_ram) & (~mask_anr) & known_cpu & (cpu_mhz < render_floor)
            cpu_source = "estimate"
        failed_lag = hard | mask_low_ram | mask_anr | mask_slow | mask_ui_lag

        # ============================================================
        # 3. SOFTER RISKS — always estimates
        # ============================================================
        sustained = cpu_need if self.ref_cpu_ok else pd.Series(self.benchmark_cpu_pct if self.cpu_measured else 0,
                                                               index=df.index)
        mask_thermal = ((~failed_lag) & (sustained > 60) & (pixel_count > 3_000_000)
                        & (battery_mah < 2500) & (battery_mah > 0))
        failed_thermal = failed_lag | mask_thermal

        gc_score = ((int(p.has_sqlite) * 1.3) + (int(p.has_network_calls) * 0.5) + (p.asset_size_mb / 100)
                    + (int(p.has_webview) * 1.0) + (p.native_lib_count * 0.1))
        mask_gc = (~failed_thermal) & (total_ram_mb <= 2048) & (gc_score > 5.0)
        failed_gc = failed_thermal | mask_gc

        drain_score = ((int(p.has_wake_lock) * 1.5) + (int(p.has_gps) * 1.3)
                       + (int(p.has_camera) * 1.0) + (int(p.has_background_svc) * 1.0))
        mask_battery = (~failed_gc) & (drain_score >= 3.5) & (battery_mah < 2000) & (battery_mah > 0)
        failed_battery = failed_gc | mask_battery

        mask_hfr = (~failed_battery) & (display_hz >= 120) & (gpu_mhz > 0) & (gpu_mhz < 450)

        # ============================================================
        # STATUS, NOTE AND HOW SURE EACH ONE IS
        # ============================================================
        status = pd.Series("✅ STABLE", index=df.index)
        note = pd.Series(f"No problem expected | {p.framework} | needs Android API {p.min_sdk}+", index=df.index)
        conf = pd.Series("measured" if (ram_source == "measured" and cpu_source == "measured") else "estimate",
                         index=df.index)

        def s(mask, st, nt, cf):
            status[mask] = st
            note[mask] = nt[mask] if isinstance(nt, pd.Series) else nt
            conf[mask] = cf

        fmt = lambda x: x.round().astype("Int64").astype(str)
        s(mask_hfr, "⚠️ RENDER STUTTER",
          fmt(gpu_mhz) + " MHz GPU may not keep up with the " + fmt(display_hz) + " Hz screen", "estimate")
        s(mask_battery, "⚠️ BATTERY DRAIN",
          "Wake locks / GPS / background work on a " + fmt(battery_mah) + " mAh battery", "estimate")
        s(mask_gc, "⚠️ GC / MEMORY LEAK RISK",
          "Database, WebView and large assets on only " + fmt(total_ram_mb) + " MB RAM", "estimate")
        s(mask_thermal, "🔥 THERMAL THROTTLE RISK",
          "Sustained CPU load on a large screen with a " + fmt(battery_mah) + " mAh battery", "estimate")
        if self.ref_cpu_ok:
            s(mask_ui_lag, "⚠️ UI LAG",
              "Would need about " + fmt(cpu_need.clip(upper=100)) + "% of this phone's CPU at its busiest ("
              + f"{ref['peak_cpu_pct']:.0f}" + "% on the tested phone): " + pd.Series(
                  np.where(cpu_need >= 100, "more than it has, so expect slow screens and dropped frames",
                           "frame drops likely"), index=df.index), "measured")
            s(mask_slow, "⚠️ SLOW START",
              "Start-up about " + (start_ms / 1000).round(1).astype(str)
              + " s (" + f"{(ref.get('cold_start_ms') or 0) / 1000:.1f}" + " s on the tested phone)", "measured")
            s(mask_anr, "🚨 ANR RISK",
              "Start-up about " + fmt(start_ms / 1000) + " s ("
              + f"{(ref.get('cold_start_ms') or 0) / 1000:.1f}" + " s on the tested phone): long enough for "
              "Android to report it as not responding", "measured")
        else:
            s(mask_ui_lag, "⚠️ UI LAG",
              fmt(cpu_mhz) + " MHz CPU is below the " + str(int(render_floor)) + " MHz usually needed by "
              + p.framework + " apps", "estimate")
            s(mask_anr, "🚨 ANR RISK",
              fmt(cpu_mhz) + " MHz CPU is below the " + str(int(anr_cpu_floor))
              + " MHz this app's size suggests", "estimate")
        s(mask_low_ram, "❌ LOW RAM CRASH",
          "Needs ~" + fmt(ram_need) + " MB, about " + fmt(available_ram) + " MB free on this phone"
          + (" (scaled from the tested phone)" if ram_source == "measured" else " (rough estimate)"), ram_source)
        s(mask_arch, "❌ ARCH MISMATCH", arch_note, "certain")
        s(mask_blocked, "❌ INSTALL BLOCKED",
          "Android API " + pd.Series(device_api, index=df.index).astype(str)
          + " refuses apps with targetSdk below " + floor_for.astype(str)
          + f" (this app: {p.target_sdk})", "certain")
        s(mask_incompat, "❌ INCOMPATIBLE OS",
          "Phone has Android API " + pd.Series(device_api, index=df.index).astype(str)
          + ", the app needs " + str(p.min_sdk) + "+", "certain")

        # A model that was really tested in this run: its real result beats any forecast
        tested_hits = 0
        for r in self.references:
            if r.get("emulator"):
                continue
            same = self._rows_for(r, brand, model)
            if not same.any():
                continue
            tested_hits += int(same.sum())
            bad = (r.get("crashes") or 0) > 0
            frozen = (r.get("anrs") or 0) > 0
            st = "❌ CRASH" if bad else "🚨 ANR" if frozen else "✅ STABLE"
            what = (f"crashed {r['crashes']} time(s)" if bad else f"froze {r['anrs']} time(s)" if frozen
                    else "no crash or freeze")
            s(same, st, f"Tested on this phone in this run: {what}", "tested")

        # ============================================================
        # SCOPE NOTE — what the forecast is based on, in plain words
        # ============================================================
        n = len(df)
        by = conf.value_counts()
        if len(left_out):
            kinds = left_out.str.replace(r"\s*[\d(].*$", "", regex=True).value_counts()
            scope = (f"{n} Android phone models forecast. {len(left_out)} models were left out because they "
                     f"cannot install Android apps: " + ", ".join(f"{k or 'unknown OS'} ({c})" for k, c in kinds.items()) + ".")
        else:
            scope = f"{n} Android phone models forecast."
        scope += (f" How sure: {by.get('tested', 0)} tested in this run, {by.get('certain', 0)} certain "
                  f"(hard requirements), {by.get('measured', 0)} scaled from the real test, "
                  f"{by.get('estimate', 0)} estimated from specifications.")
        if ref:
            kind = "an emulator" if ref.get("emulator") else "a real phone"
            scope += (f" Scaled from {ref.get('brand', '')} {ref.get('model', '')} ({kind}): "
                      f"{ref.get('peak_ram_mb', 0):.0f} MB memory")
            scope += (f", {ref['peak_cpu_pct']:.0f}% CPU at {ref['cpu_mhz']:.0f} MHz x {ref.get('cores') or '?'} cores"
                      + (f", start-up {ref['cold_start_ms'] / 1000:.1f} s" if ref.get("cold_start_ms") else "")
                      if self.ref_cpu_ok else ". An emulator's CPU says nothing about real phones, so CPU and "
                                              "start-up checks use the specification rules")
            scope += "."
            crashes = sum((r.get("crashes") or 0) for r in self.references)
            if crashes:
                scope += (f" The app crashed {crashes} time(s) during the real test. Crashes like that are bugs in the "
                          f"app and most likely happen on every phone; they are not repeated in each forecast row.")
        else:
            scope += " No phone was tested in this run, so every non-certain result is an estimate from specifications."
        scope += (" A forecast never replaces a real test: makers' own Android changes, GPU drivers and background "
                  "limits cannot be read from specifications.")
        print(f"[*] {scope}")
        try:
            requests.post(f"{SERVER_URL}/event", headers=HEADERS, timeout=30, json={
                "run_id": RUN_ID, "type": "SYSTEM", "device": "ALL",
                "activity": "SIMULATION SCOPE", "status": "INFO", "note": scope})
        except Exception as e:
            print(f"Scope note not delivered: {e}")

        LABEL = {"tested": "Tested", "certain": "Certain", "measured": "From the real test", "estimate": "Estimate"}

        # ============================================================
        # EMIT BATCHES
        # ============================================================
        num = lambda v: None if v is None or (isinstance(v, float) and np.isnan(v)) else round(float(v), 1)
        BATCH_SIZE = 100
        for start in range(0, n, BATCH_SIZE):
            batch = []
            for i in range(start, min(start + BATCH_SIZE, n)):
                batch.append({
                    "type": "PREDICTION",
                    "device": device_names.iloc[i],
                    "activity": "Static Simulation",
                    "status": status.iloc[i],
                    "note": f"{LABEL[conf.iloc[i]]} · {note.iloc[i]}",
                    "metadata": {
                        "confidence": conf.iloc[i],
                        "apk_min_sdk": p.min_sdk,
                        "apk_target_sdk": p.target_sdk,
                        "apk_abis": p.app_abis,
                        "framework": p.framework,
                        "dex_methods": p.dex_method_count,
                        "device_api": int(device_api.iloc[i]),
                        "actual_device_ram": float(total_ram_mb.iloc[i]),
                        "available_ram": float(available_ram.iloc[i]),
                        "ram_needed": num(ram_need.iloc[i]),
                        "device_cpu_mhz": float(cpu_mhz.iloc[i]),
                        "device_cores": num(cores.iloc[i]),
                        "cpu_needed_pct": num(cpu_need.iloc[i]),
                        "start_ms": num(start_ms.iloc[i]),
                        "reference_device": f"{ref.get('brand', '')} {ref.get('model', '')}".strip() if ref else None,
                        "dangerous_perms": p.dangerous_perms,
                        "gc_risk_score": round(gc_score, 2),
                        "battery_drain_score": round(drain_score, 2),
                    }
                })
            self.emit_batch(batch)

        # Console summary
        counts = status.value_counts()
        print("\n========== SIMULATION SUMMARY ==========")
        for st, cnt in counts.items():
            print(f"  {st:<35} {cnt:>5} devices  ({cnt / n * 100:.1f}%)")
        print(f"  confidence: {dict(by)}")
        print(f"\n  APK:  minSDK={p.min_sdk} | targetSDK={p.target_sdk} | abis={p.app_abis}")
        print(f"        framework={p.framework} | methods={p.dex_method_count}")
        print("=========================================\n")

        requests.post(f"{SERVER_URL}/event", headers=HEADERS, timeout=30, json={
            "run_id": RUN_ID,
            "type": "SYSTEM",
            "device": "ALL",
            "activity": "DONE",
            "status": "DONE",
            "note": "Static Simulation and Profiling Complete."
        })

    def emit_batch(self, events):
        try:
            requests.post(
                API_URL,
                json={"run_id": RUN_ID, "events": events},
                headers=HEADERS,
                timeout=15
            )
        except Exception as e:
            print(f"Batch delivery failed: {e}")


if __name__ == "__main__":
    worker = StaticWorker(APK_PATH, ARG_RAM, ARG_CPU)
    worker.analyze()
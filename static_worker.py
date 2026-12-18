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
    def __init__(self, apk_path, arg_ram=None, arg_cpu=None):
        print("[*] Performing deep APK static analysis...")
        self.profile = APKProfile(apk_path)

        # Merge manual overrides with auto-detected requirements
        est_ram, est_cpu = self.profile.estimate_hardware_requirements()
        raw_peak = arg_ram if arg_ram else est_ram

        #self.benchmark_ram_mb = raw_peak * 1.0
        self.benchmark_ram_mb = arg_ram if arg_ram else est_ram
        self.benchmark_cpu_pct = arg_cpu if arg_cpu else est_cpu
        # Was it measured on a real phone? A guessed CPU load says nothing about a given phone.
        self.ram_measured = bool(arg_ram)
        self.cpu_measured = bool(arg_cpu)

        print(f"[*] {self.profile.summary()}")


    def analyze(self):
        if not os.path.exists(CSV_PATH):
            print(f"Error: {CSV_PATH} not found.")
            return

        df = pd.read_csv(CSV_PATH, sep=None, engine='python')
        p = self.profile

        # Only phones that can install an APK take part: iPhones and the like are left out
        api_all = df.get('Operating System', pd.Series('', index=df.index)).map(phone_api_level)
        left_out = df.loc[api_all.isna(), 'Operating System'].astype(str).str.strip()
        df = df[api_all.notna()].reset_index(drop=True)
        api_all = api_all[api_all.notna()].astype(int).reset_index(drop=True)
        if len(left_out):
            kinds = left_out.str.replace(r"\s*[\d(].*$", "", regex=True).value_counts()
            scope = (f"{len(df)} Android phone models simulated. {len(left_out)} models were left out "
                     f"because they cannot install Android apps: "
                     + ", ".join(f"{k or 'unknown OS'} ({n})" for k, n in kinds.items()) + ".")
        else:
            scope = f"{len(df)} Android phone models simulated."
        if not self.ram_measured:
            scope += (f" No phone was tested, so the app's memory need (~{self.benchmark_ram_mb:.0f} MB) is a rough "
                      f"estimate from its size; low-RAM results may be too strict.")
        if not self.cpu_measured:
            scope += " No CPU reading from a real phone, so the CPU-load checks (frame drops, overheating) were skipped."
        print(f"[*] {scope}")
        try:
            requests.post(f"{SERVER_URL}/event", headers=HEADERS, timeout=30, json={
                "run_id": RUN_ID, "type": "SYSTEM", "device": "ALL",
                "activity": "SIMULATION SCOPE", "status": "INFO", "note": scope})
        except Exception as e:
            print(f"Scope note not delivered: {e}")

        print(
            f"[*] Simulating {len(df)} devices | RAM threshold={self.benchmark_ram_mb:.0f}MB | CPU={self.benchmark_cpu_pct:.0f}%")

        # ---- Vectorized column extraction ----
        device_names = (
                df.get('Brand', pd.Series('?', index=df.index)).astype(str).str.strip()
                + ' '
                + df.get('Model', pd.Series('?', index=df.index)).astype(str).str.strip()
        )
        total_ram_mb = pd.Series(
            np.where(
                extract_first_number(df.get('RAM Capacity (converted)', pd.Series(0, index=df.index))) < 100,
                extract_first_number(df.get('RAM Capacity (converted)', pd.Series(0, index=df.index))) * 1024,
                extract_first_number(df.get('RAM Capacity (converted)', pd.Series(0, index=df.index)))
            ), index=df.index
        )
        cpu_mhz = extract_first_number(df.get('CPU Clock', pd.Series(0, index=df.index)))
        gpu_mhz = extract_first_number(df.get('GPU Clock:', pd.Series(0, index=df.index)))
        display_hz_raw = extract_first_number(df.get('Display Refresh Rate', pd.Series(60, index=df.index)))
        display_hz = display_hz_raw.replace(0, 60)
        battery_mah = extract_first_number(df.get('Nominal Battery Capacity', pd.Series(3000, index=df.index)))
        device_api = api_all
        cpu_arch_str = df.get('CPU', pd.Series('', index=df.index)).astype(str).str.lower()
        display_res = df.get('Resolution', pd.Series('', index=df.index)).astype(str)

        # ---- RAM budget (RELAXED BOUNDARIES) ----
        kernel_reserve = pd.Series(np.where(total_ram_mb <= 2048, 300, 500), index=df.index)
        system_bloat = (total_ram_mb - kernel_reserve) * 0.175
        available_ram = (total_ram_mb - kernel_reserve - system_bloat).clip(lower=0)

        # ---- Display pixel count for thermal model ----
        res_parts = display_res.str.extractall(r'(\d+)')[0].unstack()
        res_parts.columns = range(res_parts.shape[1])
        pixel_count = pd.Series(0.0, index=df.index)
        if res_parts.shape[1] >= 2:
            pixel_count = (
                    pd.to_numeric(res_parts[0], errors='coerce').fillna(0)
                    * pd.to_numeric(res_parts[1], errors='coerce').fillna(0)
            )

        # ============================================================
        # PREDICTION MASKS
        # ============================================================

        # 1. OS incompatibility (hard fail)
        mask_incompat = pd.Series(device_api < p.min_sdk, index=df.index)

        # 2. Architecture mismatch (hard fail)
        mask_arch = pd.Series(
            p.is_64bit_only & ~cpu_arch_str.str.contains("64", na=False),
            index=df.index
        )

        # 3. Low RAM crash
        mask_low_ram = (~mask_incompat) & (~mask_arch) & (available_ram < self.benchmark_ram_mb)

        failed_hard = mask_incompat | mask_arch | mask_low_ram

        # 4. ANR risk — Adjusted thresholds to reflect true realistic load times
        '''complexity = (
                (p.dex_method_count / 30000)
                + (p.activity_count * 0.03)
                + (int(p.has_multidex) * 0.8)
                + (int(p.has_webview) * 0.5)
                + (p.custom_views_count * 0.02)
                + (p.service_count * 0.1)
        )'''
        import math
        complexity = (
                (math.log10(max(p.dex_method_count, 1000)) * 1.5)  # Dampened growth
                + (p.activity_count * 0.03)  # Reduced weight
                + (int(p.has_multidex) * 0.6)  # Reduced weight
                + (int(p.has_webview) * 0.2)
        )
        #anr_cpu_floor = 500 + (complexity * 50)
        anr_cpu_floor = 400 + (complexity * 25)
        mask_anr = (~failed_hard) & (cpu_mhz > 0) & (cpu_mhz < anr_cpu_floor)

        failed_anr = failed_hard | mask_anr

        # 5. UI lag (sluggish but not ANR) - Lowered rendering requirements
        render_floor = {
            "Unity Gaming": 1250, "Flutter": 950, "React Native": 850,
            "Native": 650, "Xamarin": 750, "Cordova": 750,
        }.get(p.framework, 600)
        mask_ui_lag = (~failed_anr) & (cpu_mhz > 0) & (cpu_mhz < render_floor)

        failed_lag = failed_anr | mask_ui_lag

        # 6. Thermal throttle — Relaxed for modern SOCs scaling
        mask_thermal = (
                (~failed_lag)
                & self.cpu_measured
                & (self.benchmark_cpu_pct > 80)
                & (pixel_count > 3_000_000)
                & (battery_mah < 2500)
                & (battery_mah > 0)
        )

        failed_thermal = failed_lag | mask_thermal

        # 7. GC / memory leak pressure — Softened constraints for native memory handling
        gc_score = (
                (int(p.has_sqlite) * 1.3)
                + (int(p.has_network_calls) * 0.5)
                + (p.asset_size_mb / 100)
                + (int(p.has_webview) * 1.0)
                + (p.native_lib_count * 0.1)
        )
        mask_gc = (~failed_thermal) & (total_ram_mb <= 2048) & (gc_score > 5.0)

        failed_gc = failed_thermal | mask_gc

        # 8. Battery drain — Wake lock / GPS risk
        drain_score = (
                (int(p.has_wake_lock) * 1.5)
                + (int(p.has_gps) * 1.3)
                + (int(p.has_camera) * 1.0)
                + (int(p.has_background_svc) * 1.0)
        )
        mask_battery = (~failed_gc) & (drain_score >= 3.5) & (battery_mah < 2000) & (battery_mah > 0)

        failed_battery = failed_gc | mask_battery

        # 9. High-refresh-rate render miss (Weak GPU won't sustain 120Hz smoothly)
        mask_hfr = (
                (~failed_battery)
                & (display_hz >= 120)
                & (gpu_mhz > 0) & (gpu_mhz < 450)
        )

        failed_hfr = failed_battery | mask_hfr

        # 10. Elevated CPU warning
        # Heavy CPU use only hurts phones slower than average, not every phone in the list
        median_mhz = cpu_mhz[cpu_mhz > 0].median() if (cpu_mhz > 0).any() else 0
        mask_perf_warn = ((~failed_hfr) & self.cpu_measured & (self.benchmark_cpu_pct > 75)
                          & (cpu_mhz > 0) & (cpu_mhz < median_mhz))

        # ============================================================
        # STATUS + NOTE ARRAYS
        # ============================================================
        status = pd.Series("✅ STABLE", index=df.index)
        note = pd.Series(
            f"All checks passed | {p.framework} | minSDK={p.min_sdk} auto-detected",
            index=df.index
        )

        def s(mask, st, nt):
            status[mask] = st
            note[mask] = nt

        s(mask_perf_warn,
          "⚠️ PERF WARNING",
          f"CPU load {self.benchmark_cpu_pct:.0f}% may cause occasional frame drops")

        s(mask_hfr,
          "⚠️ RENDER STUTTER",
          gpu_mhz[mask_hfr].astype(int).astype(str)
          + "MHz GPU can't sustain "
          + display_hz[mask_hfr].astype(int).astype(str) + "Hz refresh rate")

        s(mask_battery,
          "⚠️ BATTERY DRAIN",
          "Drain risk (wake_lock=" + str(p.has_wake_lock)
          + " gps=" + str(p.has_gps)
          + " bg=" + str(p.has_background_svc)
          + ") on " + battery_mah[mask_battery].astype(int).astype(str) + "mAh battery")

        s(mask_gc,
          "⚠️ GC / MEMORY LEAK RISK",
          "SQLite=" + str(p.has_sqlite)
          + " WebView=" + str(p.has_webview)
          + " assets=" + f"{p.asset_size_mb:.0f}MB"
          + " native_libs=" + str(p.native_lib_count)
          + " on " + total_ram_mb[mask_gc].astype(int).astype(str) + "MB RAM")

        s(mask_thermal,
          "🔥 THERMAL THROTTLE RISK",
          f"CPU={self.benchmark_cpu_pct:.0f}% sustained on "
          + pixel_count[mask_thermal].astype(int).astype(str)
          + "px display | battery=" + battery_mah[mask_thermal].astype(int).astype(str) + "mAh")

        s(mask_ui_lag,
          "⚠️ UI LAG",
          cpu_mhz[mask_ui_lag].astype(int).astype(str)
          + "MHz CPU < " + str(int(render_floor)) + "MHz floor for " + p.framework)

        s(mask_anr,
          "🚨 ANR RISK",
          cpu_mhz[mask_anr].astype(int).astype(str)
          + "MHz CPU | app complexity=" + f"{complexity:.1f}"
          + " | ANR floor=" + str(int(anr_cpu_floor)) + "MHz"
          + " | multidex=" + str(p.has_multidex)
          + " | methods=" + str(p.dex_method_count))

        s(mask_low_ram,
          "❌ LOW RAM CRASH",
          "Needs ~" + str(int(self.benchmark_ram_mb)) + "MB | "
          + "Available ~" + available_ram[mask_low_ram].astype(int).astype(str) + "MB")

        s(mask_arch,
          "❌ ARCH MISMATCH",
          "64-bit only APK on 32-bit CPU")

        s(mask_incompat,
          "❌ INCOMPATIBLE OS",
          "Device API "
          + pd.Series(device_api, index=df.index)[mask_incompat].astype(str)
          + " < app minSDK=" + str(p.min_sdk) + " (auto-detected)")

        # ============================================================
        # EMIT BATCHES
        # ============================================================
        BATCH_SIZE = 100
        for start in range(0, len(df), BATCH_SIZE):
            end = min(start + BATCH_SIZE, len(df))
            batch = []
            for i in range(start, end):
                batch.append({
                    "type": "PREDICTION",
                    "device": device_names.iloc[i],
                    "activity": "Static Simulation",
                    "status": status.iloc[i],
                    "note": str(note.iloc[i]),
                    "metadata": {
                        "apk_min_sdk": p.min_sdk,
                        "apk_target_sdk": p.target_sdk,
                        "framework": p.framework,
                        "dex_methods": p.dex_method_count,
                        "complexity_score": round(complexity, 2),
                        "anr_cpu_floor_mhz": round(anr_cpu_floor, 0),
                        "peak_benchmark_ram": round(self.benchmark_ram_mb, 1),
                        "actual_device_ram": float(total_ram_mb.iloc[i]),
                        "available_ram": float(available_ram.iloc[i]),
                        "device_cpu_mhz": float(cpu_mhz.iloc[i]),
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
            pct = cnt / len(df) * 100
            print(f"  {st:<35} {cnt:>5} devices  ({pct:.1f}%)")
        print(f"\n  APK:  minSDK={p.min_sdk} (auto) | targetSDK={p.target_sdk}")
        print(f"        framework={p.framework} | methods={p.dex_method_count}")
        print(f"        multidex={p.has_multidex} | 64bit_only={p.is_64bit_only}")
        print(f"        dangerous_perms={p.dangerous_perms}")
        print(f"        ANR complexity score={complexity:.1f} | ANR CPU floor={anr_cpu_floor:.0f}MHz")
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
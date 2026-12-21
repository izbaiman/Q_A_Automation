import os, sys, uuid, subprocess, json, threading, queue, shutil, sqlite3, time, io, zipfile, secrets, re
from collections import Counter, OrderedDict
import xml.etree.ElementTree as ET
from datetime import date, datetime
from functools import wraps

from flask import Flask, request, jsonify, render_template, send_file, g
from flask_socketio import SocketIO
# androguard 4 logs every parsed method at DEBUG level, which makes analysing a real app
# take many minutes and fills the console. Switch that off.
try:
    from loguru import logger as _androguard_log
    _androguard_log.disable("androguard")
except Exception:
    pass
try:
    from androguard.core.apk import APK                 # androguard 4.x
except ImportError:
    import androguard.core.bytecodes.apk
import requests
from intent_utils import detect_intent_extras
import config
import play_policy
import server_phones

os.environ["PYTHONUTF8"] = "1"

# Everything machine-specific now comes from config.py (env vars / qa_config.json / auto-detect).
JAVA_BIN     = config.JAVA_BIN
APKTOOL_JAR  = config.APKTOOL_JAR
SIGNER_JAR   = config.SIGNER_JAR
BASE         = config.BASE
DB_PATH      = config.DB_PATH
os.makedirs(BASE, exist_ok=True)

HRANGO_LOGIN_URL     = config.HRANGO_LOGIN_URL
ADMIN_USERNAMES      = config.ADMIN_USERNAMES
DEFAULT_DAILY_TRIALS = config.DEFAULT_DAILY_TRIALS
PIPELINE_TIMEOUT_SECONDS = config.PIPELINE_TIMEOUT_SECONDS

# Shared secret between this server and the worker processes it starts itself.
INTERNAL_KEY = secrets.token_hex(16)

app      = Flask(__name__)
socketio = SocketIO(app, cors_allowed_origins="*")
task_queue     = queue.Queue()
run_data_store = {}
benchmarks     = {}

# ---- agent / job state (in memory) ----
state_lock     = threading.RLock()
jobs           = {}     # run_id   -> live-test job waiting for / running on a tester's agent
agents         = {}     # agent_id -> last heartbeat from a tester's computer
static_started = set()  # run_ids whose static simulation has been launched
completed_runs = set()  # run_ids that reached DONE

def emit_console(msg):
    socketio.emit("console_log", {"msg": msg})

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, check_same_thread=False)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    con = sqlite3.connect(DB_PATH)
    cur = con.cursor()
    cur.execute("""CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY, username TEXT NOT NULL,
        is_admin INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)""")
    cur.execute("""CREATE TABLE IF NOT EXISTS user_limits (
        username TEXT PRIMARY KEY, daily_limit INTEGER NOT NULL DEFAULT 2)""")
    cur.execute("""CREATE TABLE IF NOT EXISTS daily_usage (
        username TEXT NOT NULL, day TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (username, day))""")
    cur.execute("""CREATE TABLE IF NOT EXISTS run_owners (
        run_id TEXT PRIMARY KEY, username TEXT NOT NULL, created_at TEXT NOT NULL)""")
    # NEW: rich metadata per run — APK info + crash/risk/stable counters
    cur.execute("""CREATE TABLE IF NOT EXISTS run_metadata (
        run_id        TEXT PRIMARY KEY,
        username      TEXT NOT NULL,
        apk_name      TEXT NOT NULL DEFAULT 'unknown.apk',
        pkg           TEXT DEFAULT NULL,
        activity_count INTEGER DEFAULT 0,
        crash_count   INTEGER DEFAULT 0,
        risk_count    INTEGER DEFAULT 0,
        stable_count  INTEGER DEFAULT 0,
        run_status    TEXT NOT NULL DEFAULT 'RUNNING',
        created_at    TEXT NOT NULL)""")
    try:        # older databases: the checks each run does ("phone", "policy" or both)
        cur.execute("ALTER TABLE run_metadata ADD COLUMN checks TEXT NOT NULL DEFAULT 'phone,policy'")
    except sqlite3.OperationalError:
        pass
    con.commit(); con.close()

init_db()
_bg_db_lock = threading.Lock()
_bg_db = sqlite3.connect(DB_PATH, check_same_thread=False)
_bg_db.row_factory = sqlite3.Row
def bg_db(): return _bg_db


# ============================================================
# AUTH — Hrango login
# ============================================================

def hrango_login(username, password):
    try:
        resp = requests.post(
            HRANGO_LOGIN_URL,
            json={"userName": username, "password": password},
            timeout=10
        )
        if resp.status_code != 200:
            return False, f"Server Error: {resp.status_code}"
        data = resp.json()
        if data.get("success") is True:
            session_token = str(uuid.uuid4())
            return True, session_token
        else:
            error_msg = data.get("message") or "Invalid Username or Password"
            return False, error_msg
    except requests.exceptions.RequestException as e:
        return False, f"Connection failed: {str(e)}"
    except Exception:
        return False, "An unexpected error occurred during login."


# ============================================================
# DB HELPERS
# ============================================================

def _db():
    con = sqlite3.connect(DB_PATH, check_same_thread=False)
    con.row_factory = sqlite3.Row
    return con

def _store_session(token, username, is_admin):
    con = _db()
    con.execute("INSERT OR REPLACE INTO sessions (token,username,is_admin,created_at) VALUES(?,?,?,?)",
        (token, username, int(is_admin), datetime.utcnow().isoformat()))
    con.commit(); con.close()

def _get_session(token):
    con = _db()
    row = con.execute("SELECT * FROM sessions WHERE token=?", (token,)).fetchone()
    con.close(); return row

def _get_daily_limit(username):
    con = _db()
    row = con.execute("SELECT daily_limit FROM user_limits WHERE username=?", (username,)).fetchone()
    con.close(); return row["daily_limit"] if row else DEFAULT_DAILY_TRIALS

def _get_usage_today(username):
    today = date.today().isoformat()
    con   = _db()
    row   = con.execute("SELECT count FROM daily_usage WHERE username=? AND day=?", (username,today)).fetchone()
    con.close(); return row["count"] if row else 0

def _increment_usage(username):
    today = date.today().isoformat()
    con   = _db()
    con.execute("""INSERT INTO daily_usage (username,day,count) VALUES(?,?,1)
        ON CONFLICT(username,day) DO UPDATE SET count=count+1""", (username,today))
    con.commit(); con.close()

def _set_daily_limit(username, limit):
    con = _db()
    con.execute("INSERT OR REPLACE INTO user_limits (username,daily_limit) VALUES(?,?)", (username,limit))
    con.commit(); con.close()

def _record_run(run_id, username, apk_name="unknown.apk", checks="phone,policy"):
    """Store run ownership + initial metadata row."""
    con = _db()
    now = datetime.utcnow().isoformat()
    con.execute("INSERT INTO run_owners (run_id,username,created_at) VALUES(?,?,?)",
        (run_id, username, now))
    con.execute("""INSERT OR REPLACE INTO run_metadata
        (run_id, username, apk_name, run_status, created_at, checks)
        VALUES (?, ?, ?, 'RUNNING', ?, ?)""",
        (run_id, username, apk_name, now, checks))
    con.commit(); con.close()

def _run_checks(run_id):
    """{"phone": bool, "policy": bool} for a run (runs from before the choice did both)."""
    con = _db()
    row = con.execute("SELECT checks FROM run_metadata WHERE run_id=?", (run_id,)).fetchone()
    con.close()
    parts = set((row["checks"] if row and row["checks"] else "phone,policy").split(","))
    return {"phone": "phone" in parts, "policy": "policy" in parts}

def _update_run_pkg(run_id, pkg, activity_count):
    """Called after APK patching to persist package name and activity count."""
    con = _db()
    con.execute("""UPDATE run_metadata SET pkg=?, activity_count=?
        WHERE run_id=?""", (pkg, activity_count, run_id))
    con.commit(); con.close()

def _classify_event_status(status: str) -> str:
    """Returns 'crash', 'risk', 'stable', or None for status events."""
    s = status.upper()
    if any(k in s for k in ("CRASH", "FAIL", "ERROR", "ARCH MISMATCH",
                             "INCOMPATIBLE", "LOW RAM", "VIOLATION", "BLOCKED")):
        return "crash"
    if any(k in s for k in ("ANR", "LAG", "WARNING", "RISK", "DRAIN",
                             "GC", "STUTTER", "FREEZE", "THERMAL", "MISSING", "SLOW")):
        return "risk"
    if any(k in s for k in ("STABLE", "OK", "PROFILED", "SUCCESS")):
        return "stable"
    return None

def _update_run_counters(run_id, bucket):
    """Atomically increment crash/risk/stable counter for a run."""
    if bucket == "crash":
        col = "crash_count"
    elif bucket == "risk":
        col = "risk_count"
    elif bucket == "stable":
        col = "stable_count"
    else:
        return
    con = _db()
    con.execute(f"UPDATE run_metadata SET {col}={col}+1 WHERE run_id=?", (run_id,))
    con.commit(); con.close()

def _mark_run_complete(run_id):
    con = _db()
    con.execute("UPDATE run_metadata SET run_status='DONE' WHERE run_id=?", (run_id,))
    con.commit(); con.close()


# ============================================================
# AUTH DECORATORS
# ============================================================

def require_auth(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        token = request.headers.get("X-Auth-Token") or request.args.get("token")
        if not token:
            return jsonify({"error": "Missing auth token. Login first."}), 401
        session = _get_session(token)
        if not session:
            return jsonify({"error": "Invalid or expired token."}), 401
        request.user_session = session
        return f(*args, **kwargs)
    return wrapper

def require_admin(f):
    @wraps(f)
    @require_auth
    def wrapper(*args, **kwargs):
        if not request.user_session["is_admin"]:
            return jsonify({"error": "Admin access required."}), 403
        return f(*args, **kwargs)
    return wrapper


# ============================================================
# AUTH ROUTES
# ============================================================

@app.route("/auth/login", methods=["POST"])
def login():
    data = request.json or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    if not username or not password:
        return jsonify({"error": "username and password required"}), 400
    ok, result = hrango_login(username, password)
    if not ok:
        return jsonify({"error": f"Login failed: {result}"}), 401
    token    = result
    # Tokens used by an agent live in a file on the tester's PC — never give them admin rights.
    is_admin = username.lower() in ADMIN_USERNAMES and not data.get("agent")
    _store_session(token, username, is_admin)
    return jsonify({"token": token, "username": username, "is_admin": is_admin,
                    "trials_today": _get_usage_today(username),
                    "daily_limit": _get_daily_limit(username)})

@app.route("/auth/me", methods=["GET"])
@require_auth
def me():
    s = request.user_session; username = s["username"]
    limit = _get_daily_limit(username); used = _get_usage_today(username)
    return jsonify({"username": username, "is_admin": bool(s["is_admin"]),
                    "trials_today": used, "daily_limit": limit,
                    "trials_left": max(0, limit - used)})

@app.route("/auth/logout", methods=["POST"])
@require_auth
def logout():
    token = request.headers.get("X-Auth-Token") or request.args.get("token")
    con = _db()
    con.execute("DELETE FROM sessions WHERE token=?", (token,))
    con.commit(); con.close()
    return jsonify({"status": "logged_out"})


# ============================================================
# ADMIN ROUTES
# ============================================================

@app.route("/admin/users", methods=["GET"])
@require_admin
def admin_list_users():
    today = date.today().isoformat()
    con   = _db()
    rows  = con.execute("""SELECT s.username, MAX(s.is_admin) AS is_admin,
        COALESCE(ul.daily_limit,?) AS daily_limit, COALESCE(du.count,0) AS used_today
        FROM sessions s LEFT JOIN user_limits ul ON ul.username=s.username
        LEFT JOIN daily_usage du ON du.username=s.username AND du.day=?
        GROUP BY s.username""", (DEFAULT_DAILY_TRIALS, today)).fetchall()
    con.close()
    return jsonify([dict(r) for r in rows])

@app.route("/admin/set_limit", methods=["POST"])
@require_admin
def admin_set_limit():
    data = request.json or {}
    username = (data.get("username") or "").strip()
    limit    = data.get("daily_limit")
    if not username: return jsonify({"error": "username required"}), 400
    if limit is None or not isinstance(limit, int) or limit < 0:
        return jsonify({"error": "daily_limit must be non-negative int"}), 400
    _set_daily_limit(username, limit)
    emit_console(f"[ADMIN] {request.user_session['username']} set limit for {username} → {limit}/day")
    return jsonify({"status": "updated", "username": username, "daily_limit": limit})

@app.route("/admin/reset_usage", methods=["POST"])
@require_admin
def admin_reset_usage():
    data = request.json or {}
    username = (data.get("username") or "").strip()
    if not username: return jsonify({"error": "username required"}), 400
    today = date.today().isoformat()
    con = _db()
    con.execute("UPDATE daily_usage SET count=0 WHERE username=? AND day=?", (username,today))
    con.commit(); con.close()
    emit_console(f"[ADMIN] {request.user_session['username']} reset trials for {username}")
    return jsonify({"status": "reset", "username": username})

@app.route("/admin/run_history", methods=["GET"])
@require_admin
def admin_run_history():
    """
    Returns all runs with APK name, package, crash/risk/stable counts,
    optionally filtered by username via ?username=... query param.
    """
    username_filter = request.args.get("username", "").strip()
    con = _db()
    if username_filter:
        rows = con.execute("""
            SELECT rm.run_id, rm.username, rm.apk_name, rm.pkg,
                   rm.activity_count, rm.crash_count, rm.risk_count, rm.stable_count,
                   rm.run_status, rm.created_at
            FROM run_metadata rm
            WHERE rm.username = ?
            ORDER BY rm.created_at DESC
            LIMIT 200""", (username_filter,)).fetchall()
    else:
        rows = con.execute("""
            SELECT rm.run_id, rm.username, rm.apk_name, rm.pkg,
                   rm.activity_count, rm.crash_count, rm.risk_count, rm.stable_count,
                   rm.run_status, rm.created_at
            FROM run_metadata rm
            ORDER BY rm.created_at DESC
            LIMIT 200""").fetchall()
    con.close()
    return jsonify([dict(r) for r in rows])

@app.route("/admin/run_events/<run_id>", methods=["GET"])
@require_admin
def admin_run_events(run_id):
    """Returns the full event list for a specific run (for drill-down in admin panel)."""
    events = run_data_store.get(run_id, [])
    # Also try reading from persisted JSON if available
    if not events:
        report_path = os.path.join(BASE, f"report_{run_id}.json")
        if os.path.exists(report_path):
            try:
                with open(report_path, "r") as f:
                    events = json.load(f)
            except Exception:
                pass
    return jsonify(events)


# ============================================================
# APK PATCHING
# ============================================================

def patch_apk(apk_path, run_id):
    workdir = os.path.join(BASE, f"work_{run_id}")
    out_dir = os.path.join(BASE, f"out_{run_id}")
    os.makedirs(out_dir, exist_ok=True)
    emit_console(f"[{run_id}] Starting Decompile...")
    result_dec = subprocess.run([JAVA_BIN,"-jar",APKTOOL_JAR,"d",apk_path,"-o",workdir,"-f"],
        capture_output=True, text=True, encoding="utf-8", errors="replace")
    if result_dec.returncode != 0:
        emit_console("Full decompile failed. Resource-only mode...")
        shutil.rmtree(workdir, ignore_errors=True)
        subprocess.run([JAVA_BIN,"-jar",APKTOOL_JAR,"d","-r",apk_path,"-o",workdir,"-f"])
    activities = []; pkg = "unknown"
    manifest_path = os.path.join(workdir, "AndroidManifest.xml")
    if os.path.exists(manifest_path):
        try:
            ET.register_namespace("android","http://schemas.android.com/apk/res/android")
            # Keep the developer's own manifest for the policy audit: below, every activity is
            # made "exported" so it can be launched for testing, which is not the app's doing.
            shutil.copyfile(manifest_path, workdir + "_original_manifest.xml")
            tree = ET.parse(manifest_path); root = tree.getroot()
            pkg  = root.get("package"); ns = "{http://schemas.android.com/apk/res/android}"
            for act in root.findall(".//activity"):
                name = act.get(f"{ns}name")
                if not name: continue
                # BUG FIX: ".MainActivity" has a dot so the old `"." in name` check
                # treated it as already-qualified and stored it as ".MainActivity".
                # am start then received a relative name it couldn't resolve → Error Type 3.
                # Correct rules:
                #   ".Main"         → pkg + ".Main"   → "com.pkg.Main"
                #   "Main"          → pkg + "." + "Main" → "com.pkg.Main"
                #   "com.pkg.Main"  → unchanged
                if name.startswith("."):
                    full_name = pkg + name
                elif "." not in name:
                    full_name = f"{pkg}.{name}"
                else:
                    full_name = name
                activities.append(full_name); act.set(f"{ns}exported","true")
            tree.write(manifest_path)
            emit_console(f"Patched {len(activities)} activities — all names fully qualified.")
        except Exception as e:
            emit_console(f"Manifest error: {e}")
    bad_folder = os.path.join(workdir,"smali_assets")
    if os.path.exists(bad_folder): shutil.rmtree(bad_folder)
    emit_console("Rebuilding APK...")
    unsigned = os.path.join(out_dir,"temp.apk")
    result_b = subprocess.run([JAVA_BIN,"-jar",APKTOOL_JAR,"b",workdir,"-o",unsigned],
        capture_output=True, text=True, encoding="utf-8", errors="replace")
    if result_b.returncode != 0:
        emit_console("Rebuild failed. Using original APK.")
        return apk_path, pkg, activities
    emit_console("Signing APK...")
    final_apk = sign_apk(out_dir, unsigned)
    if final_apk:
        return final_apk, pkg, activities
    emit_console("Signing failed. Using original APK.")
    return apk_path, pkg, activities


def _debug_keystore():
    """The standard Android debug keystore; created on first use if this machine has none."""
    for ks in (os.path.join(os.path.expanduser("~"), ".android", "debug.keystore"),
               os.path.join(BASE, "debug.keystore")):
        if os.path.isfile(ks):
            return ks
    ks = os.path.join(BASE, "debug.keystore")
    keytool = os.path.join(os.path.dirname(JAVA_BIN), "keytool.exe" if config.IS_WINDOWS else "keytool")
    subprocess.run([keytool, "-genkeypair", "-keystore", ks, "-storepass", "android",
                    "-alias", "androiddebugkey", "-keypass", "android", "-keyalg", "RSA",
                    "-keysize", "2048", "-validity", "10000",
                    "-dname", "CN=Android Debug,O=Android,C=US"], capture_output=True)
    return ks if os.path.isfile(ks) else None


def sign_apk(out_dir, unsigned):
    """Signs the rebuilt APK. Prefers uber-apk-signer; falls back to the Android SDK's apksigner."""
    if SIGNER_JAR:
        subprocess.run([JAVA_BIN,"-jar",SIGNER_JAR,"--apks",out_dir,"--allowResign"], capture_output=True)
        for f in os.listdir(out_dir):
            if "debugSigned" in f and f.endswith(".apk"):
                return os.path.join(out_dir, f)

    apksigner = config.find_build_tool("apksigner")
    keystore  = _debug_keystore() if apksigner else None
    if not apksigner or not keystore:
        return None
    src = unsigned
    zipalign = config.find_build_tool("zipalign")
    if zipalign:
        aligned = os.path.join(out_dir, "temp-aligned.apk")
        if subprocess.run([zipalign,"-f","-p","4",unsigned,aligned], capture_output=True).returncode == 0:
            src = aligned
    signed = os.path.join(out_dir, "temp-aligned-debugSigned.apk")
    sign_args = ["sign","--ks",keystore,"--ks-pass","pass:android","--key-pass","pass:android",
                 "--ks-key-alias","androiddebugkey","--out",signed,src]
    apksigner_jar = os.path.join(os.path.dirname(apksigner), "lib", "apksigner.jar")
    cmd = [JAVA_BIN,"-jar",apksigner_jar] + sign_args if os.path.isfile(apksigner_jar) \
          else [apksigner] + sign_args
    res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if res.returncode != 0:
        emit_console(f"apksigner failed: {(res.stdout + res.stderr).strip()[:300]}")
        return None
    return signed if os.path.isfile(signed) else None


# ============================================================
# BENCHMARK RECEIVER
# ============================================================

def require_internal(f):
    """Endpoints used only by worker processes this server starts on its own machine."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        if request.headers.get("X-Internal-Key") == INTERNAL_KEY or \
           request.remote_addr in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            return f(*args, **kwargs)
        return jsonify({"error": "Internal endpoint. Testers' machines report through the QA Agent."}), 403
    return wrapper

def worker_env():
    env = dict(os.environ)
    env["PYTHONUTF8"]      = "1"
    env["QA_SERVER_URL"]   = config.LOCAL_SERVER_URL
    env["QA_INTERNAL_KEY"] = INTERNAL_KEY
    return env

def system_event(run_id, status, note, activity="LIVE", device="ALL"):
    receive_event_logic({"run_id":run_id,"type":"SYSTEM","device":device,
                         "activity":activity,"status":status,"note":note})

_REF_KEYS = {"brand":str, "model":str, "soc":str, "sdk":int, "abis":list, "emulator":bool, "ram_mb":float,
             "cores":int, "cpu_mhz":float, "width":int, "height":int, "cold_start_ms":float,
             "peak_ram_mb":float, "peak_cpu_pct":float, "crashes":int, "anrs":int}

def _clean_references(refs):
    """The tested phones' specs and measurements, as sent by the agent: kept only in the expected shape."""
    out = []
    for r in (refs if isinstance(refs, list) else [])[:8]:
        if not isinstance(r, dict): continue
        c = {}
        for k, kind in _REF_KEYS.items():
            v = r.get(k)
            if v is None: continue
            try:
                if kind is list: c[k] = [str(a)[:20] for a in v][:8] if isinstance(v, list) else []
                elif kind is str: c[k] = str(v)[:80]
                elif kind is bool: c[k] = bool(v)
                else: c[k] = kind(v)
            except (TypeError, ValueError):
                pass
        out.append(c)
    return out

def _record_benchmark(rid, peak_ram, peak_cpu, references=None):
    with state_lock:
        b = benchmarks.setdefault(rid, {"ram":0.0,"cpu":0.0,"refs":[]})
        b["ram"] = max(b["ram"], float(peak_ram or 0)); b["cpu"] = max(b["cpu"], float(peak_cpu or 0))
        b.setdefault("refs", []).extend(_clean_references(references))
        return b["ram"], b["cpu"]

def _apk_for_static(rid):
    with state_lock:
        job = jobs.get(rid)
    if job and os.path.exists(job["apk_path"]): return job["apk_path"]
    work_out = os.path.join(BASE, f"out_{rid}")
    if os.path.exists(work_out):
        candidates = [f for f in os.listdir(work_out) if "debugSigned" in f]
        if candidates: return os.path.join(work_out, candidates[0])
    return os.path.join(BASE, f"raw_{rid}.apk")

def start_static(rid, apk_path=None):
    """Launches the static simulation exactly once per run, and guarantees the run ends in DONE."""
    with state_lock:
        if rid in static_started: return False
        static_started.add(rid)
        b = benchmarks.get(rid, {"ram":0.0,"cpu":0.0,"refs":[]})
    apk_path = apk_path or _apk_for_static(rid)
    env = worker_env()
    env["QA_REFERENCE"] = json.dumps(b.get("refs") or [])     # tested phones: the forecast scales from them
    def _run():
        rc = None
        try:
            proc = subprocess.Popen([sys.executable, os.path.join(config.ROOT,"static_worker.py"),
                                     apk_path, rid, str(b["ram"]), str(b["cpu"])],
                                    cwd=config.ROOT, env=env)
            rc = proc.wait(timeout=1800)
        except Exception as e:
            rc = f"error: {e}"
        if rid not in completed_runs:
            emit_console(f"Static simulation for {rid} ended without a result (exit {rc}).")
            system_event(rid, "DONE", f"Run finished — static simulation produced no result (exit {rc}).",
                         activity="DONE")
    threading.Thread(target=_run, daemon=True).start()
    return True

@app.route("/benchmark", methods=["POST"])
@require_internal
def receive_benchmark():
    data = request.json or {}; rid = data.get("run_id")
    if not rid: return jsonify({"error":"run_id required"}), 400
    ram, cpu = _record_benchmark(rid, data.get("peak_ram"), data.get("peak_cpu"), data.get("references"))
    emit_console(f"Benchmark Updated for {rid}: {ram:.1f}MB RAM | {cpu:.1f}% CPU")
    start_static(rid)
    return {"status":"ok"}


# ============================================================
# LIVE-TEST DISPATCH — the tester's own computer does the device work
# ============================================================

def _online_agents(username=None):
    now = time.time(); out = []
    with state_lock:
        for a in agents.values():
            if now - a["last_seen"] > config.AGENT_ONLINE_SECONDS: continue
            if username is not None and a["username"].lower() != username.lower(): continue
            out.append(a)
    return out

def _ready_devices(agent):
    return [d for d in agent["devices"] if d.get("state") == "device"]

def _server_device_serials():
    adb = config.find_adb()
    if not adb: return []
    try:
        out = subprocess.run([adb,"devices"], capture_output=True, text=True, timeout=15).stdout
    except Exception:
        return []
    return [l.split()[0] for l in out.splitlines()[1:] if "\tdevice" in l]

def _start_server_live(job, extras, min_sdk):
    """Old behaviour (QA_SERVER_DEVICES=1): test on phones plugged into the SERVER machine."""
    rid  = job["run_id"]
    meta = {"pkg":job["pkg"],"activities":job["activities"],"run_id":rid,
            "min_sdk":min_sdk,"intent_extras":extras,"options":job.get("options") or {}}
    def _run():
        try:
            proc = subprocess.Popen([sys.executable, os.path.join(config.ROOT,"live_worker.py"),
                                     job["apk_path"], json.dumps(meta)], cwd=config.ROOT, env=worker_env())
            proc.wait(timeout=3600)
        except Exception as e:
            emit_console(f"live_worker error for {rid}: {e}")
        with state_lock: job["status"] = "LIVE_DONE"
        start_static(rid)   # no-op when live_worker already reported its benchmark
    threading.Thread(target=_run, daemon=True).start()

def dispatch_live(run_id, username, apk_name, patched_apk, pkg, activities, extras=None, min_sdk=None,
                  options=None):
    now = time.time()
    job = {"run_id":run_id,"username":username,"apk_name":apk_name,"apk_path":patched_apk,
           "pkg":pkg,"activities":activities,"status":"PENDING","created":now,
           "agent_id":None,"claimed_at":None,"last_seen":now,"deliveries":0,"options":options or {}}
    online = _online_agents(username)
    with_devices = [a for a in online if _ready_devices(a)]
    if not with_devices and config.SERVER_DEVICES and _server_device_serials():
        job["status"] = "LOCAL"
        with state_lock: jobs[run_id] = job
        emit_console(f"[{run_id}] No agent online for {username} — using devices attached to the server.")
        _start_server_live(job, extras or {}, min_sdk)
        return
    with state_lock: jobs[run_id] = job
    wait_min = max(1, config.AGENT_WAIT_SECONDS // 60)
    if with_devices:
        note = f"APK ready — handing over to your QA Agent on {with_devices[0]['hostname']}..."
    elif online:
        note = (f"Your QA Agent on {online[0]['hostname']} has no authorized phone attached. "
                f"Plug one in (USB debugging on) — waiting up to {wait_min} min.")
    else:
        note = (f"APK ready, but no QA Agent is running for {username}. Start the agent on your computer "
                f"and attach a phone — waiting up to {wait_min} min.")
    system_event(run_id, "⏳ QUEUED", note, activity="AGENT")
    emit_console(f"[{run_id}] {note}")

def job_watchdog():
    """Runs whose agent never showed up (or vanished) still finish — with static results only."""
    while True:
        time.sleep(5)
        now = time.time(); expired = []
        with state_lock:
            for job in jobs.values():
                if job["status"] == "PENDING" and now - job["created"] > config.AGENT_WAIT_SECONDS:
                    job["status"] = "ABANDONED"
                    expired.append((job["run_id"], "No QA Agent with a phone connected in time — "
                                                   "physical device tests skipped."))
                elif job["status"] == "CLAIMED" and (now - job["last_seen"] > config.AGENT_LOST_SECONDS
                                                     or job["deliveries"] > 3):
                    job["status"] = "ABANDONED"
                    expired.append((job["run_id"], "Lost contact with the QA Agent mid-run — "
                                                   "remaining physical device tests skipped."))
            for rid in [r for r, j in jobs.items()
                        if j["status"] in ("LIVE_DONE","ABANDONED") and now - j["created"] > 6*3600]:
                jobs.pop(rid, None)
            for aid in [a for a, v in agents.items() if now - v["last_seen"] > 600]:
                agents.pop(aid, None)
        for rid, note in expired:
            system_event(rid, "⏭️ SKIPPED", note, activity="AGENT")
            emit_console(f"[{rid}] {note}")
            start_static(rid)

threading.Thread(target=job_watchdog, daemon=True).start()


# ============================================================
# POLICY & SECURITY CHECK (policy_assistant/, see play_policy.py)
# ============================================================

def play_policy_check(run_id, apk_path, privacy_url="", package=""):
    """Checks the APK as uploaded against Google Play's policies and Android security hygiene; findings become
    POLICY rows. A privacy policy URL given with the upload is remembered for that app and used when a later
    upload has none."""
    if not play_policy.enabled():
        return
    source = "this upload" if privacy_url else ""
    if privacy_url:
        play_policy.remember_url(package, privacy_url)
    else:
        privacy_url = play_policy.remembered_url(package)
        source = "remembered for this app" if privacy_url else ""
    emit_console("Checking Google Play policies and security...")
    try:
        report, why = play_policy.run(run_id, apk_path, privacy_url=privacy_url, url_source=source)
    except Exception as e:
        report, why = None, f"the policy check failed: {e}"
    if report is None:
        play_policy.save_failure(run_id, why)
        emit_console(f"Policy check skipped: {why}")
        receive_event_logic({"run_id":run_id, "type":"POLICY", "device":play_policy.DEVICE,
                             "activity":"Google Play verdict", "status":"ℹ️ INFO", "note":f"Not checked: {why}"})
        return
    for ev in play_policy.events(run_id, report):
        receive_event_logic(ev)
    emit_console(f"Google Play policy check: {report.get('verdict')} "
                 f"({len(report.get('findings') or [])} finding(s))")


# ============================================================
# BACKGROUND PIPELINE WORKER
# ============================================================

def background_worker():
    while True:
        task_data = task_queue.get()
        run_id    = task_data["run_id"]
        save_path = task_data["save_path"]
        username  = task_data.get("username", "")
        apk_name  = task_data.get("apk_name", "unknown.apk")
        options   = task_data.get("options") or {}
        emit_console(f"Processing Run ID: {run_id}")
        result_holder = {}
        checks    = options.get("checks") or {"phone": True, "policy": True}
        def policy_only_run():
            """Google Play policy only: no patching, no phone, no forecast - done in seconds."""
            emit_console("Google Play policy check only (no phone test asked for).")
            a = APK(save_path)
            pkg = a.get_package() or ""
            _update_run_pkg(run_id, pkg, len(a.get_activities() or []))
            play_policy_check(run_id, save_path, options.get("privacy_url", ""), pkg)
            system_event(run_id, "DONE", "Google Play policy check finished. No phone test was asked for.",
                         activity="DONE")
        def run_pipeline_task():
            if not checks.get("phone"):
                try:
                    policy_only_run(); result_holder["ok"] = True
                except Exception as e:
                    emit_console(f"PIPELINE ERROR: {e}")
                    result_holder["error"] = str(e)
                    system_event(run_id, "❌ FAIL", f"Pipeline error: {e}", activity="PIPELINE", device="SERVER")
                    system_event(run_id, "DONE", "Run aborted — see the pipeline error above.", activity="DONE")
                return
            try:
                patched_apk, pkg, activities = patch_apk(save_path, run_id)
                # Persist package info to run_metadata
                _update_run_pkg(run_id, pkg, len(activities))
                work_folder = os.path.join(BASE, f"work_{run_id}")
                emit_console("Analyzing APK structure...")
                # Manifest-level facts only: the full code analysis (minutes on a real app)
                # is done once, later, by static_worker.py.
                a = APK(patched_apk)
                # The upload itself, not the re-signed copy: re-signing changes the zip layout it checks.
                if checks.get("policy"):
                    threading.Thread(target=play_policy_check, daemon=True,
                                     args=(run_id, save_path, options.get("privacy_url", ""), pkg)).start()
                else:
                    emit_console("Google Play policy check not asked for on this run.")
                if activities:
                    emit_console("Live profiling runs on the tester's own devices. "
                                 "Static simulation will trigger after benchmarks.")
                    extras = detect_intent_extras(os.path.join(work_folder,"smali"))
                    dispatch_live(run_id, username, apk_name, patched_apk, pkg, activities,
                                  extras=extras, min_sdk=a.get_min_sdk_version(), options=options)
                else:
                    emit_console("No activities found — skipping live tests, running static simulation.")
                    start_static(run_id, patched_apk)
                result_holder["ok"] = True
            except Exception as e:
                emit_console(f"PIPELINE ERROR: {e}")
                result_holder["error"] = str(e)
                system_event(run_id, "❌ FAIL", f"Pipeline error: {e}", activity="PIPELINE", device="SERVER")
                system_event(run_id, "DONE", "Run aborted — see the pipeline error above.", activity="DONE")
        t = threading.Thread(target=run_pipeline_task, daemon=True)
        t.start(); t.join(timeout=PIPELINE_TIMEOUT_SECONDS)
        if t.is_alive():
            emit_console(f"[WARNING] Run {run_id} timed out after {PIPELINE_TIMEOUT_SECONDS}s — releasing queue.")
        task_queue.task_done()

threading.Thread(target=background_worker, daemon=True).start()


# ============================================================
# AGENT API — called by qa_agent.py running on each tester's computer
# ============================================================

def _clip(value, limit=80):
    return str(value if value is not None else "")[:limit]

def _agent_token_for(session):
    """A separate, non-admin session token for the agent (survives the browser logging out)."""
    token = str(uuid.uuid4())
    _store_session(token, session["username"], False)
    return token

def _owned_job(run_id, statuses=("CLAIMED",)):
    """The job if it belongs to the calling user and is in one of the given states, else None."""
    with state_lock:
        job = jobs.get(run_id)
        if not job or job["username"].lower() != request.user_session["username"].lower(): return None
        if job["status"] not in statuses: return None
        return job

@app.route("/agent/poll", methods=["POST"])
@require_auth
def agent_poll():
    data     = request.json or {}
    username = request.user_session["username"]
    agent_id = _clip(data.get("agent_id") or request.headers.get("X-Agent-Id"), 64)
    if not agent_id: return jsonify({"error":"agent_id required"}), 400
    devices = []
    for d in (data.get("devices") or [])[:32]:
        if isinstance(d, dict) and d.get("serial"):
            devices.append({k: _clip(d.get(k)) for k in ("serial","brand","model","android","sdk","abi","state")})
    busy = _clip(data.get("busy"), 32) or None
    now  = time.time(); job_out = None; fresh = False
    with state_lock:
        agents[agent_id] = {"agent_id":agent_id,"username":username,"hostname":_clip(data.get("hostname")),
                            "platform":_clip(data.get("platform")),"version":_clip(data.get("version"), 16),
                            "devices":devices,"busy":busy,"last_seen":now}
        mine = [j for j in jobs.values() if j["agent_id"] == agent_id and j["status"] == "CLAIMED"]
        for j in mine: j["last_seen"] = now
        ready = [d for d in devices if d["state"] == "device"]
        if not busy and ready:
            # A run this agent claimed but apparently never received (lost reply) is handed out again.
            job = next((j for j in mine if now - j["claimed_at"] > 15), None)
            if job is None and not mine:
                pending = sorted((j for j in jobs.values() if j["status"] == "PENDING"
                                  and j["username"].lower() == username.lower()), key=lambda j: j["created"])
                job = pending[0] if pending else None
                fresh = job is not None
            if job:
                job.update(status="CLAIMED", agent_id=agent_id, claimed_at=now, last_seen=now)
                job["deliveries"] += 1
                job_out = {"run_id":job["run_id"],"pkg":job["pkg"],"activities":job["activities"],
                           "apk_name":job["apk_name"],"options":job.get("options") or {}}
    if fresh:
        host = agents[agent_id]["hostname"] or "tester PC"
        system_event(job_out["run_id"], "INFO",
                     f"Picked up by {username}'s QA Agent on {host} — {len(ready)} device(s) attached",
                     activity="AGENT")
        emit_console(f"[{job_out['run_id']}] Running on {host} ({len(ready)} device(s)).")
    return jsonify({"ok":True,"username":username,"job":job_out})

@app.route("/agent/apk/<run_id>", methods=["GET"])
@require_auth
def agent_apk(run_id):
    job = _owned_job(run_id)
    if not job or not os.path.exists(job["apk_path"]):
        return jsonify({"error":"No such run for this agent"}), 404
    return send_file(job["apk_path"], as_attachment=True, download_name=f"{run_id}.apk")

@app.route("/agent/event", methods=["POST"])
@require_auth
def agent_event():
    data = request.json or {}
    job  = _owned_job(_clip(data.get("run_id"), 32))
    if not job: return jsonify({"error":"No such run for this agent"}), 404
    with state_lock: job["last_seen"] = time.time()
    for ev in (data.get("events") or [])[:200]:
        if not isinstance(ev, dict): continue
        status = _clip(ev.get("status"), 60)
        if status.strip().upper() == "DONE": continue      # only the server ends a run
        clean = {"run_id":job["run_id"],
                 "type":"SYSTEM" if ev.get("type") == "SYSTEM" else "LIVE",
                 "device":_clip(ev.get("device"), 120), "activity":_clip(ev.get("activity"), 120),
                 "status":status, "note":_clip(ev.get("note"), 2000)}
        if ev.get("stacktrace"): clean["stacktrace"] = _clip(ev.get("stacktrace"), 200000)
        clean.update(_clean_extras(ev))
        receive_event_logic(clean)
    return jsonify({"status":"ok"})

def _clean_extras(ev):
    """Optional structured fields the report is built from."""
    out = {}
    if ev.get("check"): out["check"] = _clip(ev.get("check"), 24)
    if isinstance(ev.get("steps"), list):
        out["steps"] = [_clip(s, 200) for s in ev["steps"][:60]]
    shot = ev.get("screenshot")
    if isinstance(shot, str) and SHOT_NAME_RE.match(shot): out["screenshot"] = shot
    if isinstance(ev.get("metrics"), dict):
        out["metrics"] = {_clip(k, 24): v for k, v in list(ev["metrics"].items())[:12]
                          if isinstance(v, (int, float))}
    return out

SHOT_NAME_RE = re.compile(r"^[a-f0-9]{12}\.(jpg|png)$")
RUN_ID_RE    = re.compile(r"^[a-f0-9]{8}$")

def _store_screenshot(run_id, data):
    """Saves a phone screenshot for a run (shrunk to JPEG when Pillow is installed)."""
    if not RUN_ID_RE.match(run_id) or not data or len(data) > 16*1024*1024: return None
    if data[:8] != b"\x89PNG\r\n\x1a\n": return None
    folder = os.path.join(BASE, f"shots_{run_id}")
    os.makedirs(folder, exist_ok=True)
    if len(os.listdir(folder)) >= 400: return None
    stem = uuid.uuid4().hex[:12]
    try:
        from PIL import Image
        img = Image.open(io.BytesIO(data)).convert("RGB")
        img.thumbnail((1080, 1280))
        name = stem + ".jpg"
        img.save(os.path.join(folder, name), "JPEG", quality=78)
    except Exception:
        name = stem + ".png"
        with open(os.path.join(folder, name), "wb") as f: f.write(data)
    return name

@app.route("/agent/screenshot/<run_id>", methods=["POST"])
@require_auth
def agent_screenshot(run_id):
    job = _owned_job(run_id)
    if not job: return jsonify({"error":"No such run for this agent"}), 404
    with state_lock: job["last_seen"] = time.time()
    name = _store_screenshot(run_id, request.get_data(cache=False))
    return (jsonify({"file":name}), 200) if name else (jsonify({"error":"Screenshot rejected"}), 400)

# ---- live screen: the latest picture of each phone during a run (memory only) ----
live_frames = {}            # run_id -> {serial: {"pic", "mime", "label", "ts"}}

def _small_jpeg(png):
    try:
        from PIL import Image
        img = Image.open(io.BytesIO(png)).convert("RGB")
        img.thumbnail((480, 960))
        buf = io.BytesIO(); img.save(buf, "JPEG", quality=70)
        return buf.getvalue(), "image/jpeg"
    except Exception:
        return png, "image/png"

@app.route("/agent/live/<run_id>", methods=["POST"])
@require_auth
def agent_live(run_id):
    job = _owned_job(run_id)
    if not job: return jsonify({"error":"No such run for this agent"}), 404
    data = request.get_data(cache=False)
    if not data or len(data) > 16*1024*1024 or data[:8] != b"\x89PNG\r\n\x1a\n":
        return jsonify({"error":"Picture rejected"}), 400
    serial = _clip(request.args.get("device"), 64)
    if not serial: return jsonify({"error":"device required"}), 400
    pic, mime = _small_jpeg(data)
    now = time.time()
    label = _clip(request.args.get("label"), 120) or serial
    with state_lock:
        job["last_seen"] = now
        for old in [r for r, fr in live_frames.items()       # runs whose agent vanished mid-run
                    if r != run_id and fr and max(v["ts"] for v in fr.values()) < now - 600]:
            live_frames.pop(old, None)
        frames = live_frames.setdefault(run_id, {})
        if serial not in frames and len(frames) >= 16:
            return jsonify({"error":"Too many phones"}), 400
        frames[serial] = {"pic":pic, "mime":mime, "label":label, "ts":now}
    socketio.emit("live_frame", {"run_id":run_id, "device":serial, "label":label, "ts":now})
    return jsonify({"status":"ok"})

@app.route("/live/<run_id>")
@require_auth
def live_list(run_id):
    """Phones currently showing a live screen for this run."""
    if not RUN_ID_RE.match(run_id) or not _can_view_run(run_id): return jsonify({"devices":[]})
    with state_lock:
        frames = dict(live_frames.get(run_id) or {})
    return jsonify({"devices":[{"device":k, "label":v["label"], "ts":v["ts"]} for k, v in frames.items()]})

@app.route("/live/<run_id>/frame")
@require_auth
def live_frame(run_id):
    if not RUN_ID_RE.match(run_id) or not _can_view_run(run_id): return ("Not found", 404)
    with state_lock:
        f = (live_frames.get(run_id) or {}).get(request.args.get("device") or "")
    if not f: return ("Not found", 404)
    resp = send_file(io.BytesIO(f["pic"]), mimetype=f["mime"], max_age=0)
    resp.headers["Cache-Control"] = "no-store"
    return resp

@app.route("/internal/screenshot/<run_id>", methods=["POST"])
@require_internal
def internal_screenshot(run_id):
    name = _store_screenshot(run_id, request.get_data(cache=False))
    return (jsonify({"file":name}), 200) if name else (jsonify({"error":"Screenshot rejected"}), 400)

@app.route("/agent/complete", methods=["POST"])
@require_auth
def agent_complete():
    data = request.json or {}
    job  = _owned_job(_clip(data.get("run_id"), 32))
    if not job: return jsonify({"error":"No such run for this agent"}), 404
    rid = job["run_id"]
    with state_lock:
        job["status"] = "LIVE_DONE"
        live_frames.pop(rid, None)                 # the live view ends with the device tests
    socketio.emit("live_end", {"run_id":rid})
    try:
        ram = float(data.get("peak_ram") or 0); cpu = float(data.get("peak_cpu") or 0)
    except (TypeError, ValueError):
        ram = cpu = 0.0
    _record_benchmark(rid, ram, cpu, data.get("references"))
    n = data.get("devices_tested") or 0
    emit_console(f"Benchmark for {rid}: {ram:.1f}MB RAM | {cpu:.1f}% CPU")
    system_event(rid, "INFO", f"Physical device tests complete on {n} device(s) — starting static simulation")
    start_static(rid)
    return jsonify({"status":"ok"})

@app.route("/agent/status", methods=["GET"])
@require_auth
def agent_status():
    """For the dashboard: is my agent connected, and which phones does it see?"""
    session = request.user_session; username = session["username"]
    show_all = bool(session["is_admin"]) and request.args.get("all") == "1"
    now = time.time(); out = []
    for a in _online_agents(None if show_all else username):
        out.append({"agent_id":a["agent_id"],"username":a["username"],"hostname":a["hostname"],
                    "platform":a["platform"],"version":a["version"],"busy":a["busy"],
                    "devices":a["devices"],"seen_seconds_ago":round(now - a["last_seen"], 1)})
    with state_lock:
        waiting = [j["run_id"] for j in jobs.values()
                   if j["status"] == "PENDING" and j["username"].lower() == username.lower()]
    return jsonify({"agents":out,"waiting_runs":waiting,"wait_seconds":config.AGENT_WAIT_SECONDS})

# ============================================================
# VIRTUAL PHONE ON THE SERVER  (used from the dashboard, nothing to install)
# ============================================================
def _vphone_token(username):
    token = str(uuid.uuid4())
    _store_session(token, username, False)
    return token

def _drop_token(token):
    con = _db()
    con.execute("DELETE FROM sessions WHERE token=?", (token,))
    con.commit(); con.close()

vphones = server_phones.Manager(
    base_url=config.LOCAL_SERVER_URL,
    notify=lambda event, data: socketio.emit(event, data),
    make_token=_vphone_token, drop_token=_drop_token,
    max_phones=config.VIRTUAL_PHONES, idle_minutes=config.VIRTUAL_IDLE_MINUTES,
    adb_path=config.find_adb())

@app.route("/vphone/status", methods=["GET"])
@require_auth
def vphone_status():
    s = request.user_session
    return jsonify(vphones.status(s["username"], bool(s["is_admin"])))

@app.route("/vphone/start", methods=["POST"])
@require_auth
def vphone_start():
    username = request.user_session["username"]
    ok, msg = vphones.start(username)
    if ok: emit_console(f"[{username}] started a virtual phone on the server.")
    return (jsonify({"ok":True,"msg":msg}), 200) if ok else (jsonify({"error":msg}), 409)

@app.route("/vphone/stop", methods=["POST"])
@require_auth
def vphone_stop():
    username = request.user_session["username"]
    if vphones.stop(username): emit_console(f"[{username}] stopped their virtual phone.")
    return jsonify({"ok":True})

@app.route("/vphone/frame", methods=["GET"])
@require_auth
def vphone_frame():
    phone = vphones.phone_of(request.user_session["username"], viewing=True)
    if not phone or not phone.frame: return ("Not found", 404)
    pic, mime, _ = phone.frame
    resp = send_file(io.BytesIO(pic), mimetype=mime, max_age=0)
    resp.headers["Cache-Control"] = "no-store"
    return resp

@app.route("/vphone/input", methods=["POST"])
@require_auth
def vphone_input():
    phone = vphones.phone_of(request.user_session["username"], viewing=True)
    if not phone: return jsonify({"error":"Start the virtual phone first."}), 409
    err = phone.send_input(request.json or {})
    return (jsonify({"error":err}), 400) if err else jsonify({"ok":True})

@app.route("/vphone/install", methods=["POST"])
@require_admin
def vphone_install():
    ok, msg = vphones.install_sdk()
    if ok: emit_console(f"[ADMIN] {request.user_session['username']} is setting up virtual phones on the server.")
    return (jsonify({"ok":True,"msg":msg}), 200) if ok else (jsonify({"error":msg}), 409)

import atexit
atexit.register(vphones.shutdown)

AGENT_README = """QA AGENT — test APKs on YOUR OWN phone
=======================================

1. On the phone: Settings > About phone > tap "Build number" 7 times,
   then Settings > Developer options > turn on "USB debugging".
2. Plug the phone into this computer. When the phone asks
   "Allow USB debugging?", tap Allow.
3. Start the agent:
      Windows : double-click {windows_start}
      Mac/Linux: sh start_agent.sh
   Keep that window open.
4. Open the QA dashboard ({server}) and upload your APK as usual.
   The tests now run on the phone attached to THIS computer.

{python_note}
If adb is missing the agent offers to download it for you.

NO PHONE? USE THE VIRTUAL PHONE
- Start the agent with no phone plugged in and answer "y" when it asks
  "Use a virtual phone instead?" (or start it with --virtual).
- The first time, it downloads Google's Android emulator and an Android 14 phone image
  from dl.google.com (about 2 GB, once, into the virtual_phone folder next to the agent).
  It shows the sizes and asks before downloading; by agreeing you accept Google's
  Android SDK License (https://developer.android.com/studio/terms).
  Android Studio is NOT needed. If Android Studio's emulator is already installed,
  the agent uses that instead and downloads nothing.
- Needs: ~4 GB free memory while it runs, ~5 GB free disk, and virtualization turned on
  (BIOS: Intel VT-x / AMD-V; Windows: "Windows Hypervisor Platform" feature).
  The agent tells you what to switch on if it is missing.
- The virtual phone runs hidden and stops when the agent stops. Add --show-phone to see
  its window. --no-virtual turns it off again.

LIVE SCREEN
- While a run is going, the dashboard shows the phone's screen about once a second
  (watch only). Start the agent with --no-live to turn this off.

Notes
- This folder is personal: agent_config.json contains your sign-in token. Do not share it.
- The app under test is uninstalled from the phone before and after each run
  (add --keep-app to keep it). Any existing copy of that app on the phone is replaced.
- The agent taps through the app by itself. It never taps buttons such as Delete, Pay,
  Buy, Log out, Send or Share, and it restores the phone's rotation setting afterwards.
- Several phones attached = all are tested in parallel. To pick some: --devices SERIAL1,SERIAL2
"""

AGENT_EXE = os.path.join(config.ROOT, "agent_dist", "qa_agent.exe")

def packaged_agent():
    """(path, state): the Windows .exe if build_agent.bat has produced an up-to-date one."""
    if not os.path.isfile(AGENT_EXE): return None, "missing"
    if os.path.getmtime(AGENT_EXE) < os.path.getmtime(os.path.join(config.ROOT, "qa_agent.py")):
        return None, "stale"
    return AGENT_EXE, "ok"

START_BAT = """@echo off
cd /d "%~dp0"
set PY=python
where python >nul 2>nul || set PY=py -3
%PY% --version >nul 2>nul
if errorlevel 1 (
  echo Python 3.8+ is required. Install it from https://www.python.org/downloads/ ^(tick "Add python.exe to PATH"^) and run this again.
  pause
  exit /b 1
)
%PY% qa_agent.py %*
echo.
pause
"""

START_SH = """#!/bin/sh
cd "$(dirname "$0")"
exec python3 qa_agent.py "$@"
"""

@app.route("/agent/download", methods=["GET"])
@require_auth
def agent_download():
    """A ready-to-run agent, pre-configured for this server and this user."""
    server_url = request.host_url.rstrip("/")
    cfg = {"server":server_url, "token":_agent_token_for(request.user_session),
           "agent_id":uuid.uuid4().hex[:12]}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        exe, _ = packaged_agent()
        z.write(os.path.join(config.ROOT,"qa_agent.py"), "qa_agent/qa_agent.py")
        z.writestr("qa_agent/agent_config.json", json.dumps(cfg, indent=2))
        if exe: z.write(exe, "qa_agent/qa_agent.exe")
        else:   z.writestr("qa_agent/start_agent.bat", START_BAT.replace("\n", "\r\n"))
        info = zipfile.ZipInfo("qa_agent/start_agent.sh"); info.external_attr = 0o755 << 16
        z.writestr(info, START_SH)
        readme = AGENT_README.format(
            server=server_url,
            windows_start="qa_agent.exe" if exe else "start_agent.bat",
            python_note=("Windows needs nothing installed. Mac/Linux need Python 3.8+." if exe else
                         "Needs Python 3.8+ (https://www.python.org/downloads/ — tick \"Add to PATH\")."))
        z.writestr("qa_agent/README.txt", readme.replace("\n", "\r\n"))
    buf.seek(0)
    emit_console(f"[{request.user_session['username']}] downloaded the QA Agent.")
    return send_file(buf, mimetype="application/zip", as_attachment=True, download_name="qa_agent.zip")


# ============================================================
# MAIN ROUTES
# ============================================================

@app.route("/")
def index(): return render_template("index.html")

def check_apk_upload(path, filename):
    """
    None when the file is a single installable APK, else a message saying what it is and
    what to upload instead. Runs before the upload is queued or counted as a trial.
    """
    name = (filename or "").lower()
    convert = ("Convert it to a single universal APK first (for example with bundletool: "
               "build-apks --mode=universal), or ask the developer for a universal APK.")
    if not zipfile.is_zipfile(path):
        with open(path, "rb") as f:
            starts_like_zip = f.read(2) == b"PK"
        if starts_like_zip:
            return f"'{filename}' is damaged or incomplete (the download may have been cut off). Get the APK again and re-upload it."
        return f"'{filename}' is not an APK file (an APK is a zip archive). Upload the app's .apk file."
    try:
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
    except zipfile.BadZipFile:
        return f"'{filename}' is damaged or incomplete. Download the APK again and re-upload it."
    if "BundleConfig.pb" in names or "base/manifest/AndroidManifest.xml" in names or name.endswith(".aab"):
        return f"'{filename}' is an Android App Bundle (.aab), which phones cannot install directly. " + convert
    if any(n.lower().endswith(".apk") for n in names) or name.endswith((".xapk", ".apks", ".apkm")):
        return (f"'{filename}' is a bundle of several APKs (.xapk / .apks / .apkm), not one APK. " + convert)
    if "AndroidManifest.xml" not in names:
        return f"'{filename}' is a zip file but not an Android app (it has no AndroidManifest.xml)."
    try:
        a = APK(path)
        ns = "{http://schemas.android.com/apk/res/android}"
        manifest = a.get_android_manifest_xml()
        if manifest.get("split"):
            return (f"'{filename}' is only one part of a split app (split '{manifest.get('split')}'), "
                    f"not the app itself. " + convert)
        app_el = manifest.find("application")
        if (manifest.get(f"{ns}isSplitRequired") == "true"
                or (app_el is not None and app_el.get(f"{ns}isSplitRequired") == "true")
                or manifest.get(f"{ns}requiredSplitTypes")):
            return (f"'{filename}' is the base part of a split app and will not install without its other "
                    f"parts. " + convert)
        if not a.get_package():
            return f"'{filename}' has no package name, so it cannot be installed."
    except Exception as e:
        return f"'{filename}' could not be read as an Android app ({type(e).__name__}). Check that the file is a valid APK."
    return None


@app.route("/run", methods=["POST"])
@require_auth
def run_pipeline():
    session = request.user_session; username = session["username"]
    limit = _get_daily_limit(username); used = _get_usage_today(username)
    if used >= limit:
        return jsonify({"error":"Daily trial limit reached.","limit":limit,"used":used,
                        "trials_left":0,"hint":"Contact admin to increase limit."}), 429
    apk = request.files.get("apk")
    if not apk: return jsonify({"error":"No APK file provided"}), 400
    privacy_url = (request.form.get("privacy_url") or "").strip()
    bad_url = play_policy.check_url(privacy_url)
    if bad_url: return jsonify({"error":bad_url}), 400
    asked = request.form.get("checks")         # "phone", "policy" or "phone,policy" (missing: both)
    asked = {c.strip() for c in (asked if asked is not None else "phone,policy").split(",") if c.strip()}
    checks = {"phone": "phone" in asked, "policy": "policy" in asked and play_policy.enabled()}
    if not (checks["phone"] or checks["policy"]):
        return jsonify({"error": "Choose at least one check: the phone test or the Google Play policy check."}), 400
    run_id    = str(uuid.uuid4())[:8]
    save_path = os.path.join(BASE, f"raw_{run_id}.apk")
    apk_name  = apk.filename or "unknown.apk"
    apk.save(save_path)
    problem = check_apk_upload(save_path, apk_name)
    if problem:                                     # refused: no run, no trial used
        try: os.remove(save_path)
        except OSError: pass
        return jsonify({"error":problem}), 400
    _record_run(run_id, username, apk_name, ",".join(k for k in ("phone", "policy") if checks[k]))
    _increment_usage(username)
    depth   = (request.form.get("depth") or "standard").lower()
    options = {"explore_steps": {"quick":0, "standard":150, "deep":400}.get(depth, 150),
               "activity_scan": True,
               "manual_setup_seconds": 60 if request.form.get("manual_setup") in ("1","on","true") else 0,
               "privacy_url": privacy_url, "checks": checks}
    task_queue.put({"run_id":run_id,"save_path":save_path,"username":username,"apk_name":apk_name,
                    "options":options})
    new_used = _get_usage_today(username)
    emit_console(f"[{username}] Run {run_id} queued ({apk_name}) | Trials: {new_used}/{limit}")
    return jsonify({"status":"QUEUED","id":run_id,"queue_pos":task_queue.qsize(),
                    "trials_used":new_used,"trials_left":max(0,limit-new_used),
                    "apk_name":apk_name})

@app.route("/receive_data/",methods=["POST"])
@app.route("/receive_data", methods=["POST"])
@app.route("/event",        methods=["POST"])
@require_internal
def receive_event(): return receive_event_logic(request.json)

def receive_event_logic(data):
    run_id = data.get("run_id")
    if run_id:
        if run_id not in run_data_store: run_data_store[run_id] = []
        run_data_store[run_id].append(data)

        # Update crash/risk/stable counters in run_metadata
        status = data.get("status","")
        bucket = _classify_event_status(status)
        skip_keywords = ("TESTING","INFO","START","BUSY","SKIPPED","QUEUED","FILTER","POLICY")
        is_countable  = data.get("type") in ("LIVE","PREDICTION") and \
                        not any(k in status.upper() for k in skip_keywords)
        if is_countable and bucket:
            _update_run_counters(run_id, bucket)

        if data.get("status") == "DONE":
            with open(os.path.join(BASE, f"report_{run_id}.json"),"w") as f:
                json.dump(run_data_store[run_id], f)
            _mark_run_complete(run_id)
            completed_runs.add(run_id)

    socketio.emit("update", data)
    return {"status":"ok"}

@app.route("/event_batch", methods=["POST"])
@require_internal
def receive_batch():
    data = request.json; run_id = data.get("run_id"); events = data.get("events",[])
    for event in events:
        event["run_id"] = run_id; receive_event_logic(event)
    return {"status":"ok"}

@app.route("/download/<run_id>")
@require_auth
def download_report(run_id):
    session  = request.user_session
    username = session["username"]
    is_admin = bool(session["is_admin"])
    if not is_admin:
        con = _db()
        row = con.execute("SELECT username FROM run_owners WHERE run_id=?", (run_id,)).fetchone()
        con.close()
        if not row or row["username"] != username:
            return jsonify({"error":"Access denied"}), 403
    p = os.path.join(BASE, f"report_{run_id}.json")
    return send_file(p, as_attachment=True) if os.path.exists(p) else ("Not found", 404)

def _can_view_run(run_id):
    session = request.user_session
    if session["is_admin"]: return True
    con = _db()
    row = con.execute("SELECT username FROM run_owners WHERE run_id=?", (run_id,)).fetchone()
    con.close()
    return bool(row) and row["username"].lower() == session["username"].lower()

@app.route("/shot/<run_id>/<name>")
@require_auth
def serve_screenshot(run_id, name):
    if not RUN_ID_RE.match(run_id) or not SHOT_NAME_RE.match(name) or not _can_view_run(run_id):
        return ("Not found", 404)
    path = os.path.join(BASE, f"shots_{run_id}", name)
    return send_file(path, max_age=3600) if os.path.exists(path) else ("Not found", 404)

def _run_events(run_id):
    events = run_data_store.get(run_id)
    if events: return list(events)
    path = os.path.join(BASE, f"report_{run_id}.json")
    if os.path.exists(path):
        try:
            with open(path, "r") as f: return json.load(f)
        except Exception:
            pass
    return []

@app.route("/run_events/<run_id>")
@require_auth
def my_run_events(run_id):
    """A run's result rows, so the dashboard can show them again after a page reload."""
    if not RUN_ID_RE.match(run_id) or not _can_view_run(run_id):
        return jsonify({"error": "Run not found"}), 404
    events = [e for e in _run_events(run_id) if e.get("type") != "POLICY"]
    # Keep every real-device and system row; only the oldest forecasts are dropped past the cap.
    if len(events) > 1200:
        keep_pred = 1200 - sum(1 for e in events if e.get("type") != "PREDICTION")
        pred_idx = [i for i, e in enumerate(events) if e.get("type") == "PREDICTION"]
        drop = set(pred_idx[:max(0, len(pred_idx) - max(0, keep_pred))])
        events = [e for i, e in enumerate(events) if i not in drop]
    return jsonify(events)

_BUCKET_CLASS = {"crash":"bad", "risk":"warn", "stable":"good", None:"info"}

def build_report(run_id):
    """Condenses a run's raw events into what a QA lead wants to read."""
    events = _run_events(run_id)
    con = _db()
    meta = con.execute("SELECT * FROM run_metadata WHERE run_id=?", (run_id,)).fetchone()
    con.close()
    def row(e):
        r = dict(e); r["cls"] = _BUCKET_CLASS[_classify_event_status(e.get("status",""))]; return r
    live     = [row(e) for e in events if e.get("type") == "LIVE"]
    system   = [row(e) for e in events if e.get("type") == "SYSTEM" and e.get("status") != "DONE"]
    preds    = [e for e in events if e.get("type") == "PREDICTION"]
    done     = any(e.get("status") == "DONE" for e in events)
    final    = [e for e in live if not any(k in e.get("status","").upper()
                                           for k in ("TESTING","BUSY","INFO","SKIPPED"))]
    problems = [e for e in final if e["cls"] == "bad" or "ANR" in e.get("status","").upper()]
    hard     = [e for e in problems if e.get("check") != "activity"]
    direct   = [e for e in problems if e.get("check") == "activity"]
    warnings = [e for e in final if e["cls"] == "warn" and e not in problems]
    screens  = [e for e in live if e.get("check") == "screen"]
    lifecycle = [e for e in final if e.get("check") in ("cold_start","rotation","resume")]
    scan     = [e for e in final if e.get("check") == "activity"]
    install  = [e for e in final if e.get("check") == "install"]

    devices = OrderedDict()
    for e in live:
        d = devices.setdefault(e.get("device","device"), {"name":e.get("device","device"), "screens":0,
                               "taps":0, "seconds":0, "problems":0, "cold_start_ms":None, "shots":[]})
        m = e.get("metrics") or {}
        if e.get("check") == "cold_start" and m.get("cold_start_ms"): d["cold_start_ms"] = m["cold_start_ms"]
        if e.get("check") == "explore_summary":
            d["screens"] = m.get("screens", 0); d["taps"] = m.get("taps", 0); d["seconds"] = m.get("seconds", 0)
        if e.get("check") == "screen": d["shots"].append(e)
    for e in problems:
        if e.get("device") in devices: devices[e["device"]]["problems"] += 1

    play = _play_section(run_id)
    play_blockers = (play or {}).get("counts", {}).get("BLOCK", 0)
    checks = _run_checks(run_id)
    if not checks["phone"]:
        pv = (play or {}).get("verdict")
        n = (play or {}).get("counts") or {}
        verdict = {"BLOCK": ("GOOGLE PLAY: BLOCK", "bad", f"{n.get('BLOCK', 0)} Google Play blocker(s): "
                                                        "the app is likely to be rejected."),
                   "WARN":  ("GOOGLE PLAY: WARN", "warn", f"No blockers, {n.get('WARN', 0)} warning(s) to review."),
                   "PASS":  ("GOOGLE PLAY: PASS", "good", "No Google Play policy problems found in the build.")
                   }.get(pv, ("NOT CHECKED", "info", "The Google Play policy check did not finish."))
    elif hard:
        verdict = ("FAIL", "bad", f"{len(hard)} problem(s) found on a test phone.")
    elif not live:
        verdict = ("NOT TESTED ON A DEVICE", "info",
                   "No phone took part in this run — only the policy audit and the compatibility simulation ran.")
    elif direct:
        verdict = ("NEEDS REVIEW", "warn",
                   f"Normal use was clean, but {len(direct)} screen(s) crashed when opened on their own. "
                   "That can be expected for screens that need data from a previous screen.")
    elif warnings or play_blockers:
        verdict = ("PASS WITH WARNINGS", "warn",
                   f"No crashes. {len(warnings)} warning(s)" +
                   (f", {play_blockers} Google Play policy blocker(s)." if play_blockers else "."))
    else:
        verdict = ("PASS", "good", "No crashes, freezes or warnings on the tested device(s).")

    counts = Counter(e.get("status","?") for e in preds)
    total  = len(preds) or 1
    examples = {}
    for e in preds:
        st = e.get("status","?")
        if _classify_event_status(st) != "stable" and len(examples.setdefault(st, [])) < 6:
            examples[st].append(e.get("device",""))
    compat = [{"status":st, "count":n, "pct":round(n*100.0/total, 1),
               "cls":_BUCKET_CLASS[_classify_event_status(st)], "examples":examples.get(st, []),
               "note":next((e.get("note","") for e in preds if e.get("status") == st), "")}
              for st, n in counts.most_common()]
    with state_lock: bench = dict(benchmarks.get(run_id) or {})
    return {"run_id":run_id, "meta":dict(meta) if meta else {}, "done":done, "verdict":verdict,
            "devices":list(devices.values()), "hard":hard, "direct":direct, "warnings":warnings,
            "screens":screens, "lifecycle":lifecycle, "scan":scan, "install":install, "system":system,
            "play":play, "checks":checks,
            "compat":compat, "compat_total":len(preds), "bench":bench,
            "compat_scope":next((e.get("note","") for e in events
                                 if e.get("activity") == "SIMULATION SCOPE"), "")}

def _play_section(run_id):
    """The Google Play policy check, shaped for report.html (None when it did not run)."""
    rep = play_policy.load(run_id)
    if not rep:
        return None
    order = {"BLOCK": 0, "WARN": 1, "REVIEW": 2, "INFO": 3}
    cls = {"BLOCK": "bad", "WARN": "warn"}
    findings = sorted(rep.get("findings") or [], key=lambda f: order.get(f.get("severity"), 9))
    for f in findings:
        f["cls"] = cls.get(f.get("severity"), "info")
    cov = rep.get("coverage") or {}
    verdict = rep.get("verdict", "?")
    return {"verdict":verdict, "cls":{"BLOCK":"bad", "WARN":"warn", "PASS":"good"}.get(verdict, "info"),
            "counts":rep.get("counts") or {}, "findings":findings, "summary":play_policy.summary_line(rep),
            "policies":cov.get("policies"), "cov":cov.get("counts") or {},
            "verified":cov.get("last_verified") or "", "rulebook":rep.get("rulebook_version") or "",
            "privacy":rep.get("qa_privacy_url") or {}}

@app.route("/play_policy/<run_id>")
@require_auth
def play_policy_card(run_id):
    """The Google Play policy card and the run summary on the dashboard (both reload with the page)."""
    if not RUN_ID_RE.match(run_id) or not _can_view_run(run_id):
        return jsonify({"error": "Run not found"}), 404
    con = _db()
    row = con.execute("""SELECT apk_name, run_status, crash_count, risk_count, stable_count
                         FROM run_metadata WHERE run_id=?""", (run_id,)).fetchone()
    con.close()
    run = {"checks": _run_checks(run_id), "apk_name": row["apk_name"] if row else "",
           "status": row["run_status"] if row else "",
           "crash": row["crash_count"] if row else 0, "risk": row["risk_count"] if row else 0,
           "stable": row["stable_count"] if row else 0}
    if not run["checks"]["policy"]:
        return jsonify({"state": "skipped", "run": run})
    rep = play_policy.load(run_id)
    upload = os.path.join(BASE, f"raw_{run_id}.apk")
    if rep is None and (not os.path.exists(upload) or time.time() - os.path.getmtime(upload) > 900):
        return jsonify({"state": "none", "run": run})   # an older run, or one from before the check existed
    return jsonify(dict(play_policy.card(rep), run=run))

@app.route("/report/<run_id>")
@require_auth
def view_report(run_id):
    """Readable pass/fail report for a run (print it to PDF to share)."""
    if not RUN_ID_RE.match(run_id) or not _can_view_run(run_id):
        return ("Report not found", 404)
    token = request.headers.get("X-Auth-Token") or request.args.get("token")
    return render_template("report.html", r=build_report(run_id), token=token,
                           generated=datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"))

if __name__ == "__main__":
    ok, report = config.preflight()
    print("\n=== QA Automation Server ===")
    print(report)
    if not ok:
        print("\n  Some tools are missing — APK patching will fail until they are installed (see above).")
    print("\n  Dashboard (this machine):  " + config.LOCAL_SERVER_URL)
    for ip in config.lan_addresses():
        print(f"  Dashboard (for testers):   http://{ip}:{config.PORT}")
    print("  Testers sign in, click 'Download my QA Agent', run it and plug in their phone.")
    print("  Agent download: " + {"ok": "includes qa_agent.exe (testers need no Python)",
                                 "stale": "qa_agent.exe is OLDER than qa_agent.py - run build_agent.bat; "
                                          "shipping the Python version meanwhile",
                                 "missing": "Python version (run build_agent.bat to ship a standalone .exe)"
                                 }[packaged_agent()[1]])
    print("  Device mode: " + ("tester agents, falling back to phones on this server"
                               if config.SERVER_DEVICES else "tester agents only") + "\n")
    socketio.run(app, host=config.HOST, port=config.PORT, allow_unsafe_werkzeug=True)
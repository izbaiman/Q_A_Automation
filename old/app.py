import os, sys, uuid, subprocess, json, threading, queue, shutil, sqlite3
import xml.etree.ElementTree as ET
from datetime import date, datetime
from functools import wraps

from flask import Flask, request, jsonify, render_template, send_file, g
from flask_socketio import SocketIO
from androguard.misc import AnalyzeAPK
import requests
from intent_utils import detect_intent_extras

os.environ["PYTHONUTF8"] = "1"

JAVA_BIN     = r"C:\Users\izba_iman\AppData\Local\Programs\Microsoft\jdk-17.0.13.11-hotspot\bin\java.exe"
APKTOOL_JAR  = r"C:\Users\izba_iman\PycharmProjects\PythonProject3\apktool_2.12.1.jar"
SIGNER_JAR   = r"C:\Users\izba_iman\PycharmProjects\PythonProject3\uber-apk-signer-1.3.0.jar"
BASE         = r"C:\qa_ws"
DB_PATH      = os.path.join(BASE, "qa_users.db")
os.makedirs(BASE, exist_ok=True)

HRANGO_LOGIN_URL     = "http://app.hrango.com:7154/api/User/Login"
ADMIN_USERNAMES      = {"admin", "izba_iman@topedgetechnologies.com","shahkar_raza@topedgetechnologies.com"}
DEFAULT_DAILY_TRIALS = 2
PIPELINE_TIMEOUT_SECONDS = 600

app      = Flask(__name__)
socketio = SocketIO(app, cors_allowed_origins="*")
task_queue     = queue.Queue()
run_data_store = {}
benchmarks     = {}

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

def _record_run(run_id, username, apk_name="unknown.apk"):
    """Store run ownership + initial metadata row."""
    con = _db()
    now = datetime.utcnow().isoformat()
    con.execute("INSERT INTO run_owners (run_id,username,created_at) VALUES(?,?,?)",
        (run_id, username, now))
    con.execute("""INSERT OR REPLACE INTO run_metadata
        (run_id, username, apk_name, run_status, created_at)
        VALUES (?, ?, ?, 'RUNNING', ?)""",
        (run_id, username, apk_name, now))
    con.commit(); con.close()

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
                             "INCOMPATIBLE", "LOW RAM", "VIOLATION")):
        return "crash"
    if any(k in s for k in ("ANR", "LAG", "WARNING", "RISK", "DRAIN",
                             "GC", "STUTTER", "FREEZE", "THERMAL", "MISSING")):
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
    is_admin = username.lower() in ADMIN_USERNAMES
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
    rows  = con.execute("""SELECT s.username, s.is_admin,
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
    subprocess.run([JAVA_BIN,"-jar",SIGNER_JAR,"--apks",out_dir,"--allowResign"], capture_output=True)
    try:
        final_apk = next(os.path.join(out_dir,f) for f in os.listdir(out_dir) if "debugSigned" in f)
        return final_apk, pkg, activities
    except: return apk_path, pkg, activities


# ============================================================
# POLICY CHECKER
# ============================================================

def check_policy_violations(apk_path, andro_obj, workdir):
    a = andro_obj; results = []
    DANGEROUS = {"READ_CONTACTS","WRITE_CONTACTS","READ_CALL_LOG","PROCESS_OUTGOING_CALLS",
        "READ_SMS","RECEIVE_SMS","SEND_SMS","RECORD_AUDIO","CAMERA",
        "ACCESS_FINE_LOCATION","ACCESS_COARSE_LOCATION","READ_EXTERNAL_STORAGE",
        "WRITE_EXTERNAL_STORAGE","GET_ACCOUNTS","READ_PHONE_STATE","CALL_PHONE",
        "USE_BIOMETRIC","BODY_SENSORS","ACTIVITY_RECOGNITION"}
    perms = list(a.get_permissions())
    dangerous_found = [p for p in perms if p.split(".")[-1] in DANGEROUS]
    results.append({"type":"DANGEROUS_PERMISSIONS",
        "status":"⚠️ RISK" if dangerous_found else "✅ OK",
        "note": (f"{len(dangerous_found)} dangerous permission(s): " +
                 ", ".join(p.split(".")[-1] for p in dangerous_found))
                if dangerous_found else f"No dangerous permissions ({len(perms)} total)"})
    try:
        target_sdk = int(a.get_target_sdk_version() or 28)
        mb = a.get_android_manifest_axml().get_xml()
        ms = mb.decode("utf-8",errors="replace") if isinstance(mb,bytes) else str(mb)
        cleartext = "cleartextTrafficPermitted" in ms or "usesCleartextTraffic" in ms or target_sdk < 28
        results.append({"type":"CLEARTEXT_TRAFFIC",
            "status":"❌ VIOLATION" if cleartext else "✅ OK",
            "note": f"Cleartext HTTP allowed (targetSDK={target_sdk})" if cleartext
                    else "HTTPS enforced"})
    except Exception as e:
        results.append({"type":"CLEARTEXT_TRAFFIC","status":"⚠️ ERROR","note":str(e)})
    try:
        exported_acts = []
        mp = os.path.join(workdir,"AndroidManifest.xml")
        if os.path.exists(mp):
            tree = ET.parse(mp); root = tree.getroot()
            ns = "{http://schemas.android.com/apk/res/android}"
            for act in root.findall(".//activity"):
                if act.get(f"{ns}exported","").lower() == "true":
                    name = act.get(f"{ns}name","")
                    if name: exported_acts.append(name.split(".")[-1])
        results.append({"type":"EXPORTED_ACTIVITIES",
            "status":"⚠️ RISK" if len(exported_acts)>5 else "✅ OK",
            "note": f"{len(exported_acts)} exported activities" +
                    (": " + ", ".join(exported_acts[:5]) if exported_acts else "")})
    except Exception as e:
        results.append({"type":"EXPORTED_ACTIVITIES","status":"⚠️ ERROR","note":str(e)})
    try:
        mb = a.get_android_manifest_axml().get_xml()
        ms = mb.decode("utf-8",errors="replace") if isinstance(mb,bytes) else str(mb)
        backup = "allowBackup=\"true\"" in ms or "allowBackup" not in ms
        results.append({"type":"BACKUP_FLAG",
            "status":"⚠️ RISK" if backup else "✅ OK",
            "note":"allowBackup=true — data extractable via ADB" if backup
                  else "Backup disabled"})
    except Exception as e:
        results.append({"type":"BACKUP_FLAG","status":"⚠️ ERROR","note":str(e)})
    try:
        mb = a.get_android_manifest_axml().get_xml()
        ms = mb.decode("utf-8",errors="replace") if isinstance(mb,bytes) else str(mb)
        debuggable = "debuggable=\"true\"" in ms
        results.append({"type":"DEBUGGABLE_FLAG",
            "status":"❌ VIOLATION" if debuggable else "✅ OK",
            "note":"debuggable=true in production!" if debuggable
                  else "Not debuggable — safe"})
    except Exception as e:
        results.append({"type":"DEBUGGABLE_FLAG","status":"⚠️ ERROR","note":str(e)})
    try:
        mb = a.get_android_manifest_axml().get_xml()
        ms = mb.decode("utf-8",errors="replace") if isinstance(mb,bytes) else str(mb)
        has_nsc = "networkSecurityConfig" in ms
        results.append({"type":"NETWORK_SECURITY_CONFIG",
            "status":"✅ OK" if has_nsc else "⚠️ MISSING",
            "note":"Network Security Config present" if has_nsc
                  else "No Network Security Config found"})
    except Exception as e:
        results.append({"type":"NETWORK_SECURITY_CONFIG","status":"⚠️ ERROR","note":str(e)})
    return results


# ============================================================
# BENCHMARK RECEIVER
# ============================================================

@app.route("/benchmark", methods=["POST"])
def receive_benchmark():
    data = request.json; rid = data["run_id"]
    if rid not in benchmarks: benchmarks[rid] = {"ram":0,"cpu":0}
    if data["peak_ram"] > benchmarks[rid]["ram"]: benchmarks[rid]["ram"] = data["peak_ram"]
    if data["peak_cpu"] > benchmarks[rid]["cpu"]: benchmarks[rid]["cpu"] = data["peak_cpu"]
    emit_console(f"Benchmark Updated for {rid}: {benchmarks[rid]['ram']:.1f}MB RAM | {benchmarks[rid]['cpu']:.1f}% CPU")
    apk_path = os.path.join(BASE, f"raw_{rid}.apk")
    work_out = os.path.join(BASE, f"out_{rid}")
    if os.path.exists(work_out):
        candidates = [f for f in os.listdir(work_out) if "debugSigned" in f]
        if candidates: apk_path = os.path.join(work_out, candidates[0])
    subprocess.Popen([sys.executable,"static_worker.py",apk_path,rid,
        str(benchmarks[rid]["ram"]), str(benchmarks[rid]["cpu"])])
    return {"status":"ok"}


# ============================================================
# BACKGROUND PIPELINE WORKER
# ============================================================

def background_worker():
    while True:
        task_data = task_queue.get()
        run_id    = task_data["run_id"]
        save_path = task_data["save_path"]
        emit_console(f"Processing Run ID: {run_id}")
        result_holder = {}
        def run_pipeline_task():
            try:
                patched_apk, pkg, activities = patch_apk(save_path, run_id)
                # Persist package info to run_metadata
                _update_run_pkg(run_id, pkg, len(activities))
                work_folder = os.path.join(BASE, f"work_{run_id}")
                emit_console("Analyzing APK structure...")
                a, d, dx = AnalyzeAPK(patched_apk)
                emit_console("Auditing Policies...")
                policy_results = check_policy_violations(patched_apk, a, work_folder)
                for report in policy_results:
                    receive_event_logic({"run_id":run_id,"type":"POLICY","device":"POLICY_ENGINE",
                        "activity":report["type"],"status":report["status"],"note":report["note"]})
                if activities:
                    emit_console("Live profiling started. Static simulation will trigger after benchmarks.")
                    extras = detect_intent_extras(os.path.join(work_folder,"smali"))
                    meta   = {"pkg":pkg,"activities":activities,"run_id":run_id,
                               "min_sdk":a.get_min_sdk_version(),"intent_extras":extras}
                    subprocess.Popen([sys.executable,"live_worker.py",patched_apk,json.dumps(meta)])
                result_holder["ok"] = True
            except Exception as e:
                emit_console(f"PIPELINE ERROR: {e}")
                result_holder["error"] = str(e)
        t = threading.Thread(target=run_pipeline_task, daemon=True)
        t.start(); t.join(timeout=PIPELINE_TIMEOUT_SECONDS)
        if t.is_alive():
            emit_console(f"[WARNING] Run {run_id} timed out after {PIPELINE_TIMEOUT_SECONDS}s — releasing queue.")
        task_queue.task_done()

threading.Thread(target=background_worker, daemon=True).start()


# ============================================================
# MAIN ROUTES
# ============================================================

@app.route("/")
def index(): return render_template("index.html")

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
    run_id    = str(uuid.uuid4())[:8]
    save_path = os.path.join(BASE, f"raw_{run_id}.apk")
    apk_name  = apk.filename or "unknown.apk"
    apk.save(save_path)
    _record_run(run_id, username, apk_name)
    _increment_usage(username)
    task_queue.put({"run_id":run_id,"save_path":save_path})
    new_used = _get_usage_today(username)
    emit_console(f"[{username}] Run {run_id} queued ({apk_name}) | Trials: {new_used}/{limit}")
    return jsonify({"status":"QUEUED","id":run_id,"queue_pos":task_queue.qsize(),
                    "trials_used":new_used,"trials_left":max(0,limit-new_used),
                    "apk_name":apk_name})

@app.route("/receive_data/",methods=["POST"])
@app.route("/receive_data", methods=["POST"])
@app.route("/event",        methods=["POST"])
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

    socketio.emit("update", data)
    return {"status":"ok"}

@app.route("/event_batch", methods=["POST"])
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

if __name__ == "__main__":
    socketio.run(app, host="192.168.92.71", port=5000, allow_unsafe_werkzeug=True)

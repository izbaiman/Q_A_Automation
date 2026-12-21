"""
Virtual phones that run ON THE QA SERVER and are used from the dashboard.

A tester clicks "Start virtual phone" in the browser: the server boots a fresh Android phone
(Google's emulator engine, no Android Studio), shows its screen in the dashboard, passes the
tester's taps, swipes, keys and typing to it, and runs that tester's test runs on it through a
built-in QA Agent. Testers install nothing.

Every session starts from the same clean phone (a snapshot saved after the very first boot) and
nothing is kept when it stops, so one tester never sees another tester's apps or sign-ins.
"""
import io
import os
import re
import threading
import time

import qa_agent as qa

FRAME_FAST = 0.6          # seconds between screen pictures while someone is watching
FRAME_SLOW = 4.0          # ... while nobody is
WATCH_SECONDS = 15        # a viewer counts as watching this long after their last picture request
FIRST_PORT = 5600         # emulator-5600, emulator-5602, ...  (clear of Android Studio's 5554 and the agent's 5580)

KEYS = {"back": "KEYCODE_BACK", "home": "KEYCODE_HOME", "recents": "KEYCODE_APP_SWITCH",
        "enter": "KEYCODE_ENTER", "delete": "KEYCODE_DEL", "volume_up": "KEYCODE_VOLUME_UP",
        "volume_down": "KEYCODE_VOLUME_DOWN", "power": "KEYCODE_POWER"}


def _to_jpeg(png):
    """(bytes, mime, width, height) of a screen picture, shrunk for the browser."""
    try:
        from PIL import Image
        img = Image.open(io.BytesIO(png))
        w, h = img.size
        img = img.convert("RGB")
        img.thumbnail((540, 1200))
        buf = io.BytesIO()
        img.save(buf, "JPEG", quality=72)
        return buf.getvalue(), "image/jpeg", w, h
    except Exception:
        # Without Pillow: read the size from the PNG header and send it as it is.
        w = int.from_bytes(png[16:20], "big") if len(png) > 24 else 1080
        h = int.from_bytes(png[20:24], "big") if len(png) > 24 else 2400
        return png, "image/png", w, h


class Phone:
    """One virtual phone, lent to one tester."""

    def __init__(self, manager, slot, username):
        self.m = manager
        self.slot = slot
        self.username = username
        self.state = "starting"            # starting | ready | stopping | failed
        self.msg = "Preparing the virtual phone..."
        self.started = time.time()
        self.ready_at = None
        self.last_action = time.time()
        self.last_view = time.time()
        self.frame = None                  # (bytes, mime, ts)
        self.size = (1080, 2400)           # current screen size in pixels (changes with rotation)
        self.stop_evt = threading.Event()
        self.kick = threading.Event()      # take the next picture right away
        self.vp = qa.VirtualPhone(manager.adb, port=FIRST_PORT + 2 * slot,
                                  name=f"QA_Server_Phone_{slot + 1}", clean=True)
        self.serial = self.vp.serial
        self.agent = None
        self.token = None
        threading.Thread(target=self._life, daemon=True, name=f"vphone-{slot + 1}").start()

    # ---------------------------------------------------------------- life
    def _fail(self, msg):
        self.state, self.msg = "failed", msg
        qa.log(f"[virtual phone {self.slot + 1}] {msg}")
        self.m.changed(self)

    def _life(self):
        try:
            if not self.vp.available():
                return self._fail("The virtual phone is not set up on this server yet.")
            problem = self.vp.acceleration_problem()
            if problem:
                return self._fail("This server cannot run a virtual phone: " + problem.replace("\n", " "))
            self.m.changed(self)
            watcher = threading.Thread(target=self._follow_status, daemon=True)
            watcher.start()
            if self.stop_evt.is_set():
                return
            if self.vp.running():                      # left over from a server that was closed abruptly
                self.msg = "Closing a phone left over from before..."
                self.m.adb.run(self.serial, ["emu", "kill"], timeout=20)
                for _ in range(30):
                    if not self.vp.running():
                        break
                    time.sleep(1)
            if not self.vp.start(wait_seconds=600):
                if self.stop_evt.is_set():                     # the tester pressed Stop while it booted
                    return
                return self._fail(self.vp.status or "The virtual phone did not start.")
            if self.stop_evt.is_set():
                self.vp.stop()
                return
            # A built-in QA Agent gives this tester's runs to this phone, exactly like a tester's own agent.
            self.token = self.m.make_token(self.username)
            server = qa.Server(self.m.base_url, self.token, agent_id=f"vphone-{self.slot + 1}")
            self.agent = qa.Agent(server, self.m.adb, only_serials=[self.serial], live=False,
                                  hostname="QA server (virtual phone)")
            threading.Thread(target=self.agent.run_forever, daemon=True).start()
            self.state, self.ready_at = "ready", time.time()
            self.msg = "Ready. Click the screen to tap, drag to swipe."
            self.m.changed(self)
            self._frames()
        except Exception as e:
            self._fail(f"Virtual phone error: {type(e).__name__}: {e}")
        finally:
            self._shutdown()

    def _follow_status(self):
        last = None
        while self.state == "starting" and not self.stop_evt.is_set():
            if self.vp.status and self.vp.status != last:
                last = self.msg = self.vp.status
                self.m.changed(self)
            time.sleep(1)

    def _frames(self):
        while not self.stop_evt.is_set():
            started = time.time()
            if self.vp.proc and self.vp.proc.poll() is not None:
                return self._fail("The virtual phone closed unexpectedly. Start it again.")
            png = self.m.adb.screencap(self.serial)
            if png:
                pic, mime, w, h = _to_jpeg(png)
                self.size = (w, h)
                self.frame = (pic, mime, time.time())
                self.m.notify("vphone_frame", {"user": self.username, "ts": self.frame[2]})
            idle = time.time() - max(self.last_action, self.last_view)
            busy = bool(self.agent and self.agent.busy_run)
            if not busy and idle > self.m.idle_minutes * 60:
                self.msg = f"Stopped after {self.m.idle_minutes} minute{'' if self.m.idle_minutes == 1 else 's'} without use."
                qa.log(f"[virtual phone {self.slot + 1}] {self.msg}")
                return
            watched = time.time() - self.last_view < WATCH_SECONDS
            wait = (FRAME_FAST if watched else FRAME_SLOW) - (time.time() - started)
            self.kick.wait(max(0.05, wait))
            self.kick.clear()

    def _shutdown(self):
        if self.agent:
            self.agent.stop.set()
        if self.state != "failed":
            self.state = "stopping"
            self.m.changed(self)
        try:
            self.vp.stop()
        except Exception:
            pass
        if self.token:
            self.m.drop_token(self.token)
        self.m.release(self)

    def stop(self):
        self.msg = "Stopping..."
        self.stop_evt.set()
        self.kick.set()
        if self.state == "starting" and self.vp.proc and self.vp.proc.poll() is None:
            self.vp.proc.kill()                                # no need to wait for the boot to finish

    # --------------------------------------------------------------- input
    def _xy(self, fx, fy):
        w, h = self.size
        fx = min(max(float(fx), 0.0), 1.0)
        fy = min(max(float(fy), 0.0), 1.0)
        return int(fx * (w - 1)), int(fy * (h - 1))

    def send_input(self, data):
        """Tap, swipe, key or text from the dashboard. Returns an error text, or None."""
        if self.state != "ready":
            return "The virtual phone is not ready yet."
        kind = data.get("type")
        self.last_action = time.time()
        try:
            if kind == "tap":
                x, y = self._xy(data["x"], data["y"])
                self.m.adb.shell(self.serial, f"input tap {x} {y}", timeout=15)
            elif kind == "swipe":
                x1, y1 = self._xy(data["x1"], data["y1"])
                x2, y2 = self._xy(data["x2"], data["y2"])
                ms = min(max(int(data.get("ms") or 300), 60), 2000)
                self.m.adb.shell(self.serial, f"input swipe {x1} {y1} {x2} {y2} {ms}", timeout=15)
            elif kind == "key":
                code = KEYS.get(str(data.get("key")))
                if not code:
                    return "Unknown key."
                self.m.adb.shell(self.serial, f"input keyevent {code}", timeout=15)
            elif kind == "text":
                # Plain ASCII only; ' and % would confuse the phone's shell / "input text".
                text = re.sub(r"[^\x20-\x7e]|['%\\\\]", "", str(data.get("text") or ""))[:200]
                if not text:
                    return "Nothing to type (only plain letters, digits and symbols can be typed)."
                self.m.adb.shell(self.serial, "input text '" + text.replace(" ", "%s") + "'", timeout=30)
            elif kind == "rotate":
                cur = self.m.adb.shell(self.serial, "settings get system user_rotation", timeout=10).strip()
                nxt = "0" if cur == "1" else "1"
                self.m.adb.shell(self.serial, "settings put system accelerometer_rotation 0; "
                                              f"settings put system user_rotation {nxt}", timeout=15)
            else:
                return "Unknown action."
        except (KeyError, TypeError, ValueError):
            return "Bad input."
        self.kick.set()
        return None

    # -------------------------------------------------------------- status
    def info(self, owner_view=True):
        out = {"state": self.state, "msg": self.msg, "since": self.started}
        if owner_view:
            out.update(serial=self.serial, ready_at=self.ready_at,
                       busy=bool(self.agent and self.agent.busy_run),
                       has_frame=self.frame is not None,
                       idle_minutes=self.m.idle_minutes)
        return out


class Manager:
    def __init__(self, base_url, notify, make_token, drop_token, max_phones=1, idle_minutes=30, adb_path=None):
        self.base_url = base_url
        self.notify = notify
        self.make_token = make_token
        self.drop_token = drop_token
        self.max_phones = max(0, int(max_phones))
        self.idle_minutes = max(1, int(idle_minutes))
        self._adb_path = adb_path
        self._adb = None
        self.lock = threading.Lock()
        self.phones = {}                  # slot -> Phone
        self.failed = {}                  # username -> last failure message (shown once)
        self.install = {"state": "idle", "msg": ""}

    @property
    def adb(self):
        if self._adb is None:
            path = qa.find_adb(self._adb_path)
            if not path:
                raise RuntimeError("adb is not installed on the server (set it up from the admin button).")
            self._adb = qa.Adb(path)
            self._adb.raw(["start-server"], timeout=60)
        return self._adb

    # ------------------------------------------------------------- helpers
    def _mine(self, username):
        for p in self.phones.values():
            if p.username.lower() == username.lower():
                return p
        return None

    def changed(self, phone):
        if phone.state == "failed":
            self.failed[phone.username.lower()] = phone.msg
        self.notify("vphone_state", {"user": phone.username})

    def release(self, phone):
        with self.lock:
            if self.phones.get(phone.slot) is phone:
                del self.phones[phone.slot]
        self.notify("vphone_state", {"user": phone.username})

    @staticmethod
    def installed():
        root, image, api = qa.find_virtual_sdk()
        return bool(root), (f"Android {api - 20 if api and api >= 30 else api}" if root else None)

    # ------------------------------------------------------------- actions
    def status(self, username, is_admin=False):
        installed, android = self.installed()
        with self.lock:
            mine = self._mine(username)
            used = len(self.phones)
            others = [{"user": p.username, **p.info(owner_view=False)}
                      for p in self.phones.values() if p is not mine]
        out = {"enabled": self.max_phones > 0, "installed": installed, "android": android,
               "max": self.max_phones, "in_use": used, "free": max(0, self.max_phones - used),
               "mine": mine.info() if mine else None,
               "last_error": None if mine else self.failed.get(username.lower()),
               "install": dict(self.install), "idle_minutes": self.idle_minutes}
        if is_admin:
            out["phones"] = others
        return out

    def start(self, username):
        if self.max_phones <= 0:
            return False, "Virtual phones are turned off on this server (QA_VIRTUAL_PHONES=0)."
        if not self.installed()[0]:
            return False, "The virtual phone is not set up on this server yet. An admin can set it up."
        try:
            self.adb
        except RuntimeError as e:
            return False, str(e)
        with self.lock:
            mine = self._mine(username)
            if mine and mine.state in ("starting", "ready"):
                return True, "Already running."
            free = [s for s in range(self.max_phones) if s not in self.phones]
            if not free:
                return False, (f"All {self.max_phones} virtual phone(s) on this server are in use. "
                               f"Try again later or use the QA Agent on your own computer.")
            self.failed.pop(username.lower(), None)
            self.phones[free[0]] = Phone(self, free[0], username)
        return True, "Starting."

    def stop(self, username):
        with self.lock:
            mine = self._mine(username)
        if not mine:
            return False
        mine.stop()
        return True

    def phone_of(self, username, viewing=False):
        with self.lock:
            mine = self._mine(username)
        if mine and viewing:
            mine.last_view = time.time()
        return mine

    def install_sdk(self):
        """Downloads Google's emulator + a phone image (and adb if missing) on the server. Admin only."""
        if self.install["state"] == "running":
            return False, "Already downloading."
        try:
            items = qa.virtual_downloads()
        except Exception as e:
            return False, f"Could not read Google's download list: {e}"
        total = sum(i[2] for i in items)
        free = qa.shutil.disk_usage(qa.HERE).free
        if free < total * 2.5:
            return False, f"Not enough disk space on the server: {free / 1e9:.1f} GB free, ~{total * 2.5 / 1e9:.0f} GB needed."
        self.install = {"state": "running", "msg": f"Downloading {total / 1e9:.1f} GB from Google..."}

        def work():
            original = qa.log

            def progress(msg):
                original(msg)
                self.install["msg"] = msg.strip()
            qa.log = progress
            try:
                if not qa.find_adb(self._adb_path):
                    qa.install_platform_tools()
                qa.install_virtual_sdk(items)
                ok = self.installed()[0]
                self.install = {"state": "done" if ok else "failed",
                                "msg": "Virtual phone set up." if ok else "Download finished but files are missing."}
            except Exception as e:
                self.install = {"state": "failed", "msg": f"Download failed: {e}"}
            finally:
                qa.log = original
                self.notify("vphone_state", {"user": "*"})

        threading.Thread(target=work, daemon=True).start()
        return True, "Started."

    def shutdown(self):
        with self.lock:
            phones = list(self.phones.values())
        for p in phones:
            p.stop()
        deadline = time.time() + 60
        while time.time() < deadline and self.phones:
            time.sleep(0.5)

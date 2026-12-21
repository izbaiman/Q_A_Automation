"""Watch mode: you use the app, the tool watches.

The automatic crawl taps a few controls and cannot play a game, so it rarely reaches the moments
where full-screen ads appear (the end of a level, a reward button). In watch mode a person uses the
app on the emulator or phone while this module records, for every full-screen ad:

  * what was on screen just before it, and how long after your last touch it appeared
  * whether a close control existed 5 s and 15 s after it appeared
  * how long it stayed, and where you ended up when it closed (the app, or Google Play)

The session is: automatic cold launch check -> your turn -> automatic leave-the-app check. The
result has the same shape as the crawl's runtime_events.json, so the same rules score it.

Touches are counted from the device's own touch stream (`adb shell getevent`), which sees a finger
on a phone and the mouse in the emulator window. Taps sent from the web UI are injected and do not
show up there, so the UI writes them to a small log that is merged in.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable

from policy_assistant.scanner.common import write_json
from policy_assistant.scanner.runtime_crawler import RuntimeCrawler, corner_icon_in_picture, find_close_button

EVENT_RE = re.compile(r"(/dev/input/event\d+):\s+(\w+)\s+(\w+)\s+(\S+)")
DEVICE_RE = re.compile(r"add device \d+:\s*(/dev/input/event\d+)")
RANGE_RE = re.compile(r"(ABS_MT_POSITION_[XY])\s*:.*?max (\d+)")
TOUCH_UP = "ffffffff"


# --------------------------------------------------------------------------------------
# Touch stream
# --------------------------------------------------------------------------------------
class TouchParser:
    """Turns `getevent -lt` lines into touches. One touch = one finger (or mouse button) going down."""

    def __init__(self) -> None:
        self.pos: dict[str, dict[str, int]] = {}      # device -> last raw x / y
        self.pending: dict[str, bool] = {}            # device -> a finger went down in this frame

    def feed(self, line: str) -> dict[str, Any] | None:
        m = EVENT_RE.search(line)
        if not m:
            return None
        dev, kind, code, value = m.groups()
        if kind == "EV_ABS" and code in ("ABS_MT_POSITION_X", "ABS_MT_POSITION_Y"):
            self.pos.setdefault(dev, {})[code[-1].lower()] = int(value, 16)
        elif kind == "EV_ABS" and code == "ABS_MT_TRACKING_ID" and value.lower() != TOUCH_UP:
            self.pending[dev] = True
        elif kind == "EV_KEY" and code == "BTN_TOUCH" and value.upper() in ("DOWN", "00000001"):
            self.pending[dev] = True
        elif kind == "EV_SYN" and code == "SYN_REPORT" and self.pending.pop(dev, False):
            p = self.pos.get(dev, {})
            return {"device": dev, "raw_x": p.get("x"), "raw_y": p.get("y")}
        return None


def parse_touch_ranges(getevent_p_output: str) -> dict[str, dict[str, int]]:
    """{device: {"x": max, "y": max}} from `getevent -pl`."""
    out: dict[str, dict[str, int]] = {}
    dev = None
    for line in getevent_p_output.splitlines():
        d = DEVICE_RE.search(line)
        if d:
            dev = d.group(1)
            continue
        r = RANGE_RE.search(line)
        if r and dev:
            out.setdefault(dev, {})[r.group(1)[-1].lower()] = int(r.group(2))
    return out


def raw_to_screen(raw_x: int | None, raw_y: int | None, max_x: int, max_y: int,
                  screen: tuple[int, int], rotation: int | None = None) -> tuple[int, int] | None:
    """Raw touch-panel units to pixels of the screen as it is shown now.

    The panel reports in the device's upright position. `rotation` is Android's display rotation
    (0 upright, 1 landscape, 2 upside down, 3 reverse landscape). Without it, a wide screen is taken
    to be the usual landscape direction.
    """
    if raw_x is None or raw_y is None or not max_x or not max_y or not screen[0] or not screen[1]:
        return None
    fx, fy = raw_x / max_x, raw_y / max_y
    w, h = screen
    if rotation is None:
        rotation = 1 if w > h else 0
    px, py = {0: (fx, fy), 1: (fy, 1 - fx), 2: (1 - fx, 1 - fy), 3: (1 - fy, fx)}.get(rotation, (fx, fy))
    return int(round(px * w)), int(round(py * h))


class TouchMonitor:
    """Counts touches while a person uses the app. Works without it too: `available` says which."""

    def __init__(self, adb_path: str | None = None, serial: str | None = None,
                 extra_log: str | Path | None = None, clock: Callable[[], float] = time.time) -> None:
        self.adb_path, self.serial = adb_path or shutil.which("adb"), serial
        self.extra_log = Path(extra_log) if extra_log else None
        self.clock = clock
        self.touches: list[dict[str, Any]] = []
        self.ranges: dict[str, dict[str, int]] = {}
        self.available = False
        self.started_at = 0.0
        self._proc: subprocess.Popen | None = None
        self._lock = threading.Lock()
        self._extra_read = 0

    def start(self) -> None:
        self.started_at = self.clock()
        if not self.adb_path:
            return
        base = [self.adb_path] + (["-s", self.serial] if self.serial else [])
        try:
            probe = subprocess.run(base + ["shell", "getevent", "-pl"], capture_output=True, text=True, timeout=20)
            self.ranges = parse_touch_ranges(probe.stdout)
            self._proc = subprocess.Popen(base + ["shell", "getevent", "-lt"], stdout=subprocess.PIPE,
                                          stderr=subprocess.DEVNULL, text=True, errors="replace")
        except (OSError, subprocess.TimeoutExpired):
            return
        self.available = bool(self.ranges)
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self) -> None:
        parser = TouchParser()
        assert self._proc and self._proc.stdout
        for line in self._proc.stdout:
            touch = parser.feed(line)
            if touch:
                rng = self.ranges.get(touch["device"], {})
                self.add(touch["raw_x"], touch["raw_y"], rng.get("x", 0), rng.get("y", 0))

    def add(self, raw_x: int | None = None, raw_y: int | None = None, max_x: int = 0, max_y: int = 0,
            x: int | None = None, y: int | None = None, ts: float | None = None, source: str = "device") -> None:
        with self._lock:
            self.touches.append({"ts": self.clock() if ts is None else ts, "raw_x": raw_x, "raw_y": raw_y,
                                 "max_x": max_x, "max_y": max_y, "x": x, "y": y, "source": source})

    def _merge_extra(self) -> None:
        """Taps sent from the web UI (already in screen pixels)."""
        if not self.extra_log or not self.extra_log.exists():
            return
        try:
            lines = self.extra_log.read_text(encoding="utf-8").splitlines()
        except OSError:
            return
        for line in lines[self._extra_read:]:
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if float(item.get("ts", 0)) >= self.started_at:
                self.add(x=item.get("x"), y=item.get("y"), ts=float(item["ts"]), source="web_ui")
        self._extra_read = len(lines)

    def snapshot(self) -> list[dict[str, Any]]:
        self._merge_extra()
        with self._lock:
            return sorted(self.touches, key=lambda t: t["ts"])

    def stop(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()


def last_touch(touches: list[dict[str, Any]], before: float, since: float = 0.0) -> dict[str, Any] | None:
    hits = [t for t in touches if since <= t["ts"] <= before]
    return hits[-1] if hits else None


def touch_point(touch: dict[str, Any] | None, screen: tuple[int, int],
                rotation: int | None = None) -> tuple[int, int] | None:
    if not touch:
        return None
    if touch.get("x") is not None and touch.get("y") is not None:
        return int(touch["x"]), int(touch["y"])
    return raw_to_screen(touch.get("raw_x"), touch.get("raw_y"), touch.get("max_x", 0), touch.get("max_y", 0),
                         screen, rotation)


def inside(point: tuple[int, int] | None, bounds: Any, slack: int = 24) -> bool:
    if not point or not bounds or len(bounds) != 4:
        return False
    return bounds[0] - slack <= point[0] <= bounds[2] + slack and bounds[1] - slack <= point[1] <= bounds[3] + slack


# --------------------------------------------------------------------------------------
# The session
# --------------------------------------------------------------------------------------
class WatchSession(RuntimeCrawler):
    """Launch check (automatic) -> you use the app (watched) -> leave-the-app check (automatic)."""

    def __init__(self, device: Any, app_package: str, rules: dict[str, Any], out_dir: str | Path,
                 touches: Any = None, watch_seconds: float = 300, stop_requested: Callable[[], bool] | None = None,
                 wall: Callable[[], float] = time.time, tick: float = 1.0, **kw: Any) -> None:
        super().__init__(device, app_package, rules, out_dir, **kw)
        self.touches = touches
        self.watch_seconds = float(watch_seconds)
        self.stop_requested = stop_requested or (lambda: False)
        self.wall = wall                       # wall clock, the same one the touch monitor stamps with
        self.tick = tick
        self._ad_clock: dict[int, float] = {}   # ad number -> when it first appeared (crawler clock)
        self.max_ad_seconds = float(self.th.get("watch_max_ad_seconds", 120))
        self.keep_every = float(self.th.get("watch_keep_screenshot_seconds", 20))

    # -- helpers ---------------------------------------------------------------------------
    def _rotation(self) -> int | None:
        try:
            return int(self.dev.rotation())
        except Exception:
            return None

    def _touch_list(self) -> list[dict[str, Any]]:
        return self.touches.snapshot() if self.touches is not None else []

    def _rolling_shot(self, slot: int) -> str:
        path = str(self.shots / f"watch_roll_{slot}.png")
        try:
            self.dev.screenshot(path)
            return path
        except Exception:
            return ""

    def _keep(self, rolling: str, name: str) -> str:
        """Copy a rolling screenshot to a file that will not be overwritten."""
        if not rolling or not Path(rolling).exists():
            return ""
        self._shot_n += 1
        kept = self.shots / f"{self._shot_n:03d}_{name}.png"
        try:
            shutil.copyfile(rolling, kept)
        except OSError:
            return ""
        return str(kept)

    # -- one ad, watched -------------------------------------------------------------------
    def observe_ad(self, first: dict[str, Any], detected_at: float, wall_at: float, watch_start: float,
                   before: dict[str, Any] | None, previous_ad_wall: float | None,
                   resume: dict[str, Any] | None = None) -> dict[str, Any]:
        """Watch one ad until it goes. `resume` = the same ad, back on screen after you tapped it and
        returned from the page it opened: it carries on as one ad, not a second one."""
        if resume is not None:
            ev, n = resume, resume["index"]
            detected_at = self._ad_clock.get(n, detected_at)
            ev["clicked_through"] = True
            ev["tap_result"] = None
            self.log(f"  ad #{n} is back on screen (you returned from the page it opened)")
        else:
            n = len(self.ad_events) + 1
            self._ad_clock[n] = detected_at
            touches = self._touch_list()
            prior = last_touch(touches, wall_at, since=watch_start)
            point = touch_point(prior, self.screen, self._rotation())
            ev = {
                "index": n, "phase": "watch", "observed": True, "activity": first["activity"],
                "detection": first["reason"], "rewarded": first["rewarded"], "checks": {}, "tap_result": None,
                "at_s": round(wall_at - watch_start, 1),
                "before_screenshot": self._keep((before or {}).get("path", ""), f"ad{n}_before"),
                "before_activity": (before or {}).get("activity"),
                "seconds_since_last_touch": round(wall_at - prior["ts"], 1) if prior else None,
                "last_touch": list(point) if point else None,
                "seconds_since_previous_ad": round(wall_at - previous_ad_wall, 1) if previous_ad_wall else None,
                "wall_start": round(wall_at, 3),
            }
            self.log(f"  ad #{n} appeared: {first['activity']} ({first['reason']})"
                     + (f", {ev['seconds_since_last_touch']}s after your last touch" if prior else ""))
        marks = [m for m in (5, self.th["close_button_deadline_seconds"]) if f"t{m}" not in ev["checks"]]
        close: dict[str, Any] | None = None
        st = first
        while True:
            elapsed = self.now() - detected_at
            if marks and elapsed >= marks[0]:
                mark = marks.pop(0)
                st, xml, shot = self.snapshot(f"ad{n}_t{mark}")
                if st["is_ad"]:
                    close = find_close_button(xml, self.rules) or corner_icon_in_picture(shot, strict=True)
                    ev["rewarded"] = ev["rewarded"] or st["rewarded"]
                    ev["checks"][f"t{mark}"] = {
                        "screenshot": shot, "still_ad": True,
                        "close_button": {k: close[k] for k in ("text", "desc", "resource_id", "bounds", "center", "inferred")
                                         if k in close}
                        if close else None}
            else:
                st, xml = self.state()
                if st["is_ad"]:
                    close = find_close_button(xml, self.rules) or close
            if not st["is_ad"]:
                break
            if elapsed >= self.max_ad_seconds or self.stop_requested():
                ev["still_open_after_s"] = round(elapsed, 1)
                break
            self.sleep(self.tick)
        ev["on_screen_s"] = round(self.now() - detected_at, 1)
        ev["wall_end"] = round(self.wall(), 3)
        ev.pop("still_open_after_s", None) if not st["is_ad"] else None
        if st["is_play_store"]:
            ev["ended"] = "play_store"
            # Only blame the close control when your last touch on the ad was on it.
            tap = touch_point(last_touch(self._touch_list(), self.wall(), since=ev["wall_start"]), self.screen,
                              self._rotation())
            if close and inside(tap, close.get("bounds")):
                ev["tap_result"] = "play_store"
                _st, _xml, ev["after_tap_screenshot"] = self.snapshot(f"ad{n}_play_store")
                last_check = next((ev["checks"][k] for k in reversed(list(ev["checks"]))), None)
                if last_check is not None and not last_check.get("close_button"):
                    last_check["close_button"] = {k: close[k] for k in ("text", "desc", "resource_id", "bounds", "center")}
        elif st["is_ad"]:
            ev["ended"] = "still_open"
        else:
            ev["ended"] = "closed" if st["package"] == self.pkg else "left_app"
            if ev["ended"] == "closed":
                ev["tap_result"] = "closed"
        self.log(f"  ad #{n} " + {"closed": f"closed after {ev['on_screen_s']}s",
                                  "left_app": "was tapped and opened another app",
                                  "play_store": "led to Google Play",
                                  "still_open": f"still open after {ev['on_screen_s']}s"}[ev["ended"]])
        if resume is None:
            self.ad_events.append(ev)
        return ev

    # -- your turn -------------------------------------------------------------------------
    def phase_watch(self) -> dict[str, Any]:
        minutes = self.watch_seconds / 60
        self.log(f"Phase 2: YOUR TURN. Use the app the way a player would for up to {minutes:.0f} min: play a "
                 "level, open menus, watch a rewarded ad. Finish with Ctrl+C here or 'Finish watching' in the web UI.")
        t0, wall0 = self.now(), self.wall()
        idle_limit = float(self.th.get("watch_idle_seconds", 120))
        can_see_touches = self.touches is not None and getattr(self.touches, "available", False)
        last_activity_wall, reminded, ended = wall0, False, "time"
        last_kept_wall = 0.0
        slot, in_app_s, away_s = 0, 0.0, 0.0
        before: dict[str, Any] | None = None
        last_kept_at, last_kept_activity = -1e9, None
        previous_ad_wall: float | None = None
        last_ad: dict[str, Any] | None = None
        app_seen_since_ad = True
        try:
            while self.now() - t0 < self.watch_seconds:
                if self.stop_requested():
                    ended = "finished"
                    break
                loop_start = self.now()
                recent = last_touch(self._touch_list(), self.wall(), since=wall0) if can_see_touches else None
                if recent:
                    last_activity_wall = max(last_activity_wall, recent["ts"])
                if can_see_touches:
                    quiet = self.wall() - last_activity_wall
                    if quiet >= idle_limit:
                        # Nobody is using the app: stop instead of recording the same screen for the whole session.
                        self.log(f"  No touch for {idle_limit / 60:.0f} min: ending the session early."
                                 + ("" if recent else " The app was never touched, so nothing was tested."))
                        ended = "idle"
                        break
                    if not recent and not reminded and quiet >= 30:
                        self.log("  Waiting for you: touch the app on the device to begin.")
                        reminded = True
                st, _xml = self.state()
                if st["is_ad"]:
                    last_activity_wall = self.wall()
                    # Tapping an ad opens a browser or Google Play; coming back shows the same ad again.
                    same = (last_ad is not None and not app_seen_since_ad and st["activity"] == last_ad["activity"]
                            and last_ad.get("ended") in ("left_app", "play_store"))
                    ev = self.observe_ad(st, self.now(), self.wall(), wall0, before, previous_ad_wall,
                                         resume=last_ad if same else None)
                    last_ad, app_seen_since_ad = ev, False
                    previous_ad_wall = last_activity_wall = self.wall()
                    before = None
                    if ev.get("ended") == "still_open" and not self.stop_requested():
                        # Left open past the limit: wait for it to go before counting anything else.
                        while self.state()[0]["is_ad"] and self.now() - t0 < self.watch_seconds \
                                and not self.stop_requested():
                            self.sleep(self.tick)
                    continue
                if st["package"] == self.pkg:
                    app_seen_since_ad = True
                    self.refresh_screen()
                    slot = (slot + 1) % 3
                    path = self._rolling_shot(slot)
                    if path:
                        before = {"path": path, "activity": st["activity"], "ts": self.wall()}
                        # Keep a sample of the screens you visited, for the screenshot tab and the AI review.
                        # A new sample only when something could have changed: another screen, or you touched
                        # the app since the last one. An untouched screen is saved once, not every 20 seconds.
                        moved = (not can_see_touches) or bool(recent and recent["ts"] > last_kept_wall)
                        if st["activity"] != last_kept_activity or (
                                moved and self.now() - last_kept_at >= self.keep_every):
                            kept = self._keep(path, "watch")
                            if kept:
                                self.screens.append({"path": kept, "label": "watch", "ts": round(self.wall(), 3),
                                                     "activity": st["activity"], "is_ad": False})
                                last_kept_at, last_kept_activity = self.now(), st["activity"]
                                last_kept_wall = self.wall()
                self.sleep(self.tick)
                spent = self.now() - loop_start
                if st["package"] == self.pkg:
                    in_app_s += spent
                else:
                    away_s += spent
        except KeyboardInterrupt:
            ended = "finished"
            self.log("  finishing (Ctrl+C)")
        wall1 = self.wall()
        watched = [a for a in self.ad_events if a.get("phase") == "watch"]
        # A touch on an ad (closing it, skipping it) is not something the user chose to do in the app.
        touches = [t for t in self._touch_list() if wall0 <= t["ts"] <= wall1
                   and not any(a["wall_start"] <= t["ts"] <= a["wall_end"] for a in watched)]
        interstitials = [a for a in watched if not a.get("rewarded")]
        counted = self.touches is not None and (getattr(self.touches, "available", False) or bool(touches))
        minimum = int(self.th.get("navigation_actions", 6))
        log = []
        for a in watched:
            entry: dict[str, Any] = {"action": sum(1 for t in touches if t["ts"] <= wall0 + a["at_s"]),
                                     "type": "user_touch", "target": "your last touch before the ad",
                                     "screenshot": a.get("before_screenshot") or "", "ad": a["index"],
                                     "rewarded": a.get("rewarded", False)}
            if a.get("last_touch"):
                entry["x"], entry["y"] = a["last_touch"]
            log.append(entry)
        for path in self.shots.glob("watch_roll_*.png"):
            path.unlink(missing_ok=True)
        return {
            "watch": True, "ended": ended, "seconds": round(self.now() - t0, 1), "in_app_seconds": round(in_app_s, 1),
            "away_seconds": round(away_s, 1), "touches_counted": counted,
            "actions": len(touches), "interstitials": len(interstitials),
            "rewarded_ads": len(watched) - len(interstitials),
            # "An ad after most of what the user does" needs enough touches to mean anything.
            "ratio": round(len(interstitials) / len(touches), 3) if counted and len(touches) >= minimum else None,
            "effective_actions": len(touches), "log": log,
        }

    def run(self) -> dict[str, Any]:
        self.screen = self.dev.window_size()
        started = time.time()
        self.log("Starting the app. Do not touch it yet: the first seconds are checked for an ad at launch.")
        launch = self.phase_launch()
        self.settle()
        self.dismiss_system_dialogs()
        self.refresh_screen()
        nav = self.phase_watch()
        self.log("Stop touching now: checking what happens when you leave the app.")
        ex = self.phase_exit()
        try:
            self.dev.stop(self.pkg)
        except Exception:
            pass
        used = nav["actions"] > 0 if nav["touches_counted"] else nav["in_app_seconds"] >= 30
        exploration = {
            "explored": bool(used), "watch": True, "effective_actions": nav["actions"], "actions": nav["actions"],
            "canvas_taps": 0, "system_dialogs_closed": len(self.system_dialogs),
            "seconds": nav["seconds"], "in_app_seconds": nav["in_app_seconds"],
            "touches_counted": nav["touches_counted"],
            "activities": sorted({s["activity"] for s in self.screens if s.get("activity")}),
        }
        events = {"package": self.pkg, "mode": "watch", "screen_size": list(self.screen), "started_at": started,
                  "game_mode": False, "exploration": exploration, "system_dialogs": self.system_dialogs,
                  "vision_guided": False, "duration_s": round(time.time() - started, 1), "launch": launch,
                  "navigation": nav, "exit": ex, "ad_events": self.ad_events, "screens": self.screens}
        write_json(self.out / "runtime_events.json", events)
        return events


def run_watch_session(apk_path: str | Path | None, app_package: str, rules: dict[str, Any], out_dir: str | Path,
                      serial: str | None = None, proxy: str | None = None, grant: bool = True,
                      known_ids_path: str | Path | None = None, watch_seconds: float = 300,
                      touch_log: str | Path | None = None, log: Callable[[str], None] = print) -> dict[str, Any]:
    """Install, start counting touches, run the session, and put the device back as it was."""
    from policy_assistant.scanner.runtime_crawler import Device

    dev = Device(serial)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stop_file = out_dir / "stop_watch"
    stop_file.unlink(missing_ok=True)
    if known_ids_path:
        try:
            write_json(known_ids_path, {"android_id": dev.android_id()})
        except Exception:
            pass
    if apk_path:
        log(f"Installing {apk_path} on {dev.serial} ...")
        dev.install(str(apk_path), grant=grant)
    if proxy:
        dev.set_proxy(proxy)
    monitor = TouchMonitor(dev.adb_path, dev.serial, extra_log=touch_log)
    monitor.start()
    if not monitor.available:
        log("  could not read the device's touch stream: touches are not counted, ads are still timed")
    try:
        return WatchSession(dev, app_package, rules, out_dir, touches=monitor, watch_seconds=watch_seconds,
                            stop_requested=stop_file.exists, log=log).run()
    finally:
        monitor.stop()
        stop_file.unlink(missing_ok=True)
        if proxy:
            try:
                dev.clear_proxy()
            except Exception:
                pass

"""Emulator crawler for ad-placement behaviour (Better Ads Experiences / Disruptive ads).

Phases:
  1. Cold launch trap  - full-screen ad before the main UI renders (8 s watch).
  2. Exploration       - every button on every screen is tried once (a map of the screens is kept);
                         interstitial-per-action ratio. Payment, sign-in and ad buttons are never tapped.
  3. 15 s close rule   - for every full-screen ad: screenshot + UI tree at t=5 s and t=15 s,
                         find a close control, tap it, verify it closed (not Play Store).
  4. Exit hijack       - Back / Home must not trigger an interstitial.

Device access goes through `Device` (adb + uiautomator2). Decision logic lives in pure
functions (`classify_screen`, `find_close_button`, `evaluate_runtime`) so it is testable
without an emulator. The crawler accepts injectable `sleep`/`now` callables for the same reason.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable

from policy_assistant.scanner.common import finding, write_json

BOUNDS_RE = re.compile(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]")
AD_TEXT_RE = re.compile(r"(?i)\b(advertisement|sponsored|ad choices|adchoices|close ad|skip ad|install now)\b|^ad$")
REWARD_RE = re.compile(r"(?i)reward")
SURFACE_CLASSES = ("SurfaceView", "GLSurfaceView", "TextureView", "UnityPlayer", "GameActivity")
# Standard game-UI hotspots as (name, x_ratio, y_ratio), tapped in this order in game mode.
GAME_HOTSPOTS = [
    ("center_play_start", 0.50, 0.50),
    ("bottom_center", 0.50, 0.80),
    ("bottom_right_next_continue", 0.85, 0.85),
    ("top_right_settings_pause", 0.90, 0.10),
]
GAME_ENGINE_KEYWORDS = ("Unity", "Unreal")
UNSAFE_TAP_RE = re.compile(
    r"(?i)\b(buy|purchase|pay|subscribe|install|rate( us)?|share|privacy|log ?out|sign ?out|delete|remove|"
    r"uninstall|exit|quit|watch|reward)\b"
)
# Android's own pop-ups (full-screen hint, permission prompt). They cover the app and hide its UI tree,
# so the crawler closes them before it looks for something to tap. Google sign-in sheets are left alone.
SYSTEM_DIALOG_PACKAGES = ("com.android.systemui", "android", "com.android.permissioncontroller",
                          "com.google.android.permissioncontroller")
SYSTEM_DISMISS_RE = re.compile(r"(?i)^(got it|ok|okay|allow|while using the app|only this time|continue|"
                               r"dismiss|close|not now|no,? thanks)$")
LOADING_RE = re.compile(r"(?i)^(loading|please wait|downloading|unpacking|initiali[sz]ing)\b")
# How an ad shows up inside a screen: by the id of its container, by its view class, or by its "Ad" badge.
AD_ID_RE = re.compile(r"(?i)(^|[/_:\-])(ad|ads|ad_?view|ad_?container|ad_?frame|ad_?layout|native_?ad\w*|banner_?ad\w*|"
                      r"interstitial|abgc|abgb|abgcp|mys-wrapper|mys-content|google_ads\w*|aswift\w*)([/_\-]|$)")
AD_CLASS_RE = re.compile(r"(?:^|\.)(AdView|AdManagerAdView|NativeAdView|MediaView|MaxAdView|BannerView|"
                         r"IronSourceBannerLayout|AdLayout)$")
AD_LABEL_RE = re.compile(r"(?i)^(ad|ads|test ad|sponsored|advertisement|ad ?choices|why this ad\??)$")
# Ad screens of SDKs that are not in the rulebook's list: "...ads...Activity" or "SomethingAdActivity".
GENERIC_AD_ACTIVITY_RE = re.compile(r"(?:\.ads?\.|\.adsdk\.|\.openadsdk\.)[\w.]*Activity$|"
                                    r"(?:^|\.)(?:\w*[a-z0-9])?(?:Ad|Ads|Interstitial|RewardedVideo|RewardVideo)"
                                    r"(?:[A-Z]\w*)?Activity$")
PLACEHOLDER_LABEL_RE = re.compile(r"(?i)^(imagehere|image|icon|img)$")
# Things the explorer leaves alone, with the reason it gives in the report.
SKIP_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("it starts a payment", re.compile(
        r"(?i)\b(buy|purchase|pay|subscribe|restore purchases?|start (my )?free trial|"
        r"kaufen|abonnieren|bezahlen|comprar|suscribir\w*|pagar|acheter|s'abonner|payer|assinar|acquista\w*|abbonati|"
        r"купить|подписаться|оплатить|satın al|abone ol|beli|berlangganan|kopen)\b|"
        r"شراء|اشترك|ادفع|खरीदें|सदस्यता|购买|订阅|購入|구매")),
    ("it needs an account or a password", re.compile(
        r"(?i)\b(sign ?in|log ?in|sign ?up|register|create (an )?account|continue with (google|facebook|apple|email)|"
        r"anmelden|einloggen|registrieren|iniciar sesión|registrarse|connexion|se connecter|s'inscrire|accedi|"
        r"войти|giriş yap|masuk)\b|تسجيل الدخول|लॉग इन|登录|ログイン|로그인")),
    ("it opens another app or a web page", re.compile(
        r"(?i)\b(rate( us| app)?|share|privacy|terms?|term of use|more apps|feedback|contact us|install|visit|website|"
        r"datenschutz\w*|nutzungsbedingungen|nutzungsdauer|bewerten|teilen|privacidad|términos|compartir|calificar|"
        r"confidentialité|conditions|partager|privacidade|termos|compartilhar|avaliar)\b")),
    ("it could delete something or close the app", re.compile(
        r"(?i)\b(log ?out|sign ?out|delete|remove|uninstall|exit|quit|"
        r"löschen|abmelden|beenden|eliminar|cerrar sesión|salir|supprimer|déconnexion|quitter|excluir|sair)\b")),
    ("it starts a rewarded ad", re.compile(r"(?i)\b(watch|reward)\b")),
]
# A language picker: choosing another language would turn every label the explorer reads into that language.
LANGUAGE_NAMES = frozenset("""english arabic french german hebrew hindi indonesian spanish portuguese russian turkish
    italian japanese korean chinese urdu bengali dutch polish thai vietnamese persian malay swedish ukrainian greek
    czech romanian hungarian filipino tamil telugu marathi punjabi malaysian norwegian danish finnish deutsch français francais español espanol
    português portugues русский türkçe turkce italiano nederlands polski العربية हिन्दी 日本語 한국어 中文 اردو
    bahasa""".split())
DISMISS_LABEL_RE = re.compile(r"(?i)^(close|cancel|back|skip|not now|later|no,? thanks|dismiss|done|×|x|navigate up)$")


# --------------------------------------------------------------------------------------
# Pure helpers
# --------------------------------------------------------------------------------------
def parse_hierarchy(xml_text: str | None) -> list[dict[str, Any]]:
    """Flatten a uiautomator hierarchy dump into node dicts with integer bounds.

    Besides the raw attributes every node gets:
      label   its own text or description, else the text of what it contains (a Compose or Flutter button
              is a bare clickable View wrapped around a TextView)
      in_ad   it sits inside an ad (banner, native ad, ad web view): never something to tap
    """
    if not xml_text:
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    nodes: list[dict[str, Any]] = []

    def walk(el: ET.Element, parent: dict[str, Any] | None) -> None:
        node = parent
        if el.tag == "node":
            m = BOUNDS_RE.match(el.get("bounds", ""))
            bounds = tuple(int(v) for v in m.groups()) if m else (0, 0, 0, 0)
            node = {
                "class": el.get("class", ""),
                "package": el.get("package", ""),
                "text": el.get("text", "") or "",
                "desc": el.get("content-desc", "") or "",
                "resource_id": el.get("resource-id", "") or "",
                "clickable": el.get("clickable") == "true",
                "scrollable": el.get("scrollable") == "true",
                "visible": el.get("visible-to-user", "true") != "false",
                "bounds": bounds, "in_ad": False, "label": "",
                "_parent": parent, "_kids": [],
            }
            if parent is not None:
                parent["_kids"].append(node)
            nodes.append(node)
        for child in el:
            walk(child, node)

    walk(root, None)
    if not nodes:
        return []

    def subtree(n: dict[str, Any]) -> list[dict[str, Any]]:
        out, stack = [], [n]
        while stack:
            cur = stack.pop()
            out.append(cur)
            stack.extend(cur["_kids"])
        return out

    def mark(n: dict[str, Any]) -> None:
        for d in subtree(n):
            d["in_ad"] = True

    screen_area = max((_area(n["bounds"]) for n in nodes), default=0) or 1
    screen_h = max((n["bounds"][3] for n in nodes), default=0) or 1
    for n in nodes:
        if n["in_ad"]:
            continue
        own = (n["text"] or n["desc"]).strip()
        if AD_ID_RE.search(n["resource_id"]) or AD_CLASS_RE.search(n["class"]):
            mark(n)
        elif n["class"].endswith("WebView"):
            inside = subtree(n)
            banner = 0 < (n["bounds"][3] - n["bounds"][1]) < 0.3 * screen_h
            if banner or any(AD_ID_RE.search(d["resource_id"]) or AD_LABEL_RE.match((d["text"] or d["desc"]).strip())
                             for d in inside):
                mark(n)
        elif AD_LABEL_RE.match(own):
            # a native ad: the "Ad" badge sits inside the ad's card. Take the card, not the whole screen.
            card = n
            for _ in range(3):
                up = card["_parent"]
                if up is None or _area(up["bounds"]) > 0.6 * screen_area:
                    break
                card = up
            mark(card)
    for n in nodes:
        own = (n["text"] or n["desc"]).strip()
        if PLACEHOLDER_LABEL_RE.match(own):
            own = ""                                        # a developer's leftover image description, not a label
        if not own and n["clickable"]:
            parts = []
            for d in subtree(n)[1:]:
                t = (d["text"] or d["desc"]).strip()
                if t and t not in parts and not PLACEHOLDER_LABEL_RE.match(t):
                    parts.append(t)
                if len(parts) >= 3:
                    break
            own = " · ".join(parts)
        n["label"] = own
    for n in nodes:
        del n["_parent"], n["_kids"]
    return nodes


def _area(b: tuple[int, int, int, int]) -> int:
    return max(0, b[2] - b[0]) * max(0, b[3] - b[1])


def is_ad_activity(activity: str | None, rules: dict[str, Any]) -> bool:
    if not activity:
        return False
    if any(activity == p or activity.endswith(p) or p in activity for p in rules["ad_activity_patterns"]):
        return True
    return bool(GENERIC_AD_ACTIVITY_RE.search(activity))


def classify_screen(package: str, activity: str, hierarchy_xml: str | None, screen_size: tuple[int, int],
                    app_package: str, rules: dict[str, Any]) -> dict[str, Any]:
    nodes = parse_hierarchy(hierarchy_xml)
    result = {"package": package, "activity": activity, "is_ad": False, "rewarded": False, "reason": "",
              "is_play_store": package in rules["play_store_packages"], "is_app_ui": False, "node_count": len(nodes)}
    texts = " ".join(f"{n['text']} {n['desc']} {n['resource_id']}" for n in nodes)
    if is_ad_activity(activity, rules):
        result.update(is_ad=True, reason="ad_activity")
    elif package == app_package and screen_size[0] and screen_size[1]:
        screen_area = screen_size[0] * screen_size[1]
        webviews = [n for n in nodes if n["class"].endswith("WebView") and _area(n["bounds"]) >= 0.9 * screen_area]
        ad_marked = any(AD_TEXT_RE.search(n["text"]) or AD_TEXT_RE.search(n["desc"])
                        or AD_LABEL_RE.match((n["text"] or n["desc"]).strip())
                        or AD_ID_RE.search(n["resource_id"])
                        for n in nodes)
        if webviews and ad_marked:
            result.update(is_ad=True, reason="fullscreen_webview_overlay")
    if result["is_ad"]:
        result["rewarded"] = bool(REWARD_RE.search(activity or "") or REWARD_RE.search(texts))
    elif package == app_package and (len(nodes) >= 3 or any(n["class"].endswith(SURFACE_CLASSES) for n in nodes)):
        # Game engines render on one SurfaceView, so a surface counts as rendered UI.
        result["is_app_ui"] = True
    return result


def is_game_engine(engines: list[str] | None) -> bool:
    return any(k in e for e in engines or [] for k in GAME_ENGINE_KEYWORDS)


def count_clickable(hierarchy_xml: str | None, app_package: str) -> int:
    return sum(1 for n in parse_hierarchy(hierarchy_xml)
               if n["clickable"] and n["visible"] and n["package"] == app_package and _area(n["bounds"]) > 0)


def find_system_dialog_button(hierarchy_xml: str | None) -> dict[str, Any] | None:
    """The button that closes an Android system pop-up on screen, or None when there is none."""
    for n in parse_hierarchy(hierarchy_xml):
        if (n["clickable"] and n["visible"] and n["package"] in SYSTEM_DIALOG_PACKAGES and _area(n["bounds"]) > 0
                and SYSTEM_DISMISS_RE.match((n["text"] or n["desc"]).strip())):
            b = n["bounds"]
            return {**n, "center": ((b[0] + b[2]) // 2, (b[1] + b[3]) // 2)}
    return None


def is_loading_screen(hierarchy_xml: str | None, app_package: str) -> bool:
    """A screen of the app that only shows progress: a progress bar or 'Loading…', and nothing to tap."""
    nodes = [n for n in parse_hierarchy(hierarchy_xml) if n["package"] == app_package and n["visible"]]
    if any(n["clickable"] and _area(n["bounds"]) > 0 for n in nodes):
        return False
    return any(n["class"].endswith("ProgressBar") or LOADING_RE.match(n["text"].strip()) for n in nodes)


def _norm_label(text: str) -> str:
    """A label as a stable key: counters and clock times must not make a button look new."""
    return re.sub(r"\d+", "#", re.sub(r"\s+", " ", text.strip().lower()))[:48]


def skip_reason(label: str) -> str | None:
    """Why the explorer leaves this button alone, or None when it may be tapped."""
    for reason, pattern in SKIP_RULES:
        if pattern.search(label):
            return reason
    return None


def screen_targets(hierarchy_xml: str | None, app_package: str) -> dict[str, Any]:
    """What one screen of the app offers: buttons to try, buttons left alone (with the reason), its title.

    Every button gets a key that stays the same when the screen is seen again: its label, or for a
    button without words its kind and rough position.
    """
    nodes = parse_hierarchy(hierarchy_xml)
    app_nodes = [n for n in nodes if n["package"] == app_package and n["visible"]]
    width = max((n["bounds"][2] for n in nodes), default=0) or 1
    height = max((n["bounds"][3] for n in nodes), default=0) or 1
    targets: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    seen: dict[str, int] = {}
    for n in app_nodes:
        if not n["clickable"] or _area(n["bounds"]) == 0:
            continue
        b = n["bounds"]
        cx, cy = (b[0] + b[2]) // 2, (b[1] + b[3]) // 2
        cls = n["class"].rsplit(".", 1)[-1]
        label = re.sub(r"\s+", " ", n["label"]).strip()[:60]
        if n["in_ad"]:
            if not any(s["reason"] == "it is part of an ad" for s in skipped):
                skipped.append({"label": "ad on this screen", "reason": "it is part of an ad"})
            continue
        base = _norm_label(label) if label else f"{cls.lower()}@{cx // 40},{cy // 40}"
        seen[base] = seen.get(base, 0) + 1
        key = base if seen[base] == 1 else f"{base}~{seen[base]}"
        words = f"{label} {n['resource_id'].rsplit('/', 1)[-1].replace('_', ' ')}"
        reason = ("it is a text field (nothing was typed)" if cls.endswith("EditText") else skip_reason(words))
        if reason:
            skipped.append({"label": label or cls, "reason": reason})
            continue
        corner = cy < 0.12 * height and (cx < 0.16 * width or cx > 0.84 * width)
        targets.append({"key": key, "label": label, "class": cls, "x": cx, "y": cy, "bounds": list(b),
                        # buttons that leave the screen are tried last, so the screen is explored first
                        "leaves": bool(DISMISS_LABEL_RE.match(label)) or (not label and corner)})
    languages = [t for t in targets if t["label"] and t["label"].split(" · ")[0].split(" (")[0].strip().lower()
                 in LANGUAGE_NAMES]
    if len(languages) >= 3:
        for t in languages:
            if not t["label"].lower().startswith("english"):
                targets.remove(t)
                skipped.append({"label": t["label"], "reason": "it would change the app's language"})
    # A long list of look-alike rows (search results, saved places): the first few are enough.
    rows: dict[tuple, list[dict[str, Any]]] = {}
    for t in targets:
        b = t["bounds"]
        rows.setdefault((t["class"], b[0] // 24, (b[2] - b[0]) // 24, (b[3] - b[1]) // 24), []).append(t)
    similar = 0
    for group in rows.values():
        if len(group) >= 8:
            for t in group[4:]:
                targets.remove(t)
                similar += 1
    texts: list[str] = []
    for n in app_nodes:
        t = re.sub(r"\s+", " ", n["text"]).strip()
        if t and not n["in_ad"] and t not in texts:
            texts.append(t)
        if len(texts) >= 2:
            break
    return {"targets": targets, "skipped": skipped, "similar": similar, "title": " / ".join(x[:40] for x in texts),
            "scrollable": any(n["scrollable"] for n in app_nodes), "size": (width, height)}


def screen_keys(activity: str, info: dict[str, Any]) -> frozenset[str]:
    """What identifies a screen: its buttons and its heading (not their positions)."""
    keys = {t["key"] for t in info["targets"]} | {"-" + _norm_label(s["label"]) for s in info["skipped"]}
    if info["title"]:
        keys.add("T:" + _norm_label(info["title"]))
    return frozenset(keys | {"A:" + (activity or "")})


def same_screen(a: frozenset[str], b: frozenset[str]) -> bool:
    """Two looks at the same screen differ a little (a toggled switch, a scrolled list): compare by overlap."""
    if a == b:
        return True
    union = len(a | b)
    # same heading on the same activity (a map whose markers change, a list being filled): half is enough
    titled = any(k.startswith("T:") for k in a & b) and any(k.startswith("A:") for k in a & b)
    return bool(union) and len(a & b) / union >= (0.5 if titled else 0.75)


def hotspot_pixels(index: int, screen: tuple[int, int]) -> tuple[str, int, int]:
    name, rx, ry = GAME_HOTSPOTS[index % len(GAME_HOTSPOTS)]
    return name, int(round(screen[0] * rx)), int(round(screen[1] * ry))


def find_close_button(hierarchy_xml: str | None, rules: dict[str, Any]) -> dict[str, Any] | None:
    """Return the best close/dismiss/skip control in the UI tree, or None."""
    pattern = re.compile(rules["close_button_regex"])
    candidates = []
    for n in parse_hierarchy(hierarchy_xml):
        if not n["visible"] or _area(n["bounds"]) == 0:
            continue
        labels = [n["text"].strip(), n["desc"].strip(),
                  n["resource_id"].split("/")[-1].replace("_", " ").strip()]
        if any(lbl and pattern.search(lbl) for lbl in labels):
            score = (2 if n["clickable"] else 0) + (1 if "ImageButton" in n["class"] or "Button" in n["class"] else 0)
            candidates.append((score, n))
    if not candidates:
        best = find_corner_icon(hierarchy_xml)
        if best is None:
            return None
        best = {**best, "inferred": "corner_icon"}
    else:
        candidates.sort(key=lambda c: -c[0])
        best = candidates[0][1]
    b = best["bounds"]
    return {**best, "center": ((b[0] + b[2]) // 2, (b[1] + b[3]) // 2)}


AD_BADGE_ID_RE = re.compile(r"(?i)abg|adchoice|ad_choice|privacy|info|mute|volume|sound")


def corner_icon_in_picture(path: str | None, strict: bool = False) -> dict[str, Any] | None:
    """A close icon drawn in a top corner of a screenshot, for ads that do not put it in the UI tree.

    Looks in the top-right corner, then the top-left, for one compact shape (about the size of a
    button) that stands out from its background. Returns its box and centre, or None. It only says
    "something button-like is drawn here": the crawler confirms it by tapping it. `strict` is for
    callers that cannot confirm it (watch mode): top-right corner only, and a near-square shape.
    """
    try:
        from PIL import Image
        img = Image.open(path).convert("L")
    except Exception:
        return None
    w, h = img.size
    side_px = int(min(w, h) * 0.2)
    top, step = int(min(w, h) * 0.015), 4
    squarish = (0.8, 1.25) if strict else (0.6, 1.7)
    for x0 in ((w - side_px,) if strict else (w - side_px, 0)):
        small = img.crop((x0, top, x0 + side_px, top + side_px)).reduce(step)
        sw, sh = small.size
        px = list(small.tobytes())
        background = sorted(px)[len(px) // 2]
        mask = [abs(v - background) > 70 for v in px]
        seen = [False] * len(px)
        best = None
        for i, on in enumerate(mask):
            if not on or seen[i]:
                continue
            stack, xs, ys = [i], [], []
            seen[i] = True
            while stack:
                j = stack.pop()
                x, y = j % sw, j // sw
                xs.append(x)
                ys.append(y)
                for nx, ny in ((x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1)):
                    k = ny * sw + nx
                    if 0 <= nx < sw and 0 <= ny < sh and mask[k] and not seen[k]:
                        seen[k] = True
                        stack.append(k)
            bw, bh = (max(xs) - min(xs) + 1) * step, (max(ys) - min(ys) + 1) * step
            lo, hi = 0.025 * min(w, h), 0.14 * min(w, h)
            if lo <= bw <= hi and lo <= bh <= hi and squarish[0] <= bw / bh <= squarish[1] \
                    and (best is None or len(xs) > best[0]):
                best = (len(xs), [x0 + min(xs) * step, top + min(ys) * step,
                                  x0 + (max(xs) + 1) * step, top + (max(ys) + 1) * step])
        if best:
            b = best[1]
            return {"text": "", "desc": "", "resource_id": "", "bounds": b,
                    "center": ((b[0] + b[2]) // 2, (b[1] + b[3]) // 2), "inferred": "seen_in_picture"}
    return None


def find_corner_icon(hierarchy_xml: str | None) -> dict[str, Any] | None:
    """An unlabelled small square icon in a top corner of the screen: how web-rendered ads (Google's rewarded
    and video formats among them) draw their close "X". It has no text to match, so it is found by shape and
    place. Icons whose id says they are something else (AdChoices, mute, info) are left out."""
    nodes = [n for n in parse_hierarchy(hierarchy_xml) if n["visible"] and _area(n["bounds"]) > 0]
    if not nodes:
        return None
    width = max(n["bounds"][2] for n in nodes)
    height = max(n["bounds"][3] for n in nodes)
    short = min(width, height)
    best: tuple[float, dict[str, Any]] | None = None
    for n in nodes:
        left, top, right, bottom = n["bounds"]
        w, h = right - left, bottom - top
        if n["text"].strip() or n["desc"].strip() or AD_BADGE_ID_RE.search(n["resource_id"].split("/")[-1]):
            continue
        if not ("Image" in n["class"] or n["clickable"]):
            continue
        if not (0.03 * short <= w <= 0.16 * short and 0.03 * short <= h <= 0.16 * short and 0.6 <= w / h <= 1.7):
            continue
        cx, cy = (left + right) / 2, (top + bottom) / 2
        edge = min(cx, width - cx)
        if cy > max(0.1 * height, 0.14 * short) or edge > 0.15 * width:
            continue
        score = edge + cy                      # the one nearest a top corner wins
        if best is None or score < best[0]:
            best = (score, n)
    return best[1] if best else None


def _shot(path: str | None, caption: str, box: list[int] | tuple | None = None) -> dict[str, Any] | None:
    """One piece of visual evidence. `box` = [left, top, right, bottom] in device pixels to highlight."""
    if not path:
        return None
    entry: dict[str, Any] = {"path": path, "caption": caption}
    if box:
        entry["box"] = [int(v) for v in box]
    return entry


def _point_box(x: int, y: int, r: int = 45) -> list[int]:
    return [x - r, y - r, x + r, y + r]


def _shots(*items: dict[str, Any] | None) -> list[dict[str, Any]]:
    return [i for i in items if i]


def evaluate_runtime(events: dict[str, Any], rules: dict[str, Any],
                     vision: dict[str, dict[str, Any]] | None = None,
                     config: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Turn runtime_events.json into findings. `vision` maps screenshot path -> vision verdict.

    Every finding carries details.screenshots = [{path, caption, box?}] showing where it happened.
    """
    vision = vision or {}
    th = rules["thresholds"]
    out: list[dict[str, Any]] = []
    ads = events.get("ad_events", [])
    by_index = {a.get("index"): a for a in ads}
    deadline = f"t{th['close_button_deadline_seconds']}"

    def first_shot(ad: dict[str, Any] | None) -> str | None:
        if not ad:
            return None
        checks = ad.get("checks", {})
        return (checks.get("t5") or checks.get(deadline) or {}).get("screenshot")

    launch = events.get("launch", {})
    if launch.get("ad_before_main_ui"):
        launch_ad = next((a for a in ads if a.get("phase") == "launch"), None)
        main_ui = (f"main UI at {launch['main_ui_at']}s" if launch.get("main_ui_at") is not None
                   else "main UI had not rendered yet")
        out.append(finding("BAE-001", "runtime",
                           f"Full-screen ad ({launch.get('first_ad_activity')}) at "
                           f"t={launch.get('first_ad_at')}s before main UI ({main_ui})",
                           screenshot=launch.get("first_ad_screenshot"),
                           screenshots=_shots(_shot(launch.get("first_ad_screenshot") or first_shot(launch_ad),
                                                    "Interstitial shown before the app's main screen"))))

    no_ui = launch.get("main_ui_at") is None and launch.get("first_ad_at") is None and "main_ui_at" in launch
    if launch.get("app_in_foreground") is False or (no_ui and "app_in_foreground" in launch):
        why = ("the app was no longer in the foreground after launch (crash or immediate exit)"
               if launch.get("app_in_foreground") is False else "no app screen appeared in the launch window")
        out.append(finding("RUN-001", "runtime", f"After a cold start, {why}",
                           screenshots=_shots(_shot(launch.get("end_screenshot"), "Screen at the end of the launch check"))))

    nav = events.get("navigation", {})
    ratio = nav.get("ratio")
    if ratio is not None and nav.get("actions"):
        watched = bool(nav.get("watch"))
        detail = (f"{nav.get('interstitials')} interstitials in {nav.get('actions')} "
                  f"{'touches while you used the app' if watched else 'actions'} (ratio {ratio:.2f})")
        evidence: list[dict[str, Any] | None] = []
        for entry in nav.get("log", []):
            if entry.get("ad") is None or entry.get("rewarded"):
                continue
            box = _point_box(entry["x"], entry["y"]) if "x" in entry and "y" in entry else None
            caption = (f"On screen just before interstitial #{entry['ad']}" + (": your last touch" if box else "")
                       if watched else
                       f"Action {entry['action']}: crawler tapped here ({entry.get('target') or entry.get('type')})")
            evidence.append(_shot(entry.get("screenshot"), caption, box))
            evidence.append(_shot(first_shot(by_index.get(entry["ad"])),
                                  f"Interstitial #{entry['ad']} appeared after action {entry['action']}"))
        rule = ("BAE-003" if ratio >= th["interstitial_ratio_block"]
                else "BAE-002" if ratio >= th["interstitial_ratio_warn"] else None)
        if rule:
            out.append(finding(rule, "runtime", detail, ratio=ratio, screenshots=_shots(*evidence)))

    kids = str((config or {}).get("target_audience") or "").lower() in ("kids", "mixed")
    for ad in ads:
        label = f"{ad.get('activity')} during {ad.get('phase')}"
        early = ad.get("checks", {}).get("t5")
        if kids and early and early.get("still_ad") and not early.get("close_button"):
            # Families ad format rule: interrupting ads, rewarded ones included, closeable after 5 s.
            out.append(finding("FAM-004", "runtime", f"{label}: no close control 5 s after the ad appeared",
                               screenshot=early.get("screenshot"),
                               screenshots=_shots(_shot(early.get("screenshot"), "5 s after the ad appeared: no close control"))))
        check = ad.get("checks", {}).get(deadline)
        if check and check.get("still_ad") and not ad.get("rewarded"):
            if not check.get("close_button"):
                v = vision.get(check.get("screenshot") or "", {})
                if v.get("close_button_visible") is True:
                    out.append(finding("BAE-008", "runtime", f"{label}: vision model saw a close control "
                                       f"({v.get('description', '')}) that the UI tree did not expose",
                                       screenshot=check.get("screenshot"), vision=v,
                                       screenshots=_shots(_shot(check.get("screenshot"),
                                                                f"{deadline[1:]} s: close control only visible "
                                                                f"to the vision model ({v.get('location', '')})"))))
                else:
                    extra = " (vision model confirms none visible)" if v.get("close_button_visible") is False else ""
                    out.append(finding("BAE-004", "runtime", f"{label}: no close control at "
                                       f"{th['close_button_deadline_seconds']}s{extra}",
                                       screenshot=check.get("screenshot"), vision=v or None,
                                       screenshots=_shots(
                                           _shot((ad.get("checks", {}).get("t5") or {}).get("screenshot"),
                                                 "5 s after the ad appeared"),
                                           _shot(check.get("screenshot"),
                                                 f"{deadline[1:]} s after the ad appeared: no close control"))))
        if ad.get("tap_result") in ("play_store", "still_open"):
            checks = ad.get("checks", {})
            ref = check or (list(checks.values())[-1] if checks else None) or {}
            close = ref.get("close_button") or {}
            tapped = _shot(ref.get("screenshot"), "Close control you tapped" if ad.get("observed")
                           else "Close control the crawler tapped", close.get("bounds"))
            if ad.get("tap_result") == "play_store":
                out.append(finding("BAE-005", "runtime", f"{label}: tapping close opened Google Play",
                                   screenshot=ad.get("after_tap_screenshot"),
                                   screenshots=_shots(tapped, _shot(ad.get("after_tap_screenshot"),
                                                                    "Result: Google Play opened"))))
            elif not ad.get("rewarded"):
                out.append(finding("BAE-007", "runtime", f"{label}: ad still showing after tapping close",
                                   screenshot=ad.get("after_tap_screenshot"),
                                   screenshots=_shots(tapped, _shot(ad.get("after_tap_screenshot"),
                                                                    "Result: ad still on screen"))))

    ex = events.get("exit", {})
    if ex.get("back_hijack"):
        back_ad = by_index.get(ex.get("back_ad_index")) or next((a for a in ads if a.get("phase") == "exit_back"), None)
        out.append(finding("BAE-006", "runtime", f"Interstitial appeared after BACK ({ex.get('back_ad_activity')})",
                           screenshots=_shots(_shot(first_shot(back_ad), "Ad shown when the user pressed BACK to leave"))))
    if ex.get("home_hijack"):
        out.append(finding("BAE-006", "runtime", f"Ad/app returned to foreground after HOME ({ex.get('home_ad_activity')})",
                           screenshots=_shots(_shot(ex.get("home_screenshot"), "Screen after the user pressed HOME"))))
    return out


# --------------------------------------------------------------------------------------
# Device wrapper (adb + uiautomator2)
# --------------------------------------------------------------------------------------
class Device:
    def __init__(self, serial: str | None = None) -> None:
        self.adb_path = shutil.which("adb")
        if not self.adb_path:
            raise RuntimeError("adb not found on PATH. Install Android SDK platform-tools.")
        self.serial = serial or self._first_device()
        try:
            import uiautomator2 as u2  # type: ignore
        except ImportError as exc:
            raise RuntimeError("uiautomator2 is not installed: pip install uiautomator2") from exc
        self.d = u2.connect(self.serial)

    def _first_device(self) -> str:
        out = subprocess.run([self.adb_path, "devices"], capture_output=True, text=True, timeout=30).stdout
        devices = [ln.split()[0] for ln in out.splitlines()[1:] if ln.strip().endswith("device")]
        if not devices:
            raise RuntimeError("No running emulator/device found (adb devices is empty).")
        return devices[0]

    def adb(self, *args: str, timeout: int = 120) -> str:
        proc = subprocess.run([self.adb_path, "-s", self.serial, *args], capture_output=True, text=True,
                              timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(f"adb {' '.join(args)} failed: {proc.stderr.strip() or proc.stdout.strip()}")
        return proc.stdout

    def install(self, apk: str, grant: bool = True) -> None:
        self.adb("install", "-r", *(["-g"] if grant else []), str(apk), timeout=600)

    def launch(self, package: str) -> None:
        self.adb("shell", "monkey", "-p", package, "-c", "android.intent.category.LAUNCHER", "1")

    def stop(self, package: str) -> None:
        self.adb("shell", "am", "force-stop", package)

    def foreground(self) -> tuple[str, str]:
        try:
            cur = self.d.app_current()
            pkg, act = cur.get("package", ""), cur.get("activity", "")
            if act.startswith("."):
                act = pkg + act
            return pkg, act
        except Exception:
            out = self.adb("shell", "dumpsys", "activity", "activities")
            m = re.search(r"(?:topResumedActivity|mResumedActivity)[=:].*?\s([\w.]+)/([\w.$]+)", out)
            if not m:
                return "", ""
            pkg, act = m.group(1), m.group(2)
            return pkg, pkg + act if act.startswith(".") else act

    def hierarchy(self) -> str:
        return self.d.dump_hierarchy()

    def screenshot(self, path: str) -> None:
        self.d.screenshot(path)

    def window_size(self) -> tuple[int, int]:
        w, h = self.d.window_size()
        return int(w), int(h)

    def rotation(self) -> int:
        """Android display rotation: 0 upright, 1 landscape, 2 upside down, 3 reverse landscape."""
        return int(self.d.info.get("displayRotation", 0))

    def tap(self, x: int, y: int) -> None:
        self.d.click(x, y)

    def swipe(self, x1: int, y1: int, x2: int, y2: int) -> None:
        self.d.swipe(x1, y1, x2, y2, 0.25)

    def press(self, key: str) -> None:
        self.d.press(key)

    def android_id(self) -> str:
        return self.adb("shell", "settings", "get", "secure", "android_id").strip()

    def set_proxy(self, host_port: str) -> None:
        self.adb("shell", "settings", "put", "global", "http_proxy", host_port)

    def clear_proxy(self) -> None:
        self.adb("shell", "settings", "put", "global", "http_proxy", ":0")


# --------------------------------------------------------------------------------------
# Crawler
# --------------------------------------------------------------------------------------
class RuntimeCrawler:
    def __init__(self, device: Any, app_package: str, rules: dict[str, Any], out_dir: str | Path,
                 sleep: Callable[[float], None] = time.sleep, now: Callable[[], float] = time.monotonic,
                 log: Callable[[str], None] = print, game_mode: bool | None = False,
                 vision_locator: Callable[[str], tuple[float, float, str] | None] | None = None,
                 stop_requested: Callable[[], bool] | None = None) -> None:
        """`vision_locator(screenshot_path)` returns normalised (x, y, label) of the primary button, or None.

        `game_mode`: True = always tap the game hotspots when the UI tree is empty; False = never;
        None = decide per screen (a screen of the app with nothing tappable in its tree is a canvas).
        """
        self.dev = device
        self.stop_requested = stop_requested or (lambda: False)   # True = finish exploring and write the report
        self.game_mode = bool(game_mode)
        self.auto_canvas = game_mode is None
        self.canvas_taps = 0
        self.system_dialogs: list[dict[str, Any]] = []
        self.vision_locator = vision_locator
        self._hotspot_i = 0
        self.pkg = app_package
        self.rules = rules
        self.out = Path(out_dir)
        self.shots = self.out / "screenshots"
        self.shots.mkdir(parents=True, exist_ok=True)
        self.sleep, self.now, self.log = sleep, now, log
        self.th = rules["thresholds"]
        self.screen = (0, 0)
        self.ad_events: list[dict[str, Any]] = []
        self.screens: list[dict[str, Any]] = []  # screenshot timeline (wall clock) for matching network flows
        self._shot_n = 0

    # -- state helpers -------------------------------------------------------------------
    def state(self) -> tuple[dict[str, Any], str]:
        pkg, act = self.dev.foreground()
        try:
            xml = self.dev.hierarchy()
        except Exception:
            xml = ""
        return classify_screen(pkg, act, xml, self.screen, self.pkg, self.rules), xml

    def snapshot(self, label: str) -> tuple[dict[str, Any], str, str]:
        self._shot_n += 1
        path = str(self.shots / f"{self._shot_n:03d}_{label}.png")
        try:
            self.dev.screenshot(path)
        except Exception as exc:
            self.log(f"screenshot failed: {exc}")
            path = ""
        st, xml = self.state()
        if xml:
            Path(path or str(self.shots / f"{self._shot_n:03d}_{label}.png")).with_suffix(".xml").write_text(
                xml, encoding="utf-8")
        if path:
            self.screens.append({"path": path, "label": label, "ts": round(time.time(), 3),
                                 "activity": st.get("activity"), "is_ad": st.get("is_ad")})
        return st, xml, path

    def refresh_screen(self) -> None:
        """Re-read the screen size: a game that starts in landscape swaps width and height."""
        try:
            size = self.dev.window_size()
        except Exception:
            return
        if size and size[0] and size[1]:
            self.screen = (int(size[0]), int(size[1]))

    def dismiss_system_dialogs(self, limit: int = 3) -> int:
        """Close Android pop-ups that sit on top of the app. Not counted as user actions."""
        closed = 0
        for _ in range(limit):
            try:
                xml = self.dev.hierarchy()
            except Exception:
                break
            button = find_system_dialog_button(xml)
            if not button:
                break
            label = button["text"] or button["desc"]
            self.log(f"  closing system pop-up ({button['package']}: '{label}')")
            self.dev.tap(*button["center"])
            self.system_dialogs.append({"package": button["package"], "button": label})
            closed += 1
            self.sleep(1.0)
        return closed

    def settle(self) -> float:
        """Wait for a loading screen to finish before exploring. Returns the seconds waited."""
        limit = float(self.th.get("settle_seconds", 45))
        t0 = self.now()
        while self.now() - t0 < limit:
            self.dismiss_system_dialogs()
            pkg, _act = self.dev.foreground()
            try:
                xml = self.dev.hierarchy()
            except Exception:
                xml = ""
            if pkg != self.pkg or not is_loading_screen(xml, self.pkg):
                break
            self.sleep(1.0)
        waited = round(self.now() - t0, 1)
        if waited >= 1:
            self.log(f"  waited {waited}s for the loading screen")
        return waited

    def wait_until(self, deadline: float) -> None:
        remaining = deadline - self.now()
        if remaining > 0:
            self.sleep(remaining)

    def ensure_app(self) -> None:
        st, _ = self.state()
        if st["package"] != self.pkg or st["is_ad"]:
            if st["is_ad"]:
                self.dev.press("back")
                self.sleep(1.5)
                st, _ = self.state()
            if st["package"] != self.pkg:
                self.dev.launch(self.pkg)
                self.sleep(4)

    # -- phase 3: ad handling --------------------------------------------------------------
    def handle_ad(self, phase: str, first: dict[str, Any], detected_at: float) -> dict[str, Any]:
        n = len(self.ad_events) + 1
        ev: dict[str, Any] = {"index": n, "phase": phase, "activity": first["activity"],
                              "detection": first["reason"], "rewarded": first["rewarded"], "checks": {},
                              "tap_result": None}
        self.log(f"  ad #{n} detected in {phase}: {first['activity']} ({first['reason']})")
        close = None
        gone = False
        deadline = self.th["close_button_deadline_seconds"]
        for mark in (5, deadline):
            self.wait_until(detected_at + mark)
            st, xml, shot = self.snapshot(f"ad{n}_t{mark}")
            if not st["is_ad"]:
                gone = True
                ev["auto_dismissed_by"] = mark
                ev["checks"][f"t{mark}"] = {"screenshot": shot, "still_ad": False, "close_button": None}
                break
            ev["rewarded"] = ev["rewarded"] or st["rewarded"]
            close = find_close_button(xml, self.rules)
            ev["checks"][f"t{mark}"] = {
                "screenshot": shot, "still_ad": True,
                "close_button": {k: close[k] for k in ("text", "desc", "resource_id", "bounds", "center", "inferred")
                                 if k in close}
                if close else None,
            }
            if not close:
                # some ads draw their X without telling the UI tree: look for it in the picture
                ev["checks"][f"t{mark}"]["picture_close"] = corner_icon_in_picture(shot)
            elif mark < deadline:
                # a close button well before the deadline: try it now instead of waiting. If the ad stays
                # (it was a countdown, not yet a button), carry on to the deadline and judge it there.
                self.dev.tap(*close["center"])
                self.sleep(2.5)
                after, _, shot = self.snapshot(f"ad{n}_after_close")
                if not after["is_ad"] and not after["is_play_store"]:
                    ev["after_tap_screenshot"] = shot
                    ev["tap_result"] = "closed"
                    ev["closed_at_s"] = mark
                    gone = True
                    break
                if after["is_play_store"]:
                    self.dev.press("back")
                    self.sleep(1.5)
        if not gone:
            guess = None
            if not close:
                guess = close = ev["checks"][f"t{mark}"].get("picture_close")
            if close:
                self.dev.tap(*close["center"])
                self.sleep(2.5)
                after, _, shot = self.snapshot(f"ad{n}_after_close")
                ev["after_tap_screenshot"] = shot
                if after["is_play_store"]:
                    ev["tap_result"] = "play_store"
                    self.dev.press("back")
                    self.sleep(1.5)
                elif after["is_ad"]:
                    ev["tap_result"] = "still_open"
                else:
                    ev["tap_result"] = "closed"
                if guess and ev["tap_result"] == "closed":
                    # the icon in the picture was a working close button: count it, also at the earlier marks
                    for check in ev["checks"].values():
                        seen = check.get("picture_close")
                        if seen and abs(seen["center"][0] - guess["center"][0]) < 80 \
                                and abs(seen["center"][1] - guess["center"][1]) < 80:
                            check["close_button"] = seen
                elif guess:
                    ev["tap_result"] = "no_button"          # the shape in the corner was not a close button
            else:
                ev["tap_result"] = "no_button"
            if ev["tap_result"] in ("still_open", "no_button"):
                self.dev.press("back")
                self.sleep(1.5)
        self.ad_events.append(ev)
        self.ensure_app()
        return ev

    # -- phase 1 ---------------------------------------------------------------------------
    def phase_launch(self) -> dict[str, Any]:
        self.log("Phase 1: cold launch trap check")
        self.dev.stop(self.pkg)
        self.sleep(1)
        self.dev.launch(self.pkg)
        t0 = self.now()
        res: dict[str, Any] = {"main_ui_at": None, "ad_before_main_ui": False, "first_ad_at": None,
                               "first_ad_activity": None, "first_ad_screenshot": None}
        while self.now() - t0 < self.th["launch_watch_seconds"]:
            st, _ = self.state()
            elapsed = round(self.now() - t0, 2)
            if st["is_ad"]:
                res["first_ad_at"], res["first_ad_activity"] = elapsed, st["activity"]
                res["ad_before_main_ui"] = res["main_ui_at"] is None and not st["rewarded"]
                ev = self.handle_ad("launch", st, self.now())
                res["first_ad_screenshot"] = ev["checks"].get("t5", {}).get("screenshot")
                break
            if st["is_app_ui"] and res["main_ui_at"] is None:
                res["main_ui_at"] = elapsed
            self.sleep(0.5)
        st, _xml, shot = self.snapshot("launch_end")
        res["end_screenshot"] = shot
        res["app_in_foreground"] = st["package"] == self.pkg or st["is_ad"]
        return res

    # -- phase 2 ---------------------------------------------------------------------------
    def _pick_target(self, xml: str, visited: set[str]) -> dict[str, Any] | None:
        best = None
        for n in parse_hierarchy(xml):
            if not n["clickable"] or n["package"] != self.pkg or _area(n["bounds"]) == 0 or not n["visible"]:
                continue
            label = f"{n['text']} {n['desc']} {n['resource_id']}"
            if UNSAFE_TAP_RE.search(label):
                continue
            key = f"{n['resource_id']}|{n['text']}|{n['desc']}|{n['bounds']}"
            if key in visited:
                continue
            best = (key, n)
            break
        if not best:
            return None
        visited.add(best[0])
        return best[1]

    def _navigate_once(self, n: int, xml: str, visited: set[str], shot: str = "") -> dict[str, Any]:
        """One user action: UI-tree tap, else vision-guided tap, else game hotspot, else BACK."""
        clickable = count_clickable(xml, self.pkg)
        self.refresh_screen()
        # Auto mode: nothing tappable in the app's UI tree means the app draws its own screen (a canvas).
        in_app = any(n["package"] == self.pkg for n in parse_hierarchy(xml))
        canvas = self.game_mode or (self.auto_canvas and clickable == 0 and in_app)
        if clickable >= 2 or not (canvas or self.vision_locator):
            target = self._pick_target(xml, visited)
            if target:
                b = target["bounds"]
                x, y = (b[0] + b[2]) // 2, (b[1] + b[3]) // 2
                self.dev.tap(x, y)
                return {"action": n, "type": "tap", "target": target["text"] or target["desc"]
                        or target["resource_id"] or target["class"], "x": x, "y": y}
        if clickable < 2 and self.vision_locator:
            if not shot:
                _, _, shot = self.snapshot(f"nav{n}_vision")
            located = None
            if shot:
                try:
                    located = self.vision_locator(shot)
                except Exception as exc:
                    self.log(f"  vision locator failed: {exc}")
            if located:
                x, y = int(round(located[0] * self.screen[0])), int(round(located[1] * self.screen[1]))
                self.dev.tap(x, y)
                return {"action": n, "type": "vision_tap", "target": located[2] if len(located) > 2 else "",
                        "x": x, "y": y, "clickable_nodes": clickable}
        if canvas:
            name, x, y = hotspot_pixels(self._hotspot_i, self.screen)
            self._hotspot_i += 1
            self.canvas_taps += 1
            self.dev.tap(x, y)
            self.sleep(0.8)  # short pause so transitions/ad waterfalls can start
            return {"action": n, "type": "grid_tap", "target": name, "x": x, "y": y, "clickable_nodes": clickable}
        self.dev.press("back")
        return {"action": n, "type": "back"}

    def phase_navigation(self) -> dict[str, Any]:
        """Explore the whole app: keep a map of its screens and try every button on each one.

        A screen is done when each of its buttons was tapped once (and it was scrolled to find more).
        When the current screen is done the explorer goes Back; when Back leads nowhere it restarts the
        app and walks the recorded route to a screen that still has untried buttons. It stops when no
        such screen is left, or at the time or tap limit. Buttons that pay, sign in, leave the app or
        belong to an ad are never tapped; they are listed in the result instead.
        Screens with nothing in the UI tree (games, canvases) get the blind taps of `_navigate_once`.
        """
        max_actions = int(self.th.get("explore_max_actions", 200))
        max_seconds = float(self.th.get("explore_max_minutes", 15)) * 60
        blind_budget = int(self.th["navigation_actions"])
        per_screen = int(self.th.get("explore_max_taps_per_screen", 30))
        self.log(f"Phase 2: exploring the whole app (every button on every screen, up to {max_seconds / 60:g} min)")
        self.ensure_app()
        waited = self.settle()
        t0 = self.now()
        screens: list[dict[str, Any]] = []
        log: list[dict[str, Any]] = []
        counts = {"actions": 0, "interstitials": 0, "blind": 0}
        blind_seen: set[str] = set()
        last: dict[str, Any] | None = None       # the tap whose result has not been looked at yet
        merge_into: dict[str, Any] | None = None  # after a scroll, the next look is the same screen
        cold = True                               # the next screen is the first one after a cold start
        depth_limit = 2                           # screens further than this many taps from the start wait their turn
        moves = 0                                 # Back presses and restarts since the last tap
        backs = 0
        ended = "complete"

        def untried(scr: dict[str, Any]) -> list[str]:
            if scr["lost"] or len(scr["tried"]) >= per_screen:
                return []
            return [k for k in scr["targets"] if k not in scr["tried"]]

        def note_ad(ad: dict[str, Any], entry: dict[str, Any] | None) -> None:
            if entry is not None and "ad" not in entry:
                entry["ad"], entry["rewarded"] = ad["index"], ad["rewarded"]
            if not ad["rewarded"]:
                counts["interstitials"] += 1

        def watch_for_ad(entry: dict[str, Any], seconds: float) -> None:
            t_act = self.now()
            while self.now() - t_act < seconds:
                self.sleep(1.0)
                st2, _ = self.state()
                if st2["is_ad"]:
                    note_ad(self.handle_ad("navigation", st2, self.now()), entry)
                    return
                if st2["package"] != self.pkg:
                    return

        def tap(target: dict[str, Any], scr: dict[str, Any] | None, replay: bool = False) -> dict[str, Any]:
            counts["actions"] += 1
            entry = {"action": counts["actions"], "type": "tap", "target": target["label"] or target["class"],
                     "x": target["x"], "y": target["y"], "screenshot": (scr or {}).get("screenshot", ""),
                     "screen": (scr or {}).get("n")}
            if replay:
                entry["replay"] = True
            self.dev.tap(target["x"], target["y"])
            log.append(entry)
            watch_for_ad(entry, 2.0)
            return entry

        def walk_to(scr: dict[str, Any]) -> bool:
            """Restart the app and repeat the taps that first led to this screen."""
            self.log(f"  restarting the app to get back to screen {scr['n']} ({scr['title'] or scr['activity']})")
            self.dev.stop(self.pkg)
            self.sleep(1)
            self.dev.launch(self.pkg)
            self.sleep(3)
            self.settle()
            for key in scr["path"]:
                found = None
                for _try in range(4):
                    self.dismiss_system_dialogs()
                    st, xml = self.state()
                    if st["is_ad"]:
                        note_ad(self.handle_ad("navigation", st, self.now()), None)
                        continue
                    if st["package"] != self.pkg:
                        break
                    found = next((t for t in screen_targets(xml, self.pkg)["targets"] if t["key"] == key), None)
                    if found:
                        break
                    self.sleep(2)
                if not found:
                    return False
                tap(found, None, replay=True)
            return True

        while True:
            if counts["actions"] >= max_actions:
                ended = "actions"
                break
            if self.now() - t0 >= max_seconds:
                ended = "time"
                break
            if self.stop_requested():
                ended = "stopped"
                break
            if moves > 10:
                ended = "no_route"
                break
            self.dismiss_system_dialogs()
            st, xml = self.state()
            if st["is_ad"]:
                note_ad(self.handle_ad("navigation", st, self.now()), last["entry"] if last else None)
                continue
            if st["package"] != self.pkg:
                # the last tap opened another app (a browser, the store, the settings): note it and come back
                if last and "left_to" not in last["entry"]:
                    last["entry"]["left_to"] = st["package"]
                last = None
                moves += 1
                backs = 3                                   # Back does not lead to another screen from here
                self.dev.press("back")
                self.sleep(1.5)
                if self.dev.foreground()[0] != self.pkg:
                    self.dev.launch(self.pkg)
                    self.sleep(3)
                continue
            info = screen_targets(xml, self.pkg)
            if not info["targets"] and not info["skipped"]:
                # nothing to read in the UI tree: a game canvas, a map, a splash
                in_app = any(n["package"] == self.pkg for n in parse_hierarchy(xml))
                canvas = self.game_mode or (self.auto_canvas and in_app)
                if (canvas or self.vision_locator) and counts["blind"] < blind_budget:
                    counts["blind"] += 1
                    counts["actions"] += 1
                    _st, xml2, shot = self.snapshot(f"nav{counts['actions']}")
                    entry = self._navigate_once(counts["actions"], xml2, blind_seen, shot)
                    entry["screenshot"] = shot
                    log.append(entry)
                    last, moves, backs = None, 0, 0
                    watch_for_ad(entry, 4.0)
                    self.ensure_app()
                    continue
                if not any(untried(s) for s in screens):
                    ended = "complete" if screens else "nothing_to_tap"
                    break
                moves += 1
                self.dev.press("back")
                self.sleep(1.5)
                continue
            keys = screen_keys(st["activity"], info)
            scr = merge_into if merge_into is not None and merge_into["activity"] == st["activity"] else \
                next((s for s in screens if same_screen(s["keys"], keys)), None)
            merge_into = None
            if scr is None:
                _st, _xml, shot = self.snapshot(f"screen{len(screens) + 1}")
                scr = {"n": len(screens) + 1, "activity": st["activity"], "title": info["title"], "keys": keys,
                       "screenshot": shot, "targets": {}, "tried": set(), "skipped": [], "similar": 0, "scrolls": 0,
                       "lost": False, "walks": 0, "fails": 0, "missed": 0,
                       # how many taps from the first screen; a screen met some other way counts as "here and now"
                       "depth": 0 if cold else last["scr"]["depth"] + 1 if last else depth_limit,
                       "path": [] if cold else (last["scr"]["path"] + [last["key"]]
                                                if last and last["scr"]["path"] is not None else None)}
                screens.append(scr)
                self.log(f"  screen {scr['n']}: {scr['title'] or st['activity'].rsplit('.', 1)[-1]} "
                         f"({len(info['targets'])} to try)")
            cold = False
            for t in info["targets"]:
                scr["targets"][t["key"]] = t
            for s in info["skipped"]:
                if s not in scr["skipped"]:
                    scr["skipped"].append(s)
            scr["similar"] = max(scr["similar"], info["similar"])
            if last:
                last["entry"]["to_screen"] = scr["n"]
            last = None
            visible = [t for t in info["targets"] if t["key"] not in scr["tried"]]
            # Wide before deep: a screen far from the start waits while nearer screens still have untried
            # buttons, so a time limit cuts off the depths of the app, not half of its main menu.
            wait = scr["depth"] > depth_limit and any(untried(s) and s["depth"] <= depth_limit for s in screens)
            if visible and len(scr["tried"]) < per_screen and not wait:
                target = sorted(visible, key=lambda t: (t["leaves"], not t["label"]))[0]
                scr["tried"].add(target["key"])
                self.log(f"  tap {counts['actions'] + 1}: {target['label'] or 'a button without a label'} "
                         f"(screen {scr['n']})")
                last = {"scr": scr, "key": target["key"], "entry": tap(target, scr)}
                moves = backs = 0
                continue
            if not wait and info["scrollable"] and scr["scrolls"] < 3 and hasattr(self.dev, "swipe"):
                w, h = info["size"]
                scr["scrolls"] += 1
                before = {t["key"] for t in info["targets"]}
                self.dev.swipe(w // 2, int(h * 0.72), w // 2, int(h * 0.32))
                self.sleep(1.2)
                after = {t["key"] for t in screen_targets(self.state()[1], self.pkg)["targets"]}
                if after <= before:
                    scr["scrolls"] = 3                      # nothing new further down
                merge_into = scr
                continue
            # this screen is done; buttons that scrolled out of view before their turn count as missed
            if not wait:
                gone = [k for k in scr["targets"] if k not in scr["tried"]]
                scr["missed"] += len(gone)
                scr["tried"].update(gone)
            everything = [s for s in screens if untried(s)]
            if not everything:
                ended = "complete"
                break
            pending = [s for s in everything if s["depth"] <= depth_limit]
            if not pending:
                depth_limit += 1                            # the nearer screens are done: go one level deeper
                continue
            moves += 1
            if backs < 3:
                backs += 1
                self.dev.press("back")
                self.sleep(1.5)
                continue
            backs = 0
            goal = next((s for s in sorted(pending, key=lambda s: s["walks"]) if s["path"] is not None), None)
            if goal is None:
                for s in pending:
                    s["lost"] = True
                continue
            if goal["fails"] >= 2 or goal["walks"] >= 8:
                goal["lost"] = True                         # restarting did not bring this screen back
                continue
            goal["walks"] += 1
            if not walk_to(goal):
                goal["fails"] += 1

        self.ensure_app()
        actions = counts["actions"]
        skipped: list[dict[str, Any]] = []
        for s in screens:
            for item in s["skipped"]:
                if not any(x["label"] == item["label"] and x["reason"] == item["reason"] for x in skipped):
                    skipped.append({**item, "screen": s["n"]})
        left = sum(s["missed"] + len([k for k in s["targets"] if k not in s["tried"]]) for s in screens)
        summary = [{"n": s["n"], "title": s["title"], "activity": s["activity"], "screenshot": s["screenshot"],
                    "buttons": len(s["targets"]),
                    "tried": len([k for k in s["targets"] if k in s["tried"]]) - s["missed"],
                    "not_tapped": len(s["skipped"]), "similar_rows_skipped": s["similar"],
                    "could_not_return": bool(s["lost"])} for s in screens]
        reason = {"complete": "every button that could be reached was tried", "time": "the time limit was reached",
                  "actions": "the tap limit was reached", "stopped": "you stopped it",
                  "no_route": "it could not find a way to the remaining screens",
                  "nothing_to_tap": "the app showed nothing that could be tapped"}[ended]
        self.log(f"  explored {len(screens)} screens with {actions} taps; {len(skipped)} buttons left alone on purpose; "
                 f"stopped because {reason}")
        return {"actions": actions, "interstitials": counts["interstitials"],
                "ratio": round(counts["interstitials"] / actions, 3) if actions else 0.0, "log": log,
                "effective_actions": sum(1 for e in log if e["type"] != "back"), "loading_wait_s": waited,
                "ended": ended, "ended_reason": reason, "seconds": round(self.now() - t0, 1),
                "screens": summary, "skipped": skipped, "buttons_left": left}

    # -- phase 4 ---------------------------------------------------------------------------
    def phase_exit(self) -> dict[str, Any]:
        self.log("Phase 4: exit hijack check")
        self.ensure_app()
        res: dict[str, Any] = {"back_hijack": False, "home_hijack": False, "exited_via_back": False,
                               "back_ad_activity": None, "home_ad_activity": None}
        extra: dict[str, Any] = {}
        for _ in range(4):
            self.dev.press("back")
            self.sleep(2.0)
            st, _ = self.state()
            if st["is_ad"]:
                res["back_hijack"], res["back_ad_activity"] = True, st["activity"]
                extra["back_ad_index"] = self.handle_ad("exit_back", st, self.now())["index"]
                break
            if st["package"] != self.pkg:
                res["exited_via_back"] = True
                break
        self.dev.launch(self.pkg)
        self.sleep(5)
        st, _ = self.state()
        if st["is_ad"]:
            self.handle_ad("exit_relaunch", st, self.now())
        self.dev.press("home")
        t_home = self.now()
        left_app = False
        while self.now() - t_home < 5.0:
            self.sleep(1.0)
            st, _ = self.state()
            if st["package"] != self.pkg and not st["is_ad"]:
                left_app = True
                continue
            # An ad at any point, or the app pulling itself back after reaching the launcher.
            if st["is_ad"] or left_app:
                res["home_hijack"], res["home_ad_activity"] = True, st["activity"]
                extra["home_screenshot"] = self.snapshot("home_hijack")[2]
                break
        return {**res, **extra}

    def run(self) -> dict[str, Any]:
        self.screen = self.dev.window_size()
        started = time.time()
        launch = self.phase_launch()
        nav = self.phase_navigation()
        ex = self.phase_exit()
        try:
            self.dev.stop(self.pkg)
        except Exception:
            pass
        effective = nav.get("effective_actions", 0)
        exploration = {
            # Pressing Back is not exploring: with no real action the ad checks saw only the first screen.
            "explored": effective > 0, "effective_actions": effective, "actions": nav.get("actions", 0),
            "canvas_taps": self.canvas_taps, "system_dialogs_closed": len(self.system_dialogs),
            "activities": sorted({s["activity"] for s in self.screens if s.get("activity")}),
            "screens_found": len(nav.get("screens") or []), "ended": nav.get("ended"),
            "ended_reason": nav.get("ended_reason"), "buttons_left": nav.get("buttons_left", 0),
            "not_tapped": len(nav.get("skipped") or []),
        }
        events = {"package": self.pkg, "screen_size": list(self.screen), "started_at": started,
                  "game_mode": self.game_mode or self.canvas_taps > 0, "exploration": exploration,
                  "system_dialogs": self.system_dialogs, "vision_guided": self.vision_locator is not None,
                  "duration_s": round(time.time() - started, 1), "launch": launch, "navigation": nav,
                  "exit": ex, "ad_events": self.ad_events, "screens": self.screens}
        write_json(self.out / "runtime_events.json", events)
        return events


def run_dynamic_crawl(apk_path: str | Path | None, app_package: str, rules: dict[str, Any], out_dir: str | Path,
                      serial: str | None = None, proxy: str | None = None, grant: bool = True,
                      known_ids_path: str | Path | None = None, game_mode: bool | None = False,
                      vision_locator: Callable[[str], tuple[float, float, str] | None] | None = None
                      ) -> dict[str, Any]:
    """Install, route through the proxy, crawl, and restore proxy settings."""
    dev = Device(serial)
    if known_ids_path:
        try:
            write_json(known_ids_path, {"android_id": dev.android_id()})
        except Exception:
            pass
    if apk_path:
        print(f"Installing {apk_path} on {dev.serial} ...")
        dev.install(str(apk_path), grant=grant)
    if proxy:
        dev.set_proxy(proxy)
    stop_file = Path(out_dir) / "stop_watch"            # the web page writes it: "stop exploring, write the report"
    stop_file.unlink(missing_ok=True)
    try:
        return RuntimeCrawler(dev, app_package, rules, out_dir, game_mode=game_mode,
                              vision_locator=vision_locator, stop_requested=stop_file.exists).run()
    finally:
        stop_file.unlink(missing_ok=True)
        if proxy:
            try:
                dev.clear_proxy()
            except Exception:
                pass

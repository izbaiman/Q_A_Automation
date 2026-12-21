"""Store listing checks (Metadata policy and Play Console declarations).

Input is a small JSON file that mirrors what you typed into Play Console > Store listing:

    {"title": "...", "short_description": "...", "full_description": "...",
     "developer_name": "...", "contains_ads": true, "in_app_purchases": false,
     "screenshots": ["shots/1.png", "shots/2.png"]}

Everything here is deterministic text analysis. Limits, word lists and thresholds live in the
rulebook under "listing". Judgement calls (is this claim misleading? does it imitate a brand?)
are left to the AI listing review and the checklist.
"""
from __future__ import annotations

import re
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Any

from policy_assistant.scanner.common import finding, load_json

TEXT_FIELDS = ("title", "short_description", "full_description", "developer_name")
FIELD_LABELS = {"title": "App title", "short_description": "Short description",
                "full_description": "Full description", "developer_name": "Developer name"}
EMOTICON_RE = re.compile(r"(?<!\w)(?:[:;=8][\-^']?[)(DPpOo3\]\[/\\|*]|<3|\^_\^|[xX]D)(?!\w)")
REPEATED_SPECIAL_RE = re.compile(r"([!?*#$~+=^|<>])\1+|\.{4,}")
STOPWORDS = frozenset("""a an and are as at be but by can for from get has have how in into is it its more most
my no not of on or our out so than that the their them then there these they this to up use was we what when
which who will with you your all any app apps also just new now one over very via""".split())
TESTIMONIAL_RES = [
    re.compile(r"[\"“][^\"”]{15,200}[\"”]\s*[-–—~]\s*[A-Z][\w.]*"),   # "Great app" - John
    re.compile(r"[★⭐]{3,}"),                                                            # star rows
    re.compile(r"(?i)\b(?:users?|players?|customers?|people)\s+(?:say|said|love|are saying)\b"),
    re.compile(r"(?i)\b[45](?:\.\d)?\s*(?:/\s*5\s*)?stars?\b"),
]
OTHER_APP_RE = re.compile(r"(?i)\b(?:better than|just like|similar to|alternative to|inspired by|clone of)\s+"
                          r"([A-Z][\w'&.]*(?:\s+[A-Z][\w'&.]*){0,3})")


def load_listing(path: str | Path) -> dict[str, Any]:
    """Load store_listing.json; screenshot paths are resolved relative to the file."""
    path = Path(path)
    listing = load_json(path)
    shots = []
    for item in listing.get("screenshots") or []:
        p = Path(item)
        shots.append(str(p if p.is_absolute() else (path.resolve().parent / p)))
    listing["screenshots"] = shots
    listing["_listing_dir"] = str(path.resolve().parent)
    return listing


def has_emoji(text: str) -> list[str]:
    """Names of emoji/pictographs in `text` (Unicode category So or the emoji blocks)."""
    found: list[str] = []
    for ch in text:
        if ch in "\u00a9\u00ae\u2122":   # (c) (R) TM are fine
            continue
        if unicodedata.category(ch) == "So" or 0x1F000 <= ord(ch) <= 0x1FAFF:
            name = f"emoji ({unicodedata.name(ch, 'symbol').lower()})"
            if name not in found:
                found.append(name)
    return found


def _term_regex(term: str) -> re.Pattern[str]:
    escaped = re.escape(term.strip())
    left = r"(?<![\w])" if term[:1].isalnum() else ""
    right = r"(?![\w])" if term[-1:].isalnum() else ""
    return re.compile(left + escaped.replace(r"\ ", r"[\s\-]*") + right, re.IGNORECASE)


def find_terms(text: str, terms: list[str]) -> list[str]:
    return [t for t in terms if _term_regex(t).search(text or "")]


def is_all_caps(text: str) -> bool:
    letters = [c for c in text if c.isalpha()]
    return len(letters) >= 6 and all(c.isupper() for c in letters) and len(text.split()) >= 2


def keyword_stuffing(text: str, cfg: dict[str, Any]) -> list[str]:
    """Reasons a description looks keyword-stuffed (empty list when it does not)."""
    reasons = []
    words = [w for w in re.findall(r"[^\W\d_]{3,}", (text or "").lower()) if w not in STOPWORDS]
    if len(words) >= int(cfg.get("stuffing_min_words", 40)):
        word, count = Counter(words).most_common(1)[0]
        if count >= int(cfg.get("stuffing_min_repeats", 8)) and count / len(words) >= float(cfg.get("stuffing_ratio", 0.07)):
            reasons.append(f"'{word}' appears {count} times ({count / len(words):.0%} of the words)")
    for line in (text or "").splitlines():
        items = [i.strip() for i in re.split(r"[,|•;/]", line) if i.strip()]
        if len(items) >= int(cfg.get("word_list_min_items", 10)) and all(len(i.split()) <= 3 for i in items):
            reasons.append(f"a list of {len(items)} keywords: '{line.strip()[:60]}...'")
            break
    return reasons


def analyze_listing(listing: dict[str, Any], rules: dict[str, Any], static_facts: dict[str, Any] | None = None,
                    network_capture: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    cfg = rules.get("listing", {})
    limits = cfg.get("limits", {})
    out: list[dict[str, Any]] = []
    text = {f: str(listing.get(f) or "") for f in TEXT_FIELDS}

    for field in ("title", "short_description", "full_description"):
        if not text[field].strip():
            out.append(finding("LIST-002", "listing", f"{FIELD_LABELS[field]} is empty", field=field))
    for field, limit in limits.items():
        if field in text and len(text[field]) > int(limit):
            out.append(finding("LIST-001", "listing", f"{FIELD_LABELS.get(field, field)} is {len(text[field])} "
                               f"characters (limit {limit})", field=field, length=len(text[field]), limit=limit))

    for field in ("title", "developer_name"):
        value = text[field]
        if not value:
            continue
        label = FIELD_LABELS[field]
        strong = find_terms(value, cfg.get("promo_terms_block", []))
        if strong:
            out.append(finding("LIST-003", "listing", f"{label} \"{value}\" contains {', '.join(repr(t) for t in strong)}",
                               field=field, terms=strong))
        weak = [t for t in find_terms(value, cfg.get("promo_terms_warn", [])) if t not in strong]
        if weak:
            out.append(finding("LIST-011", "listing", f"{label} \"{value}\" contains {', '.join(repr(t) for t in weak)}",
                               field=field, terms=weak))
        symbols = has_emoji(value)
        if EMOTICON_RE.search(value):
            symbols.append("emoticon")
        repeated = REPEATED_SPECIAL_RE.search(value)
        if repeated:
            symbols.append(f"repeated '{repeated.group(0)}'")
        if symbols:
            out.append(finding("LIST-004", "listing", f"{label} \"{value}\" contains {', '.join(symbols)}",
                               field=field, symbols=symbols))
        if is_all_caps(value):
            out.append(finding("LIST-005", "listing", f"{label} \"{value}\" is written in ALL CAPS", field=field))

    short = text["short_description"]
    advised = find_terms(short, cfg.get("promo_terms_block", []) + cfg.get("promo_terms_warn", []))
    advised += has_emoji(short)[:3]
    if REPEATED_SPECIAL_RE.search(short):
        advised.append(f"repeated '{REPEATED_SPECIAL_RE.search(short).group(0)}'")
    if advised:
        out.append(finding("LIST-012", "listing", f"Short description contains {', '.join(repr(a) for a in advised)}",
                           field="short_description", terms=advised))

    for field in ("short_description", "full_description"):
        for reason in keyword_stuffing(text[field], cfg):
            out.append(finding("LIST-006", "listing", f"{FIELD_LABELS[field]}: {reason}", field=field))
        hits = [m.group(0).strip()[:80] for rx in TESTIMONIAL_RES for m in [rx.search(text[field])] if m]
        if hits:
            out.append(finding("LIST-007", "listing", f"{FIELD_LABELS[field]} looks like it quotes user reviews or "
                               f"ratings: {'; '.join(repr(h) for h in hits[:3])}", field=field, kind="testimonial"))
        other = OTHER_APP_RE.search(text[field])
        if other:
            out.append(finding("LIST-007", "listing", f"{FIELD_LABELS[field]} compares the app with another product: "
                               f"'{other.group(0)}'", field=field, kind="comparison"))

    sdks = (static_facts or {}).get("sdks") or []
    perms = set(((static_facts or {}).get("manifest") or {}).get("permissions") or [])
    flows = (network_capture or {}).get("flows", []) if isinstance(network_capture, dict) else []
    ad_sdks = [s["name"] for s in sdks if s.get("type") == "ads"]
    ad_hosts = sorted({f.get("ad_network") for f in flows if f.get("ad_network")})
    if listing.get("contains_ads") is False and (ad_sdks or ad_hosts):
        seen = ", ".join(ad_sdks) if ad_sdks else "ad requests to " + ", ".join(ad_hosts)
        out.append(finding("LIST-008", "listing", f"Listing says the app has no ads, but the audit found {seen}",
                           ad_sdks=ad_sdks, ad_networks=ad_hosts))
    billing = [s["name"] for s in sdks if s.get("type") == "billing"]
    if listing.get("in_app_purchases") is False and (billing or "com.android.vending.BILLING" in perms):
        out.append(finding("LIST-009", "listing", "Listing says there are no in-app purchases, but the build "
                           f"contains {', '.join(billing) or 'the BILLING permission'}"))

    if "screenshots" in listing:
        shots = listing.get("screenshots") or []
        minimum = int(cfg.get("min_screenshots", 2))
        missing = [s for s in shots if not Path(s).exists()]
        if len(shots) - len(missing) < minimum:
            detail = f"{len(shots)} screenshot(s) listed" + (f", {len(missing)} not found on disk" if missing else "")
            out.append(finding("LIST-010", "listing", f"{detail}; Google Play needs at least {minimum}",
                               count=len(shots), missing=missing))
    return out

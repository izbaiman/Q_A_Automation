"""mitmproxy addon: Data Safety leak detection and ad-request policy audit.

Run it with mitmproxy's free CLI:

    mitmdump -s scanner/proxy_addon.py --listen-port 8080

Environment variables (all optional; main.py sets them when it launches the proxy):
    AUDIT_APP_CONFIG     path to app_config.json
    AUDIT_DATA_SAFETY    path to data_safety_declared.json
    AUDIT_CAPTURE_OUT    output file (default: ./network_capture.json)
    AUDIT_RULES          path to google_play_rules.json
    AUDIT_KNOWN_IDS      JSON file with {"advertising_id": "...", "android_id": "..."} captured from the device

All analysis lives in plain functions (no mitmproxy import), so it is unit-testable and
re-usable by the policy engine on a saved capture.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlsplit

# Allow `mitmdump -s scanner/proxy_addon.py` from the project root or elsewhere.
_ROOT = Path(__file__).resolve().parent.parent.parent    # the folder that holds policy_assistant/
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from policy_assistant.scanner.common import (  # noqa: E402
    declared_types, finding, host_matches, is_declared, load_config, load_data_safety,
    load_json, load_rules, mask, write_json,
)

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
ZERO_UUID = "00000000-0000-0000-0000-000000000000"
HEX16_RE = re.compile(r"^[0-9a-fA-F]{16}$")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_VALUE_RE = re.compile(r"^\+?[0-9][0-9 ()\-]{6,18}[0-9]$")
FLOAT_RE = re.compile(r"^-?\d{1,3}\.(\d+)$")

AAID_KEYS = {"adid", "gaid", "aaid", "idfa", "advertising_id", "advertisingid", "rdid", "google_ad_id",
             "gps_adid", "ifa", "device_ifa", "advertiser_id", "advertiserid", "googleadid", "ad_id"}
ANDROID_ID_KEYS = {"android_id", "androidid", "andid", "android_uuid", "device_android_id"}
LAT_KEYS = {"lat", "latitude", "geo_lat", "loc_lat", "user_lat"}
LON_KEYS = {"lon", "lng", "long", "longitude", "geo_lon", "geo_lng", "loc_lon", "user_lon", "user_lng"}
LATLON_KEYS = {"ll", "latlng", "latlon", "geo", "location"}
PHONE_KEYS_RE = re.compile(r"(phone|msisdn|mobile|tel(ephone)?_?(number)?$)", re.I)
TRUTHY = {"1", "true", "yes", "on"}

DATA_TYPE_LABELS = {
    "device_or_other_ids": "Device or other IDs",
    "precise_location": "Precise location",
    "approximate_location": "Approximate location",
    "email_address": "Email address",
    "phone_number": "Phone number",
}


# --------------------------------------------------------------------------------------
# Body parsing
# --------------------------------------------------------------------------------------
def _flatten(obj: Any, prefix: str = "") -> Iterable[tuple[str, str]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _flatten(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _flatten(v, f"{prefix}[{i}]")
    elif obj is not None:
        yield prefix, str(obj).lower() if isinstance(obj, bool) else str(obj)


def extract_params(url: str, body: bytes | str | None, content_type: str = "") -> tuple[list[tuple[str, str]], str]:
    """Return ([(key_path, value)], raw_text) from query string and body."""
    params: list[tuple[str, str]] = list(parse_qsl(urlsplit(url).query, keep_blank_values=True))
    text = ""
    if body:
        text = body.decode("utf-8", errors="replace") if isinstance(body, (bytes, bytearray)) else str(body)
        stripped = text.strip()
        parsed = False
        if "json" in content_type.lower() or stripped[:1] in ("{", "["):
            try:
                params.extend(_flatten(json.loads(stripped)))
                parsed = True
            except ValueError:
                pass
        if not parsed and ("x-www-form-urlencoded" in content_type.lower() or
                           re.fullmatch(r"[^=&\s]+=[^&\s]*(&[^=&\s]+=[^&\s]*)*", stripped or "-")):
            params.extend(parse_qsl(stripped, keep_blank_values=True))
    # JSON nested inside a form/query value (common for ad SDKs)
    extra: list[tuple[str, str]] = []
    for k, v in params:
        if v[:1] in ("{", "[") and len(v) < 200_000:
            try:
                extra.extend((f"{k}.{kk}", vv) for kk, vv in _flatten(json.loads(v)))
            except ValueError:
                pass
    return params + extra, text


def _leaf(key: str) -> str:
    return re.split(r"[.\[]", key.lower())[-1].rstrip("]") if key else ""


# --------------------------------------------------------------------------------------
# Detection
# --------------------------------------------------------------------------------------
def detect_data_types(params: list[tuple[str, str]], raw_text: str, known_ids: dict[str, str] | None = None,
                      url: str = "") -> list[dict[str, str]]:
    """Find personal/device data in a request. Returns [{type, key, value_masked, signal}]."""
    known_ids = known_ids or {}
    hits: list[dict[str, str]] = []

    def add(dtype: str, key: str, value: str, signal: str) -> None:
        if not any(h["type"] == dtype and h["key"] == key for h in hits):
            hits.append({"type": dtype, "key": key, "value_masked": mask(value), "signal": signal})

    lat = lon = None
    for key, value in params:
        leaf = _leaf(key)
        v = value.strip()
        if leaf in AAID_KEYS and UUID_RE.match(v) and v != ZERO_UUID:
            add("device_or_other_ids", key, v, "advertising_id")
        elif leaf in ANDROID_ID_KEYS and (HEX16_RE.match(v) or len(v) >= 8):
            add("device_or_other_ids", key, v, "android_id")
        if leaf in LAT_KEYS and FLOAT_RE.match(v):
            lat = (key, v)
        if leaf in LON_KEYS and FLOAT_RE.match(v):
            lon = (key, v)
        if leaf in LATLON_KEYS and "," in v:
            parts = [p.strip() for p in v.split(",")[:2]]
            if len(parts) == 2 and all(FLOAT_RE.match(p) for p in parts):
                decimals = min(len(FLOAT_RE.match(p).group(1)) for p in parts)
                add("precise_location" if decimals >= 4 else "approximate_location", key, v, "lat_lon_pair")
        if EMAIL_RE.fullmatch(v):
            add("email_address", key, v, "email_pattern")
        if PHONE_KEYS_RE.search(leaf) and PHONE_VALUE_RE.match(v):
            add("phone_number", key, v, "phone_key")

    if lat and lon:
        decimals = min(len(FLOAT_RE.match(lat[1]).group(1)), len(FLOAT_RE.match(lon[1]).group(1)))
        add("precise_location" if decimals >= 4 else "approximate_location",
            f"{lat[0]}+{lon[0]}", f"{lat[1]},{lon[1]}", "lat_lon_keys")

    haystack = raw_text + " " + url
    for id_name, dtype in (("advertising_id", "device_or_other_ids"), ("android_id", "device_or_other_ids"),
                           ("email", "email_address"), ("phone", "phone_number")):
        val = (known_ids.get(id_name) or "").strip()
        if val and val != ZERO_UUID and val.lower() in haystack.lower():
            add(dtype, f"<raw:{id_name}>", val, f"known_{id_name}")
    if not any(h["type"] == "email_address" for h in hits):
        m = EMAIL_RE.search(raw_text)
        if m and not m.group(0).lower().endswith((".png", ".jpg", ".js")):
            add("email_address", "<raw-body>", m.group(0), "email_pattern")
    return hits


def ad_network_for(host: str, rules: dict[str, Any]) -> str | None:
    host = (host or "").lower()
    for pattern, name in rules["ad_network_hosts"].items():
        if "." in pattern:
            if host == pattern or host.endswith("." + pattern):
                return name
        elif pattern in host:
            return name
    return None


def inspect_ad_params(params: list[tuple[str, str]], rules: dict[str, Any]) -> dict[str, Any]:
    cfg = rules["ad_request_params"]
    child_keys = set(cfg["child_directed_keys"])
    rating_keys = set(cfg["max_rating_keys"])
    child_flag: str | None = None
    max_rating: str | None = None
    for key, value in params:
        leaf = _leaf(key)
        if leaf in child_keys:
            child_flag = value
        if leaf in rating_keys and value:
            max_rating = value.strip().upper()
    return {
        "child_directed_flag": child_flag,
        "child_directed": child_flag is not None and child_flag.strip().lower() in TRUTHY,
        "max_ad_content_rating": max_rating,
    }


def analyze_request(url: str, method: str, headers: dict[str, str] | None, body: bytes | str | None,
                    rules: dict[str, Any], known_ids: dict[str, str] | None = None) -> dict[str, Any]:
    """Pure analysis of one request; the result is what network_capture.json stores per flow."""
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    parts = urlsplit(url)
    params, text = extract_params(url, body, headers.get("content-type", ""))
    ad_network = ad_network_for(parts.hostname or "", rules)
    record: dict[str, Any] = {
        "ts": round(time.time(), 3),
        "method": method,
        "scheme": parts.scheme,
        "host": parts.hostname or "",
        "path": parts.path,
        "data_detected": detect_data_types(params, text, known_ids, url),
        "ad_network": ad_network,
    }
    if ad_network:
        record["ad_params"] = inspect_ad_params(params, rules)
    return record


# --------------------------------------------------------------------------------------
# Policy checks on a capture
# --------------------------------------------------------------------------------------
def analyze_capture(capture: dict[str, Any] | list[dict[str, Any]], config: dict[str, Any], rules: dict[str, Any],
                    data_safety: dict[str, Any] | None) -> list[dict[str, Any]]:
    flows = capture.get("flows", []) if isinstance(capture, dict) else capture
    out: list[dict[str, Any]] = []
    seen: set[tuple] = set()
    audience = config.get("target_audience", "general")
    first_party = list(config.get("first_party_domains") or [])
    declared = declared_types(data_safety)
    claims_encrypted = bool((data_safety or {}).get("encrypted_in_transit", False))
    app_max = rules["content_rating_to_max_ad"].get(config.get("content_rating", "Everyone"), "G")
    order = rules["ad_request_params"]["rating_order"]

    def emit(key: tuple, f: dict[str, Any]) -> None:
        if key not in seen:
            seen.add(key)
            # Request time + path let the engine show the screen that was up when the data left the device.
            f["details"].setdefault("ts", flow.get("ts"))
            f["details"].setdefault("request_path", flow.get("path"))
            out.append(f)

    for flow in flows:
        host = flow.get("host", "")
        third_party = not host_matches(host, first_party)
        for hit in flow.get("data_detected", []):
            dtype = hit["type"]
            label = DATA_TYPE_LABELS.get(dtype, dtype)
            if data_safety is not None and not is_declared(dtype, declared):
                emit(("DS-001", dtype, host), finding(
                    "DS-001", "network", f"{label} sent to {host} via '{hit['key']}' ({hit['value_masked']})",
                    data_type=dtype, host=host, key=hit["key"], signal=hit["signal"]))
            elif data_safety is not None and third_party:
                entry = declared.get(dtype) or declared.get("precise_location", {})
                if not entry.get("shared"):
                    emit(("DS-004", dtype, host), finding(
                        "DS-004", "network", f"{label} sent to third-party host {host} but declared not shared",
                        data_type=dtype, host=host))
            if flow.get("scheme") == "http" and claims_encrypted:
                emit(("DS-005", host), finding("DS-005", "network", f"{label} sent over plain HTTP to {host}",
                                               data_type=dtype, host=host))

        ad = flow.get("ad_params")
        if not ad:
            continue
        net = flow.get("ad_network")
        if audience == "kids":
            if not ad.get("child_directed"):
                emit(("FAM-001", host), finding(
                    "FAM-001", "network",
                    f"{net} request to {host} has child-directed flag = {ad.get('child_directed_flag')!r}",
                    host=host, network=net))
            if any(h["signal"] in ("advertising_id", "known_advertising_id") for h in flow.get("data_detected", [])):
                emit(("FAM-002", host), finding("FAM-002", "network", f"Advertising ID sent to {net} ({host})",
                                                host=host, network=net))
        rating = ad.get("max_ad_content_rating")
        if rating in order and app_max in order and order.index(rating) > order.index(app_max):
            emit(("ADS-001", host, rating), finding(
                "ADS-001", "network",
                f"{net} request asks for max_ad_content_rating={rating}; app rating "
                f"'{config.get('content_rating')}' allows at most {app_max}",
                host=host, requested=rating, allowed=app_max))
        elif rating is None and audience in ("kids", "mixed"):
            emit(("ADS-002", host), finding("ADS-002", "network", f"{net} request to {host} has no max ad rating",
                                            host=host))
    return out


# --------------------------------------------------------------------------------------
# TLS interception failures (certificate pinning / untrusted CA)
# --------------------------------------------------------------------------------------
def owner_for_host(host: str, rules: dict[str, Any]) -> str | None:
    host = (host or "").lower()
    for domain, name in (rules.get("sdk_hosts") or {}).items():
        if host == domain or host.endswith("." + domain):
            return name
    return ad_network_for(host, rules)


def record_tls_failure(store: dict[str, dict[str, Any]], host: str | None, side: str, error: str | None,
                       rules: dict[str, Any]) -> dict[str, Any] | None:
    """Add/update one failed-interception domain. side = 'client' (app rejected our cert) or 'server'."""
    if not host:
        return None
    host = host.lower().rstrip(".")
    entry = store.get(host)
    if entry is None:
        entry = store[host] = {"domain": host, "sides": [], "count": 0, "first_seen": round(time.time(), 3),
                               "owner": owner_for_host(host, rules), "error": (error or "")[:300]}
    if side not in entry["sides"]:
        entry["sides"].append(side)
    entry["count"] += 1
    return entry


def tls_domain(data: Any) -> tuple[str | None, str | None]:
    """Extract (domain, error) from a mitmproxy TlsData object, tolerating version differences."""
    conn = getattr(data, "conn", None)
    ctx = getattr(data, "context", None)
    host = getattr(conn, "sni", None) or getattr(getattr(ctx, "client", None), "sni", None)
    if not host:
        addr = getattr(getattr(ctx, "server", None), "address", None) or getattr(conn, "address", None)
        if addr:
            host = addr[0]
    error = getattr(conn, "error", None)
    return (str(host) if host else None), (str(error) if error else None)


def analyze_tls_failures(capture: dict[str, Any] | list[dict[str, Any]],
                         rules: dict[str, Any]) -> list[dict[str, Any]]:
    """One NET-001 WARN listing every domain whose traffic could not be inspected."""
    if not isinstance(capture, dict):
        return []
    ignore = {h.lower() for h in rules.get("tls_ignore_hosts", [])}
    pinned = [p for p in capture.get("pinned_domains", []) or [] if p.get("domain", "").lower() not in ignore]
    if not pinned:
        return []
    pinned.sort(key=lambda p: (p.get("owner") is None, p["domain"]))
    shown = []
    for p in pinned[:15]:
        label = p["domain"]
        if p.get("owner"):
            label += f" ({p['owner']})"
        if p.get("sides") == ["server"]:
            label += " [server-side TLS error]"
        shown.append(label)
    more = f" and {len(pinned) - 15} more" if len(pinned) > 15 else ""
    return [finding("NET-001", "network",
                    f"TLS interception failed for {len(pinned)} domain(s), traffic not inspected: "
                    f"{', '.join(shown)}{more}",
                    domains=[p["domain"] for p in pinned],
                    owners=sorted({p["owner"] for p in pinned if p.get("owner")}))]


# --------------------------------------------------------------------------------------
# mitmproxy addon
# --------------------------------------------------------------------------------------
class AuditAddon:
    def __init__(self) -> None:
        self.rules = load_rules(os.environ.get("AUDIT_RULES") or None)
        cfg_path = os.environ.get("AUDIT_APP_CONFIG")
        self.config = load_config(cfg_path) if cfg_path else load_config(None)
        ds_path = os.environ.get("AUDIT_DATA_SAFETY")
        try:
            self.data_safety = load_data_safety(self.config, ds_path)
        except FileNotFoundError as exc:
            print(f"[playaudit] {exc}; Data Safety cross-check disabled")
            self.data_safety = None
        self.known_ids = dict(self.config.get("known_identifiers") or {})
        ids_path = os.environ.get("AUDIT_KNOWN_IDS")
        if ids_path and Path(ids_path).exists():
            self.known_ids.update({k: v for k, v in load_json(ids_path).items() if v})
        self.out_path = Path(os.environ.get("AUDIT_CAPTURE_OUT", "network_capture.json"))
        self.flows: list[dict[str, Any]] = []
        self.pinned: dict[str, dict[str, Any]] = {}
        self._seen_findings: set[tuple] = set()
        self._flush()

    def _reload_known_ids(self) -> None:
        ids_path = os.environ.get("AUDIT_KNOWN_IDS")
        if ids_path and Path(ids_path).exists():
            try:
                self.known_ids.update({k: v for k, v in load_json(ids_path).items() if v})
            except (OSError, ValueError):
                pass

    def _flush(self) -> None:
        write_json(self.out_path, {"generated_by": "playaudit-proxy-addon", "flows": self.flows,
                                   "pinned_domains": sorted(self.pinned.values(), key=lambda p: p["domain"])})

    def _tls_failed(self, data: Any, side: str) -> None:
        host, error = tls_domain(data)
        entry = record_tls_failure(self.pinned, host, side, error, self.rules)
        if entry and entry["count"] == 1:
            owner = f" ({entry['owner']})" if entry.get("owner") else ""
            print(f"[playaudit] TLS interception failed ({side}) for {entry['domain']}{owner}: not inspected")
        self._flush()

    def tls_failed_client(self, data: Any) -> None:  # mitmproxy hook: app rejected the mitm certificate
        self._tls_failed(data, "client")

    def tls_failed_server(self, data: Any) -> None:  # mitmproxy hook: upstream TLS handshake failed
        self._tls_failed(data, "server")

    def request(self, flow: Any) -> None:  # mitmproxy hook
        req = flow.request
        if len(self.flows) % 25 == 0:
            self._reload_known_ids()
        try:
            body = req.get_content(strict=False)
        except Exception:
            body = req.raw_content
        record = analyze_request(req.pretty_url, req.method, dict(req.headers), body, self.rules, self.known_ids)
        if not record["data_detected"] and not record["ad_network"]:
            record = {k: record[k] for k in ("ts", "method", "scheme", "host", "path")} | {
                "data_detected": [], "ad_network": None}
        self.flows.append(record)
        for f in analyze_capture([record], self.config, self.rules, self.data_safety):
            key = (f["rule_id"], f["evidence"])
            if key not in self._seen_findings:
                self._seen_findings.add(key)
                print(f"[playaudit] {f['rule_id']}: {f['evidence']}")
        self._flush()

    def done(self) -> None:  # mitmproxy hook
        self._flush()


addons = [AuditAddon()] if "mitmproxy" in sys.modules else []

"""Runs the QA tool's own policy engine and phone forecast inside the browser (Pyodide).

Nothing is re-implemented here: the policy check is policy_assistant/, the wording is play_policy.py and the
forecast is static_worker.py, all copied unchanged from the project by web/build.mjs. This file only feeds them
the APK the user picked and returns JSON to the page.
"""
from __future__ import annotations

import json
import os
import re
import struct
import sys
import types
import zipfile

import play_policy
from policy_assistant.auditor.coverage import applicable_questions, load_policy_map, normalise_answers
from policy_assistant.auditor.policy_engine import compile_report, render_markdown
from policy_assistant.scanner.common import load_config, load_rules
from policy_assistant.scanner.static_audit import (
    analyze_static, dex_strings, extract_facts, parse_manifest_bytes, summarize_manifest,
)

APK = "/apk/app.apk"
CONVERT = ("Convert it to a single universal APK first (for example with bundletool: build-apks --mode=universal), "
           "or ask the developer for a universal APK.")


# ---------------------------------------------------------------- the upload
def _problem(filename: str) -> str:
    """"" when the file is one installable APK, else what is wrong (same rules as check_apk_upload in app.py)."""
    name = filename.lower()
    try:
        with zipfile.ZipFile(APK) as z:
            names = set(z.namelist())
            if "BundleConfig.pb" in names or "base/manifest/AndroidManifest.xml" in names or name.endswith(".aab"):
                return "This is an Android App Bundle (.aab), which phones cannot install directly. " + CONVERT
            if any(n.lower().endswith(".apk") for n in names) or name.endswith((".xapk", ".apks", ".apkm")):
                return "This is a bundle of several APKs, not one APK. " + CONVERT
            if "AndroidManifest.xml" not in names:
                return "This is a zip file, but not an Android app (it has no AndroidManifest.xml)."
            root = parse_manifest_bytes(z.read("AndroidManifest.xml"))
    except zipfile.BadZipFile:
        return "This is not an APK, or the file is damaged. Get the APK again and retry."
    except Exception as exc:
        return f"This file could not be read as an Android app ({type(exc).__name__})."
    attrs = root["attrs"]
    app = next((c["attrs"] for c in root["children"] if c["tag"] == "application"), {})
    if attrs.get("split"):
        return f"This is only one part of a split app (split '{attrs['split']}'), not the app itself. " + CONVERT
    if str(attrs.get("isSplitRequired")).lower() == "true" or str(app.get("isSplitRequired")).lower() == "true" \
            or attrs.get("requiredSplitTypes"):
        return "This is the base part of a split app and will not install without its other parts. " + CONVERT
    if not attrs.get("package"):
        return "This app has no package name, so it cannot be installed."
    return ""


def inspect(filename: str) -> str:
    """Reads the APK once. The facts are small and are kept, so answers can change later without the file."""
    problem = _problem(filename)
    if problem:
        return json.dumps({"problem": problem})
    facts = extract_facts(APK, load_rules(None))
    facts["input_path"] = facts["analyzed_apk"] = facts["apk_path"] = filename
    return json.dumps({"facts": facts}, default=str)


# ---------------------------------------------------------------- the policy check
def _config(facts: dict, settings: dict) -> dict:
    cfg = load_config(None)
    cfg["package_name"] = facts["manifest"]["package"]
    cfg["app_name"] = settings.get("appName") or ""
    cfg["target_audience"] = settings.get("audience") or "general"
    cfg["privacy_policy_url"] = (settings.get("privacyUrl") or "").strip()
    cfg["features"] = {k: v for k, v in (settings.get("features") or {}).items() if isinstance(v, bool)}
    return cfg


def evaluate(facts_json: str, settings_json: str) -> str:
    facts, settings = json.loads(facts_json), json.loads(settings_json)
    bad_url = play_policy.check_url(settings.get("privacyUrl") or "")
    if bad_url:
        return json.dumps({"problem": bad_url})
    cfg, rules, pmap = _config(facts, settings), load_rules(None), load_policy_map()
    static = {"facts": facts, "findings": analyze_static(facts, cfg, rules, None)}
    report = compile_report(cfg, rules, None, static, None, None, use_llm=False, mode="static",
                            listing=settings.get("listing") or None,
                            answers=normalise_answers(settings.get("answers")), screens=[], ai_provider="off",
                            policy_map=pmap)
    questions = applicable_questions(pmap, report["coverage"]["features"])
    return json.dumps({"report": report, "summary": play_policy.summary_line(report),
                       "questions": [{k: q.get(k) for k in ("id", "text", "ok", "fix", "policy", "policy_id")}
                                     for q in questions]}, default=str)


def markdown(report_json: str) -> str:
    return render_markdown(json.loads(report_json))


# ---------------------------------------------------------------- the phone forecast
def _dex_members(data: bytes) -> tuple[set, set]:
    """(classes, methods) a DEX defines or calls, which is what androguard counts on the server."""
    strings = dex_strings(data)
    if not strings:
        return set(), set()
    (types_n, types_off, protos_n, protos_off) = struct.unpack_from("<4I", data, 0x40)
    (methods_n, methods_off, classes_n, classes_off) = struct.unpack_from("<4I", data, 0x58)
    names = [strings[i] for i in struct.unpack_from(f"<{types_n}I", data, types_off)]
    protos = []
    for i in range(protos_n):
        _shorty, ret, params = struct.unpack_from("<3I", data, protos_off + 12 * i)
        args: tuple = ()
        if params:
            n = struct.unpack_from("<I", data, params)[0]
            args = tuple(names[t] for t in struct.unpack_from(f"<{n}H", data, params + 4))
        protos.append((args, names[ret]))
    methods = set()
    for i in range(methods_n):
        cls, proto, name = struct.unpack_from("<HHI", data, methods_off + 8 * i)
        methods.add((names[cls], strings[name], protos[proto]))
    classes = {names[struct.unpack_from("<I", data, classes_off + 32 * i)[0]] for i in range(classes_n)}
    return classes | {m[0] for m in methods}, methods


class _Manifest:
    """The few androguard APK calls static_worker.py makes, answered by the policy engine's own parser."""

    def __init__(self, root: dict) -> None:
        self.root, self.info = root, summarize_manifest(root)
        self.sdk = next((c["attrs"] for c in root["children"] if c["tag"] == "uses-sdk"), {})
        app = next((c for c in root["children"] if c["tag"] == "application"), {"attrs": {}, "children": []})
        self.activities = [c["attrs"].get("name") for c in app["children"] if c["tag"] == "activity"]

    def get_min_sdk_version(self): return self.sdk.get("minSdkVersion")
    def get_target_sdk_version(self): return self.sdk.get("targetSdkVersion")
    def get_permissions(self): return self.info["permissions"]
    def get_activities(self): return self.activities
    def get_services(self): return self.info["services"]
    def get_receivers(self): return self.info["receivers"]
    def get_android_manifest_axml(self): return self

    def get_xml(self) -> str:
        flag = self.info["uses_cleartext_traffic"]
        return "" if flag is None else f'usesCleartextTraffic="{str(flag).lower()}"'


class _Code:
    def __init__(self, classes: set, methods: set) -> None:
        self.classes, self.methods = classes, methods

    def get_methods(self): return self.methods
    def get_classes(self): return [types.SimpleNamespace(name=c) for c in self.classes]


def _analyze_apk(path: str):
    classes: set = set()
    methods: set = set()
    with zipfile.ZipFile(path) as z:
        root = parse_manifest_bytes(z.read("AndroidManifest.xml"))
        for name in z.namelist():
            if re.fullmatch(r"classes\d*\.dex", name):
                c, m = _dex_members(z.read(name))
                classes |= c
                methods |= m
    return _Manifest(root), None, _Code(classes, methods)


def forecast() -> str:
    """static_worker.py, unchanged: its androguard and server calls are answered here instead."""
    sent: list = []

    def post(url, json=None, **_kw):
        sent.extend(json["events"] if "events" in json else [json])

    for name, attrs in (("androguard", {}), ("androguard.misc", {"AnalyzeAPK": _analyze_apk}),
                        ("requests", {"post": post})):
        module = types.ModuleType(name)
        module.__dict__.update(attrs)
        sys.modules[name] = module
    sys.modules.pop("static_worker", None)
    sys.argv = ["static_worker.py", APK, "browser"]
    os.environ["QA_REFERENCE"] = "[]"
    import static_worker

    static_worker.StaticWorker(APK).analyze()
    rows = [[e["device"], e["status"], e["note"].split(" · ", 1)[-1], e["metadata"]["confidence"],
             e["metadata"]["device_api"]] for e in sent if e.get("type") == "PREDICTION"]
    if not rows:
        raise RuntimeError("the forecast produced no result")
    first = next(e["metadata"] for e in sent if e.get("type") == "PREDICTION")
    return json.dumps({"rows": rows, "scope": next((e["note"] for e in sent if e.get("activity") == "SIMULATION SCOPE"), ""),
                       "app": {k: first[k] for k in ("framework", "dex_methods", "apk_abis")}})

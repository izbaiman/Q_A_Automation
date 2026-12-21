"""Google Play policy pre-check for every uploaded APK.

Runs the policy assistant (playaudit, in policy_assistant/ or the folder set by QA_POLICY_ASSISTANT) in its
static mode: the build only, no emulator, no traffic capture and no AI. That takes seconds and needs nothing
beyond Python. Its findings become POLICY rows on the dashboard and a section of the report.

The check must see the APK exactly as uploaded: the test pipeline re-signs a copy, which changes the
zip layout that the 16 KB alignment rule (TECH-007) looks at.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading

import config

SEVERITY_STATUS = {"BLOCK": "❌ VIOLATION", "WARN": "⚠️ WARNING", "REVIEW": "ℹ️ INFO", "INFO": "ℹ️ INFO"}
VERDICT_STATUS = {"BLOCK": "❌ VIOLATION", "WARN": "⚠️ WARNING", "PASS": "✅ OK"}
DEVICE = "Google Play policy"


def available() -> bool:
    return os.path.isfile(os.path.join(config.POLICY_ASSISTANT, "main.py"))


def report_path(run_id: str) -> str:
    return os.path.join(config.BASE, "play_policy", f"{run_id}.json")


def load(run_id: str) -> dict | None:
    try:
        with open(report_path(run_id), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


_urls_lock = threading.Lock()


def _urls_file() -> str:
    return os.path.join(config.BASE, "play_policy", "privacy_urls.json")


def _read_urls() -> dict:
    try:
        with open(_urls_file(), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def remembered_url(package: str) -> str:
    """The privacy policy URL last given for this app (by package name), or ""."""
    with _urls_lock:
        return str(_read_urls().get(package) or "") if package else ""


def remember_url(package: str, url: str) -> None:
    if not package or not url:
        return
    with _urls_lock:
        urls = _read_urls()
        urls[package] = url
        os.makedirs(os.path.dirname(_urls_file()), exist_ok=True)
        with open(_urls_file(), "w", encoding="utf-8") as f:
            json.dump(urls, f, ensure_ascii=False, indent=1)


def check_url(url: str) -> str:
    """"" when the privacy policy URL is acceptable as input (empty is fine), else the reason."""
    url = (url or "").strip()
    if not url:
        return ""
    if len(url) > 500 or any(c.isspace() for c in url):
        return "The privacy policy URL is not a valid web address."
    if not url.lower().startswith(("https://", "http://")) or len(url.split("://", 1)[1]) < 4:
        return "The privacy policy URL must be a web address starting with https://"
    return ""


def _config_with_url(out: str, url: str) -> str:
    """Writes the app config for this run: QA_POLICY_CONFIG (if set) with this privacy policy URL."""
    base: dict = {}
    if config.POLICY_CONFIG:
        with open(config.POLICY_CONFIG, encoding="utf-8") as f:
            base = json.load(f)
        ds = base.get("data_safety_file")
        if ds and not os.path.isabs(ds):      # the copy lives elsewhere: keep the Data Safety file findable
            base["data_safety_file"] = os.path.join(os.path.dirname(os.path.abspath(config.POLICY_CONFIG)), ds)
    base["privacy_policy_url"] = url
    path = os.path.join(out, "app_config.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(base, f, ensure_ascii=False, indent=1)
    return path


def run(run_id: str, apk_path: str, timeout: int = 600, privacy_url: str = "",
        url_source: str = "") -> tuple[dict | None, str]:
    """Runs the static check. Returns (report, "") or (None, reason)."""
    if not available():
        return None, f"policy assistant not found in {config.POLICY_ASSISTANT}"
    out = os.path.join(config.BASE, "play_policy", f"work_{run_id}")
    os.makedirs(out, exist_ok=True)
    cmd = [sys.executable, os.path.join(config.POLICY_ASSISTANT, "main.py"), os.path.abspath(apk_path),
           "--mode", "static", "--no-llm", "--ai", "off", "--out", out]
    if privacy_url:
        cmd += ["--config", _config_with_url(out, privacy_url)]
    elif config.POLICY_CONFIG:
        cmd += ["--config", config.POLICY_CONFIG]
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    try:
        p = subprocess.run(cmd, cwd=config.POLICY_ASSISTANT, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return None, f"the policy check took longer than {timeout} s"
    src = os.path.join(out, "compliance_report.json")
    if p.returncode == 3 or not os.path.exists(src):   # 0 PASS, 1 WARN, 2 BLOCK, 3 error
        tail = (p.stderr or p.stdout or "").strip().splitlines()[-1:] or ["no output"]
        return None, f"the policy check failed: {tail[0][:300]}"
    with open(src, encoding="utf-8") as f:
        report = json.load(f)
    report["qa_privacy_url"] = {"url": privacy_url, "source": url_source} if privacy_url else \
        {"url": "", "source": "app config" if config.POLICY_CONFIG else ""}
    with open(report_path(run_id), "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False)
    return report, ""


def summary_line(report: dict) -> str:
    c = report.get("counts") or {}
    cov = (report.get("coverage") or {}).get("counts") or {}
    parts = [f"{c.get('BLOCK', 0)} blocker(s)", f"{c.get('WARN', 0)} warning(s)"]
    open_ = cov.get("needs_answer", 0) + cov.get("not_run", 0)
    text = f"Verdict {report.get('verdict', '?')}: " + ", ".join(parts) + "."
    if open_:
        text += (f" {open_} of {(report.get('coverage') or {}).get('policies', '?')} policies need answers or "
                 "checks this build scan cannot do (store listing, Data Safety form, ads on a device).")
    return text


def events(run_id: str, report: dict) -> list[dict]:
    """Dashboard rows: one summary row, then one per finding (blockers first)."""
    rows = [{"run_id": run_id, "type": "POLICY", "device": DEVICE, "activity": "Google Play verdict",
             "status": VERDICT_STATUS.get(report.get("verdict"), "ℹ️ INFO"), "note": summary_line(report)}]
    order = {"BLOCK": 0, "WARN": 1, "REVIEW": 2, "INFO": 3}
    for f in sorted(report.get("findings") or [], key=lambda f: order.get(f.get("severity"), 9)):
        title = f.get("plain_title") or f.get("title") or f.get("rule_id", "")
        note = f.get("plain_fix") or f.get("remediation") or ""
        dev = "\n".join(x for x in (
            f"Rule: {f.get('rule_id', '')} · {f.get('category', '')} · {f.get('severity', '')}",
            f"Policy: {f.get('policy_ref', '')}" if f.get("policy_ref") else "",
            f"Why it matters: {f['why']}" if f.get("why") else "",
            f"Found: {f.get('evidence', '')}",
            "",
            f"For your developer: {f.get('title', '')}",
            f.get("remediation", ""),
        ) if x is not None)
        rows.append({"run_id": run_id, "type": "POLICY", "device": DEVICE, "activity": title,
                     "status": SEVERITY_STATUS.get(f.get("severity"), "ℹ️ INFO"), "note": note,
                     "stacktrace": dev, "rule": f.get("rule_id", "")})
    return rows

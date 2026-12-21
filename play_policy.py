"""Policy and security check of every uploaded APK, done by the policy engine in policy_assistant/.

The server calls the engine directly in its build-only mode: no emulator, no traffic capture and no AI, so it
takes seconds and needs nothing beyond Python. It checks Google Play's policies (rules TECH, PERM, SDK, API,
PAY, DS ...) and Android security hygiene (SEC-*, informational). Its findings become POLICY rows on the
dashboard and the "Policy & security" section of the report.

The check must see the APK exactly as uploaded: the test pipeline re-signs a copy, which changes the
zip layout that the 16 KB alignment rule (TECH-007) looks at.
"""
from __future__ import annotations

import json
import os
import threading

import config
from policy_assistant.auditor.coverage import load_policy_map, normalise_answers
from policy_assistant.auditor.policy_engine import compile_report, write_reports
from policy_assistant.scanner.common import load_config, load_data_safety, load_rules
from policy_assistant.scanner.static_audit import run_static_audit

SEVERITY_STATUS = {"BLOCK": "❌ VIOLATION", "WARN": "⚠️ WARNING", "REVIEW": "ℹ️ INFO", "INFO": "ℹ️ INFO"}
# The verdict row sums up the findings below it, so its status is one the dashboard does not count again.
VERDICT_STATUS = {"BLOCK": "⛔ BLOCK", "WARN": "⚠️ WARN", "PASS": "✅ PASS"}
DEVICE = "Policy check"


def enabled() -> bool:
    return config.PLAY_POLICY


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


def app_config(privacy_url: str = "") -> dict:
    """QA_POLICY_CONFIG (or the defaults), with the privacy policy URL given for this run."""
    cfg = load_config(config.POLICY_CONFIG or None)
    if privacy_url:
        cfg["privacy_policy_url"] = privacy_url
    return cfg


def run(run_id: str, apk_path: str, privacy_url: str = "", url_source: str = "",
        log=lambda msg: None) -> tuple[dict | None, str]:
    """Checks the build. Returns (report, "") or (None, reason)."""
    out = os.path.join(config.BASE, "play_policy", f"work_{run_id}")
    os.makedirs(out, exist_ok=True)
    cfg = app_config(privacy_url)
    rules = load_rules(None)
    data_safety = load_data_safety(cfg)
    static = run_static_audit(apk_path, cfg, rules, data_safety, workdir=os.path.join(out, "bundletool"))
    cfg["package_name"] = static["facts"]["manifest"]["package"]
    report = compile_report(cfg, rules, data_safety, static, None, None, use_llm=False, mode="static",
                            answers=normalise_answers(cfg.get("policy_answers")), screens=[], ai_provider="off",
                            policy_map=load_policy_map(), log=log)
    write_reports(report, out)            # compliance_report.json + COMPLIANCE_REPORT.md, as the CLI writes them
    report["qa_privacy_url"] = {"url": privacy_url, "source": url_source} if privacy_url else \
        {"url": cfg.get("privacy_policy_url") or "", "source": "app config" if cfg.get("privacy_policy_url") else ""}
    with open(report_path(run_id), "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, default=str)
    return report, ""


def summary_line(report: dict) -> str:
    c = report.get("counts") or {}
    cov = (report.get("coverage") or {}).get("counts") or {}
    parts = [f"{c.get('BLOCK', 0)} blocker(s)", f"{c.get('WARN', 0)} warning(s)"]
    if c.get("INFO") or c.get("REVIEW"):
        parts.append(f"{c.get('INFO', 0) + c.get('REVIEW', 0)} note(s)")
    open_ = cov.get("needs_answer", 0) + cov.get("not_run", 0)
    text = f"Verdict {report.get('verdict', '?')}: " + ", ".join(parts) + "."
    if open_:
        text += (f" {open_} of {(report.get('coverage') or {}).get('policies', '?')} policies need answers or "
                 "checks this build scan cannot do (store listing, Data Safety form, ads on a device).")
    return text


SEVERITY_ORDER = {"BLOCK": 0, "WARN": 1, "REVIEW": 2, "INFO": 3}


def developer_text(f: dict) -> str:
    return "\n".join((
        f"Rule: {f.get('rule_id', '')} · {f.get('category', '')} · {f.get('severity', '')}",
        f"Policy: {f.get('policy_ref', '')}" if f.get("policy_ref") else "",
        f"Why it matters: {f['why']}" if f.get("why") else "",
        f"Found: {f.get('evidence', '')}",
        "",
        f"For your developer: {f.get('title', '')}",
        f.get("remediation", ""),
    ))


def sorted_findings(report: dict) -> list[dict]:
    return sorted(report.get("findings") or [], key=lambda f: SEVERITY_ORDER.get(f.get("severity"), 9))


def save_failure(run_id: str, why: str) -> None:
    os.makedirs(os.path.dirname(report_path(run_id)), exist_ok=True)
    with open(report_path(run_id), "w", encoding="utf-8") as f:
        json.dump({"qa_error": why}, f)


def card(report: dict | None) -> dict:
    """What the dashboard's Google Play card shows for a run."""
    if report is None:
        return {"state": "checking" if enabled() else "off"}
    if report.get("qa_error"):
        return {"state": "failed", "why": report["qa_error"]}
    cov = report.get("coverage") or {}
    return {"state": "done", "verdict": report.get("verdict"), "counts": report.get("counts") or {},
            "open": (cov.get("counts") or {}).get("needs_answer", 0), "policies": cov.get("policies"),
            "privacy": report.get("qa_privacy_url") or {},
            "findings": [{"rule": f.get("rule_id", ""), "severity": f.get("severity", ""),
                          "title": f.get("plain_title") or f.get("title") or f.get("rule_id", ""),
                          "fix": f.get("plain_fix") or f.get("remediation") or "", "details": developer_text(f)}
                         for f in sorted_findings(report)]}


def events(run_id: str, report: dict) -> list[dict]:
    """Dashboard rows: one summary row, then one per finding (blockers first)."""
    rows = [{"run_id": run_id, "type": "POLICY", "device": DEVICE, "activity": "Google Play verdict",
             "status": VERDICT_STATUS.get(report.get("verdict"), "ℹ️ INFO"), "note": summary_line(report)}]
    for f in sorted_findings(report):
        rows.append({"run_id": run_id, "type": "POLICY", "device": DEVICE,
                     "activity": f.get("plain_title") or f.get("title") or f.get("rule_id", ""),
                     "status": SEVERITY_STATUS.get(f.get("severity"), "ℹ️ INFO"),
                     "note": f.get("plain_fix") or f.get("remediation") or "",
                     "stacktrace": developer_text(f), "rule": f.get("rule_id", "")})
    return rows

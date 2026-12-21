"""Policy engine: merges static, network and runtime findings into one deterministic verdict.

The verdict (PASS / WARN / BLOCK) is computed only from the rulebook severities, so the same
inputs always give the same verdict. A local Ollama model, when reachable, adds:
  * a vision check of the t=15 s ad screenshot when the UI tree exposed no close control
    (this can turn BAE-004 into the softer BAE-008, a documented, deterministic mapping);
  * plain-English remediation and gray-area notes, stored as advisory text only.
If Ollama is offline the engine runs in rule-only mode.
"""
from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from policy_assistant.auditor.ai_review import make_reviewer, run_ai_review
from policy_assistant.auditor.coverage import (
    STATUS_LABELS, build_coverage, checklist_findings, feature_profile, load_policy_map, normalise_answers,
    question_rules,
)
from policy_assistant.scanner.common import finding, write_json
from policy_assistant.scanner.listing_audit import analyze_listing
from policy_assistant.scanner.proxy_addon import analyze_capture, analyze_tls_failures
from policy_assistant.scanner.runtime_crawler import evaluate_runtime
from policy_assistant.scanner.static_audit import analyze_static, is_64bit_lib

SEVERITY_ORDER = {"BLOCK": 0, "WARN": 1, "REVIEW": 2, "INFO": 3}
SEVERITIES = ("BLOCK", "WARN", "REVIEW", "INFO")


# --------------------------------------------------------------------------------------
# Ollama client (stdlib only)
# --------------------------------------------------------------------------------------
VISION_MODEL_HINTS = ("vl", "llava", "vision", "minicpm", "moondream", "gemma3", "pixtral")


class OllamaClient:
    def __init__(self, url: str = "http://localhost:11434", timeout: float = 120) -> None:
        self.url = url.rstrip("/")
        self.timeout = timeout
        self._models: list[str] | None = None

    def available(self) -> bool:
        try:
            with urllib.request.urlopen(f"{self.url}/api/tags", timeout=3) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            self._models = [m.get("name", "") for m in data.get("models", [])]
            return True
        except (urllib.error.URLError, OSError, ValueError):
            return False

    def has_model(self, model: str) -> bool:
        if self._models is None and not self.available():
            return False
        base = model.split(":")[0]
        return any(m == model or m.split(":")[0] == base for m in self._models or [])

    def local_models(self) -> list[str]:
        """Pulled models that run on this machine (no ':cloud' models, no embedding models)."""
        if self._models is None and not self.available():
            return []
        return [m for m in self._models or [] if not m.endswith(":cloud") and "embed" not in m.lower()]

    def resolve(self, wanted: str, kind: str = "text") -> tuple[str | None, str | None]:
        """(model to use, note). The configured model if pulled, else another local model of that kind.

        Never falls back to an Ollama ':cloud' model: those send the prompt off this machine,
        so they are used only when the config names one.
        """
        if self.has_model(wanted):
            return wanted, None
        local = self.local_models()
        vision = [m for m in local if any(h in m.lower() for h in VISION_MODEL_HINTS)]
        pool = vision if kind == "vision" else ([m for m in local if m not in vision] or local)
        if not pool:
            return None, f"{kind} model '{wanted}' is not pulled and no other local {kind} model was found"
        return pool[0], f"{kind} model '{wanted}' is not pulled; using '{pool[0]}'"

    def generate(self, model: str, prompt: str, images: list[str] | None = None,
                 json_format: bool = True, schema: dict[str, Any] | None = None) -> dict[str, Any] | str:
        """`schema` makes Ollama constrain the answer to that JSON schema (every required field present)."""
        payload: dict[str, Any] = {"model": model, "prompt": prompt, "stream": False,
                                   "options": {"temperature": 0}}
        if json_format:
            payload["format"] = schema or "json"
        if images:
            payload["images"] = images

        def post() -> str:
            req = urllib.request.Request(f"{self.url}/api/generate", data=json.dumps(payload).encode("utf-8"),
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8")).get("response", "")

        try:
            text = post()
        except urllib.error.HTTPError as exc:
            if not (schema and json_format and exc.code == 400):
                raise
            payload["format"] = "json"      # an Ollama too old for schema-constrained answers
            text = post()
        if not json_format:
            return text
        try:
            return json.loads(text)
        except ValueError:
            start, end = text.find("{"), text.rfind("}")
            if start >= 0 and end > start:
                return json.loads(text[start:end + 1])
            raise


VISION_PROMPT = (
    "You are checking a screenshot of a full-screen mobile ad taken 15 seconds after it appeared. "
    "Is there a visible control that lets the user close, dismiss or skip the ad (for example an X, "
    "'Close', 'Skip' or a countdown that has finished)? Ignore install/download buttons. "
    'Answer only JSON: {"close_button_visible": true|false, "location": "top-right|top-left|bottom|none|other", '
    '"description": "short description"}'
)


TAP_PROMPT = (
    "This is a screenshot of a mobile game or app. Find the single primary action button a player would tap "
    "to progress: 'Play', 'Start', 'Tap to start', 'Continue', 'Next', 'OK' or 'Accept'. Never choose buttons "
    "for purchases, ads, rating, sharing, or leaving the game. "
    'Answer only JSON: {"found": true|false, "x": <0..1 horizontal centre>, "y": <0..1 vertical centre>, '
    '"label": "button text"}. x and y are fractions of the image width and height.'
)


def _downscaled_png_b64(path: str | Path, max_side: int = 768) -> str:
    raw = Path(path).read_bytes()
    try:
        import io

        from PIL import Image  # Pillow ships with uiautomator2

        with Image.open(io.BytesIO(raw)) as img:
            img = img.convert("RGB")
            img.thumbnail((max_side, max_side))
            buf = io.BytesIO()
            img.save(buf, format="PNG")
            raw = buf.getvalue()
    except Exception:
        pass  # send the original image
    return base64.b64encode(raw).decode("ascii")


def parse_tap_answer(answer: Any) -> tuple[float, float, str] | None:
    """Normalise a vision answer to (x, y, label) in 0..1. Accepts 0..1, 0..1000 (Qwen-VL style) or a bbox."""
    if not isinstance(answer, dict) or answer.get("found") is False:
        return None
    x, y = answer.get("x"), answer.get("y")
    box = answer.get("bbox_2d") or answer.get("bbox")
    if (x is None or y is None) and isinstance(box, (list, tuple)) and len(box) == 4:
        x, y = (box[0] + box[2]) / 2, (box[1] + box[3]) / 2
    point = answer.get("point") or answer.get("point_2d")
    if (x is None or y is None) and isinstance(point, (list, tuple)) and len(point) == 2:
        x, y = point
    try:
        x, y = float(x), float(y)
    except (TypeError, ValueError):
        return None
    if x > 1 or y > 1:
        if x <= 1000 and y <= 1000:
            x, y = x / 1000, y / 1000
        else:
            return None
    if not (0 <= x <= 1 and 0 <= y <= 1):
        return None
    return x, y, str(answer.get("label") or "")


def make_vision_tap_locator(client: OllamaClient, model: str, log=print):
    """Build the crawler's vision_locator callable: screenshot path -> (x, y, label) | None."""
    def locate(screenshot_path: str) -> tuple[float, float, str] | None:
        answer = client.generate(model, TAP_PROMPT, images=[_downscaled_png_b64(screenshot_path)])
        result = parse_tap_answer(answer)
        log(f"  vision tap target: {result}")
        return result

    return locate


def run_vision_checks(events: dict[str, Any] | None, client: OllamaClient | None, model: str,
                      deadline_key: str = "t15") -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Ask the vision model about t=15 s screenshots where the UI tree showed no close control."""
    results: dict[str, dict[str, Any]] = {}
    notes: list[str] = []
    if not events or client is None:
        return results, notes
    for ad in events.get("ad_events", []):
        check = ad.get("checks", {}).get(deadline_key)
        if not check or not check.get("still_ad") or check.get("close_button") or ad.get("rewarded"):
            continue
        shot = check.get("screenshot")
        if not shot or not Path(shot).exists():
            notes.append(f"vision: screenshot missing for ad #{ad.get('index')}")
            continue
        try:
            img = base64.b64encode(Path(shot).read_bytes()).decode("ascii")
            verdict = client.generate(model, VISION_PROMPT, images=[img])
            if isinstance(verdict, dict) and isinstance(verdict.get("close_button_visible"), bool):
                results[shot] = verdict
            else:
                notes.append(f"vision: unusable answer for {shot}")
        except Exception as exc:  # network errors, model missing, bad JSON
            notes.append(f"vision: {type(exc).__name__}: {exc}")
    return results, notes


# --------------------------------------------------------------------------------------
# Rule application
# --------------------------------------------------------------------------------------
def config_findings(config: dict[str, Any], static_facts: dict[str, Any] | None,
                    network_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    url = str(config.get("privacy_policy_url") or "").strip()
    needs_policy = (config.get("target_audience") in ("kids", "mixed")
                    or bool(static_facts and (static_facts.get("sdks") or static_facts["manifest"].get("permissions")))
                    or bool(network_findings))
    if needs_policy and not url.lower().startswith(("http://", "https://")):
        out.append(finding("DS-003", "config", "app_config.json has no privacy_policy_url"))
    elif url.lower().endswith(".pdf"):
        out.append(finding("DS-003", "config", f"Privacy policy is a PDF ({url}); Play requires a web page"))
    return out


def attach_network_screens(findings: list[dict[str, Any]], runtime_events: dict[str, Any] | None,
                           window_s: float = 20.0) -> None:
    """Give network findings the crawler screenshot that was on screen when the request was sent."""
    screens = sorted((runtime_events or {}).get("screens") or [], key=lambda s: s.get("ts", 0))
    if not screens:
        return
    for f in findings:
        if f.get("source") != "network":
            continue
        ts = f.get("details", {}).get("ts")
        if not ts:
            continue
        before = [s for s in screens if s.get("ts", 0) <= ts + 1.0]
        if not before:
            continue
        s = before[-1]
        delta = ts - s["ts"]
        if delta > window_s:
            continue
        host = f["details"].get("host", "the server")
        f["details"].setdefault("screenshots", []).append({
            "path": s["path"],
            "caption": f"On screen when the request to {host} was sent "
                       f"({'+' if delta >= 0 else ''}{delta:.1f}s, step '{s.get('label')}')",
        })


def listing_vs_answers(listing: dict[str, Any], profile: dict[str, dict[str, Any]],
                       already: set[str]) -> list[dict[str, Any]]:
    """The listing's ads / in-app purchase declarations must agree with what you said about the app."""
    out = []
    for flag, feature, rule_id, what in (("contains_ads", "ads", "LIST-008", "has no ads"),
                                         ("in_app_purchases", "iap", "LIST-009", "has no in-app purchases")):
        said = profile.get(feature) or {}
        if listing.get(flag) is False and said.get("value") is True and rule_id not in already:
            out.append(finding(rule_id, "listing", f"Listing says the app {what}, but the app is treated as having "
                               f"them ({said.get('source')})", feature=feature))
    return out


def enrich(findings: list[dict[str, Any]], rules: dict[str, Any],
           extra_rules: dict[str, dict[str, Any]] | None = None, review_as_warn: bool = False) -> list[dict[str, Any]]:
    """Attach severity, title and fix text. `extra_rules` are the self-assessment question rules.

    REVIEW (AI-flagged) findings stay advisory unless `review_as_warn` is set.
    """
    out, seen = [], set()
    for f in findings:
        key = (f["rule_id"], f["evidence"])
        if key in seen:
            continue
        seen.add(key)
        rule = rules["rules"].get(f["rule_id"]) or (extra_rules or {}).get(f["rule_id"], {})
        severity = rule.get("severity", "WARN")
        if severity == "REVIEW" and review_as_warn:
            severity = "WARN"
        out.append({
            **f,
            "severity": severity,
            "category": rule.get("category", "Other"),
            "title": rule.get("title", f["rule_id"]),
            "policy_ref": rule.get("policy_ref", ""),
            "remediation": rule.get("remediation", ""),
            # the same finding in words for someone who is not a developer (empty for rules without them)
            **{k: rule[k] for k in ("plain_title", "why", "plain_fix") if rule.get(k)},
        })
    out.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["category"], f["rule_id"], f["evidence"]))
    return out


def verdict_for(findings: list[dict[str, Any]]) -> str:
    """BLOCK > WARN > PASS. REVIEW (AI-flagged) and INFO findings never change the verdict."""
    sev = {f["severity"] for f in findings}
    if "BLOCK" in sev:
        return "BLOCK"
    if "WARN" in sev:
        return "WARN"
    return "PASS"


def llm_enrich(findings: list[dict[str, Any]], config: dict[str, Any], client: OllamaClient,
               model: str) -> tuple[str | None, list[str]]:
    """Add advisory `ai_remediation`/`ai_assessment` text. Never changes severity or verdict."""
    if not findings:
        return None, []
    items = [{"index": i, "rule": f["rule_id"], "severity": f["severity"], "title": f["title"],
              "evidence": f["evidence"]} for i, f in enumerate(findings[:40])]
    prompt = (
        "You are a Google Play policy reviewer helping an Android developer before submission.\n"
        f"App context: target audience={config.get('target_audience')}, content rating={config.get('content_rating')}, "
        f"package={config.get('package_name')}.\n"
        "Findings from automated static, network and runtime checks (severity is fixed, do not change it):\n"
        f"{json.dumps(items, indent=1)}\n\n"
        "For each finding give: 'remediation' = 2-3 concrete steps in plain English (name the SDK setting, "
        "manifest change or Play Console form when relevant); 'assessment' = one sentence on whether it is likely "
        "a false positive or a real review risk, and what to verify manually.\n"
        "Then a 2-sentence overall 'summary'.\n"
        'Answer only JSON: {"findings": [{"index": 0, "remediation": "...", "assessment": "..."}], "summary": "..."}'
    )
    notes: list[str] = []
    try:
        result = client.generate(model, prompt)
    except Exception as exc:
        return None, [f"llm: {type(exc).__name__}: {exc}"]
    if not isinstance(result, dict):
        return None, ["llm: non-JSON answer"]
    for item in result.get("findings", []) or []:
        try:
            idx = int(item.get("index"))
        except (TypeError, ValueError):
            continue
        if 0 <= idx < len(findings):
            if item.get("remediation"):
                findings[idx]["ai_remediation"] = str(item["remediation"]).strip()
            if item.get("assessment"):
                findings[idx]["ai_assessment"] = str(item["assessment"]).strip()
    summary = result.get("summary")
    return (str(summary).strip() if summary else None), notes


def compile_report(config: dict[str, Any], rules: dict[str, Any], data_safety: dict[str, Any] | None = None,
                   static_result: dict[str, Any] | None = None, network_capture: dict[str, Any] | None = None,
                   runtime_events: dict[str, Any] | None = None, use_llm: bool = True,
                   client: OllamaClient | None = None, mode: str = "full",
                   listing: dict[str, Any] | None = None, answers: dict[str, Any] | None = None,
                   screens: list[str] | None = None, ai_provider: str | None = None,
                   policy_map: dict[str, Any] | None = None, reviewer: Any = None,
                   log: Any = None) -> dict[str, Any]:
    """Merge every input into one report.

    listing   store_listing.json contents (enables the LIST-* checks and the AI listing review)
    answers   self-assessment answers {question id: yes/no/na}; merged over config["policy_answers"]
    screens   extra screenshot files for the AI review (crawl screenshots are picked up automatically)
    ai_provider  "ollama" (default), "claude" or "off"; `reviewer` injects one directly (tests)
    """
    ollama_cfg = config.get("ollama", {})
    llm_notes: list[str] = []
    llm_mode = "rule-only"
    if use_llm and ollama_cfg.get("enabled", True):
        client = client or OllamaClient(ollama_cfg.get("url", "http://localhost:11434"),
                                        ollama_cfg.get("timeout_seconds", 120))
        if client.available():
            llm_mode = "ollama"
        else:
            llm_notes.append(f"Ollama not reachable at {client.url}; rule-only mode")
            client = None
    else:
        client = None

    raw: list[dict[str, Any]] = []
    static_facts = None
    if static_result:
        static_facts = static_result.get("facts")
        raw += static_result.get("findings") or (
            analyze_static(static_facts, config, rules, data_safety) if static_facts else [])
    net_findings: list[dict[str, Any]] = []
    if network_capture is not None:
        net_findings = analyze_capture(network_capture, config, rules, data_safety)
        raw += net_findings + analyze_tls_failures(network_capture, rules)

    vision: dict[str, dict[str, Any]] = {}
    if runtime_events is not None:
        if client:
            vision_model, note = client.resolve(ollama_cfg.get("vision_model", "llava"), "vision")
            llm_notes += [note + ("" if vision_model else "; screenshot check skipped")] if note else []
            if vision_model:
                vision, notes = run_vision_checks(runtime_events, client, vision_model,
                                                  f"t{rules['thresholds']['close_button_deadline_seconds']}")
                llm_notes += notes
        raw += evaluate_runtime(runtime_events, rules, vision, config)

    attach_network_screens(raw, runtime_events)
    raw += config_findings(config, static_facts, net_findings)

    # Store listing, self-assessment answers and AI review
    pmap = policy_map or load_policy_map()
    profile = feature_profile(pmap, config, static_facts, listing, network_capture)
    all_answers = {**normalise_answers(config.get("policy_answers")), **normalise_answers(answers)}
    if listing is not None:
        raw += analyze_listing(listing, rules, static_facts, network_capture)
        raw += listing_vs_answers(listing, profile, {f["rule_id"] for f in raw})
    raw += checklist_findings(pmap, profile, all_answers)

    ai_summary_block = None
    ai_sources = {"ai_screens": False, "ai_listing": False}
    if use_llm and (ai_provider or (config.get("ai_review") or {}).get("provider") or "ollama") not in ("off", "none"):
        if reviewer is None:
            reviewer, notes = make_reviewer(config, ai_provider, client)
            llm_notes += notes
        has_material = bool(screens or listing or (runtime_events or {}).get("screens"))
        if reviewer is not None and has_material:
            result = run_ai_review(reviewer, config, profile, runtime_events, screens, listing,
                                   log=log or (lambda _m: None))
            raw += result["findings"]
            llm_notes += result["notes"]
            ai_sources, ai_summary_block = result["sources_run"], result["summary"]

    review_as_warn = bool((config.get("ai_review") or {}).get("affects_verdict"))
    findings = enrich(raw, rules, question_rules(pmap), review_as_warn)
    verdict = verdict_for(findings)
    # A crawl that never got past the first screen (every action was a Back press) checked the launch
    # only. Do not let it mark the ads, spam and functionality policies as checked.
    exploration = (runtime_events or {}).get("exploration") or {}
    crawl_explored = runtime_events is not None and exploration.get("explored", True)
    sources_run = {"static": static_facts is not None, "network": network_capture is not None,
                   "runtime": crawl_explored, "listing": listing is not None, "config": True,
                   **ai_sources}
    coverage = build_coverage(pmap, profile, all_answers, findings, sources_run, rules)

    ai_summary = None
    if client:
        text_model, note = client.resolve(ollama_cfg.get("text_model", "llama3.1"), "text")
        llm_notes += [note + ("" if text_model else "; AI remediation skipped")] if note else []
        if text_model:
            ai_summary, notes = llm_enrich(findings, config, client, text_model)
            llm_notes += notes

    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    report: dict[str, Any] = {
        "tool": "playaudit",
        "rulebook_version": rules.get("rulebook_version"),
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode": mode,
        "verdict": verdict,
        "counts": counts,
        "app": {k: config.get(k) for k in ("package_name", "app_name", "target_audience", "content_rating",
                                           "privacy_policy_url")},
        "llm": {"mode": llm_mode, "notes": llm_notes, "summary": ai_summary,
                "vision_checks": vision},
        "findings": findings,
        "coverage": coverage,
        "ai_review": ai_summary_block,
    }
    if listing is not None:
        report["listing_summary"] = {
            "title": listing.get("title"), "developer_name": listing.get("developer_name"),
            "lengths": {f: len(str(listing.get(f) or "")) for f in ("title", "short_description", "full_description")},
            "contains_ads": listing.get("contains_ads"), "in_app_purchases": listing.get("in_app_purchases"),
            "screenshots": len(listing.get("screenshots") or []),
        }
    if static_facts:
        m = static_facts["manifest"]
        report["static_summary"] = {
            "input": static_facts.get("input_path") or static_facts.get("apk_path"),
            "package": m.get("package"), "version_name": m.get("version_name"),
            "min_sdk": m.get("min_sdk"), "target_sdk": m.get("target_sdk"),
            "permissions": m.get("permissions"), "sdks": static_facts.get("sdks"),
            "engines": static_facts.get("engines"), "native_libs": static_facts.get("native_libs"),
            "sensitive_apis": static_facts.get("sensitive_apis"),
            "native_alignment": [{k: a.get(k) for k in ("path", "abi", "bits", "min_load_align", "ok", "method", "stored", "zip_aligned")}
                                 for a in static_facts.get("native_alignment", [])],
        }
    if network_capture is not None:
        flows = network_capture.get("flows", []) if isinstance(network_capture, dict) else network_capture
        report["network_summary"] = {
            "flows": len(flows),
            "hosts": sorted({f.get("host", "") for f in flows}),
            "ad_requests": sum(1 for f in flows if f.get("ad_network")),
            "pinned_domains": [p.get("domain") for p in (network_capture.get("pinned_domains", [])
                                                         if isinstance(network_capture, dict) else [])],
        }
    if runtime_events is not None:
        report["runtime_summary"] = {
            "game_mode": runtime_events.get("game_mode", False),
            "vision_guided": runtime_events.get("vision_guided", False),
            "launch": runtime_events.get("launch"),
            "navigation": {k: v for k, v in (runtime_events.get("navigation") or {}).items() if k != "log"},
            "exit": runtime_events.get("exit"),
            "ad_events": len(runtime_events.get("ad_events", [])),
            "exploration": exploration or None,
            "mode": runtime_events.get("mode") or "crawl",
            "ads": [{k: a.get(k) for k in ("index", "phase", "activity", "rewarded", "at_s", "seconds_since_last_touch",
                                           "seconds_since_previous_ad", "on_screen_s", "ended", "tap_result", "clicked_through",
                                           "before_screenshot", "observed")}
                    | {"close_at": {mark: (None if not c.get("still_ad") else bool(c.get("close_button")))
                                    for mark, c in (a.get("checks") or {}).items()},
                       # close control found by shape (an unlabelled icon in a top corner), not by its label
                       "close_inferred": [mark for mark, c in (a.get("checks") or {}).items()
                                          if (c.get("close_button") or {}).get("inferred")]}
                    for a in runtime_events.get("ad_events", [])],
        }
    return report


# --------------------------------------------------------------------------------------
# Report writers
# --------------------------------------------------------------------------------------
def _md_escape(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def coverage_line(cov: dict[str, Any] | None) -> str:
    """One sentence: how much of the Policy Center this audit actually covered."""
    if not cov:
        return ""
    c = cov["counts"]
    issues = c["violation"] + c["warning"] + c["review"]
    parts = [f"{cov['policies']} policies: {c['ok']} OK", f"{issues} with findings",
             f"{c['needs_answer']} need your answer", f"{c['not_run']} not checked yet",
             f"{c['not_applicable']} not applicable"]
    return ", ".join(parts)


def coverage_headline(cov: dict[str, Any] | None) -> list[str]:
    if not cov:
        return []
    state = ("Every applicable policy was checked." if cov["complete"] else
             "**Coverage is incomplete, so this verdict is provisional.**")
    return [f"**Policy coverage:** {coverage_line(cov)}. {state}", ""]


def coverage_markdown(cov: dict[str, Any] | None) -> list[str]:
    if not cov:
        return []
    lines = ["## Policy coverage", "",
             "Every Google Play policy area, and what this audit could say about it.", "",
             "| Area | Policy | Status | Detail |", "|---|---|---|---|"]
    for area in cov["areas"]:
        for row in area["policies"]:
            lines.append(f"| {_md_escape(area['title'])} | {_md_escape(row['title'])} | "
                         f"{STATUS_LABELS.get(row['status'], row['status'])} | {_md_escape(row['detail'])} |")
    lines.append("")
    unknown = [name for name, p in cov["features"].items() if p["value"] is None]
    if unknown:
        lines += ["### Tell the tool about your app", "",
                  "Set these under `features` in your app config (true or false), or use `--ask`:", ""]
        lines += [f"- `{name}`: {cov['features'][name]['label']}?" for name in unknown] + [""]
    open_q = [(row, q) for area in cov["areas"] for row in area["policies"] for q in row["unanswered"]]
    if open_q:
        lines += ["### Questions only you can answer", "",
                  "Answer with `--ask`, or fill in a checklist file (`--write-checklist`, then `--answers`).", ""]
        lines += [f"- `{q['id']}` ({row['title']}): {q['text']}" for row, q in open_q] + [""]
    if cov["missing_sources"]:
        need = {"static": "scan a build (`--mode static` with an .apk or .aab)",
                "runtime": "run the emulator crawl (`--mode dynamic` or `full`) and check that it got past the "
                           "first screen",
                "network": "capture network traffic (`--mode dynamic` or `full` with the proxy)",
                "listing": "give your store listing (`--listing store_listing.json`)"}
        lines += ["### Checks that did not run", ""]
        lines += [f"- {need.get(s, s)}" for s in cov["missing_sources"]] + [""]
    return lines


def render_markdown(report: dict[str, Any]) -> str:
    badge = {"PASS": "✅ PASS", "WARN": "⚠️ WARN", "BLOCK": "⛔ BLOCK"}[report["verdict"]]
    app = report["app"]
    lines = [
        "# Google Play Pre-Flight Compliance Report",
        "",
        f"**Verdict: {badge}**  ",
        f"App: `{app.get('package_name') or 'n/a'}` · audience **{app.get('target_audience')}** · "
        f"rating **{app.get('content_rating')}**  ",
        f"Mode: {report['mode']} · Generated: {report['generated_at']} · Rulebook {report['rulebook_version']} · "
        f"AI: {report['llm']['mode']}",
        *(["", f"**Wrong config? It was written for `{report['config_mismatch']['config_package']}`, but this build "
               f"is `{report['config_mismatch']['build_package']}`.** Its answers (audience "
               f"**{report['config_mismatch'].get('audience')}**, privacy policy, features) were applied to this app, "
               "so some findings below may not be real. Pick or create a config for this app and scan again."]
          if report.get("config_mismatch") else []),
        "",
        f"| BLOCK | WARN | AI review | INFO |\n|---|---|---|---|\n| {report['counts']['BLOCK']} | "
        f"{report['counts']['WARN']} | {report['counts'].get('REVIEW', 0)} | {report['counts']['INFO']} |",
        "",
    ]
    lines += coverage_headline(report.get("coverage"))
    if report["llm"].get("summary"):
        lines += ["## AI summary (advisory)", "", report["llm"]["summary"], ""]
    lines += ["## Findings", ""]
    if not report["findings"]:
        lines += ["No policy issues detected by the enabled checks.", ""]
    else:
        lines += ["| # | Severity | Rule | Title | Evidence |", "|---|---|---|---|---|"]
        for i, f in enumerate(report["findings"], 1):
            lines.append(f"| {i} | {f['severity']} | {f['rule_id']} | {_md_escape(f['title'])} | "
                         f"{_md_escape(f['evidence'])} |")
        lines.append("")
        lines += ["## Remediation", ""]
        for i, f in enumerate(report["findings"], 1):
            lines += [f"### {i}. [{f['severity']}] {f.get('plain_title') or f['title']}", ""]
            if f.get("why"):
                lines.append(f"- **Why it matters:** {f['why']}")
            if f.get("plain_fix"):
                lines.append(f"- **What to do:** {f['plain_fix']}")
            lines += [f"- **Evidence:** {f['evidence']}",
                      f"- **Google's rule:** {f['policy_ref']}",
                      f"- **For your developer ({f['rule_id']}, {f['title']}):** {f['remediation']}"]
            if f.get("ai_remediation"):
                lines.append(f"- **AI suggestion (advisory):** {f['ai_remediation']}")
            if f.get("ai_assessment"):
                lines.append(f"- **AI assessment (advisory):** {f['ai_assessment']}")
            shots = f.get("details", {}).get("screenshots") or (
                [{"path": f["details"]["screenshot"], "caption": "Screenshot"}]
                if f.get("details", {}).get("screenshot") else [])
            for s in shots:
                lines.append(f"- **Screenshot ({s.get('caption', '')}):** `{s['path']}`")
            lines.append("")
    if report.get("static_summary"):
        s = report["static_summary"]
        lines += ["## Static scan", "",
                  f"- Input: `{s.get('input')}`",
                  f"- Package: `{s.get('package')}` version {s.get('version_name')}",
                  f"- minSdk {s.get('min_sdk')} · targetSdk {s.get('target_sdk')}",
                  f"- Engines: {', '.join(s.get('engines') or []) or 'none detected'}",
                  f"- SDKs: {', '.join(x['name'] for x in s.get('sdks') or []) or 'none detected'}",
                  f"- Permissions ({len(s.get('permissions') or [])}): "
                  + (", ".join(f"`{p}`" for p in s.get("permissions") or []) or "none")]
        aligned = s.get("native_alignment") or []
        if aligned:
            bad = sum(1 for a in aligned if a.get("bits") == 64 and a.get("ok") is False)
            unknown = sum(1 for a in aligned if a.get("ok") is None)
            stored = [a for a in aligned if a.get("stored")]
            zip_bad = sum(1 for a in stored if a.get("zip_aligned") is False and is_64bit_lib(a))
            lines.append(f"- 16 KB page alignment: {len(aligned)} .so checked, {bad} 64-bit misaligned, "
                         f"{unknown} unverified")
            lines.append(f"- 16 KB zip alignment: {len(stored)} .so stored uncompressed, {zip_bad} 64-bit "
                         "not aligned" if stored else "- 16 KB zip alignment: all .so compressed (not applicable)")
        lines.append("")
    if report.get("network_summary"):
        n = report["network_summary"]
        lines += ["## Network capture", "", f"- Flows: {n['flows']} · ad requests: {n['ad_requests']}",
                  f"- Hosts: {', '.join(n['hosts'][:40])}",
                  f"- Uninspected (TLS interception failed): {', '.join(n.get('pinned_domains') or []) or 'none'}",
                  ""]
    if report.get("runtime_summary"):
        r = report["runtime_summary"]
        nav = r.get("navigation") or {}
        watched = r.get("mode") == "watch"
        lines += ["## Watch session (you used the app)" if watched else "## Runtime crawl", ""]
        if watched:
            counted = nav.get("touches_counted")
            lines += [f"- You used the app for {nav.get('in_app_seconds')}s"
                      + (f" and touched the screen {nav.get('actions')} times" if counted
                         else " (touches could not be counted)"),
                      f"- Full-screen ads while you used it: {nav.get('interstitials')} interstitial, "
                      f"{nav.get('rewarded_ads')} rewarded"
                      + (f" (one interstitial per {round(nav['actions'] / nav['interstitials'], 1)} touches)"
                         if counted and nav.get("interstitials") else "")]
            if nav.get("ended") == "idle":
                lines += ["- The session ended early because the app was not touched for a while"]
        else:
            lines += [f"- Crawl mode: {'game-aware' if r.get('game_mode') else 'UI-tree'}"
                      f"{' + vision-guided taps' if r.get('vision_guided') else ''}",
                      f"- Navigation: {nav.get('interstitials')} interstitials / {nav.get('actions')} actions "
                      f"(ratio {nav.get('ratio')})"]
        lines += [f"- Launch: main UI at {(r.get('launch') or {}).get('main_ui_at')}s, "
                  f"ad before main UI: {(r.get('launch') or {}).get('ad_before_main_ui')}",
                  f"- Exit: back hijack {(r.get('exit') or {}).get('back_hijack')}, "
                  f"home hijack {(r.get('exit') or {}).get('home_hijack')}",
                  f"- Full-screen ads observed: {r.get('ad_events')}"]
        if not watched and nav.get("screens"):
            lines += ["", f"**Automatic test: {len(nav['screens'])} screens found, {nav.get('actions')} buttons tried. "
                      f"It stopped because {nav.get('ended_reason')}.**", "",
                      "| # | Screen | Buttons tried | |", "|---|---|---|---|"]
            for s in nav["screens"]:
                state = ("could not get back to it" if s.get("could_not_return")
                         else "done" if s.get("tried", 0) >= s.get("buttons", 0) else "partly")
                lines.append(f"| {s['n']} | {_md_escape(s.get('title') or str(s.get('activity') or '').rsplit('.', 1)[-1])} | "
                             f"{s.get('tried')} of {s.get('buttons')} | {state} |")
            if nav.get("skipped"):
                lines += ["", "Left alone on purpose (check these by hand):"]
                lines += [f"- {_md_escape(k['label'])}: not tapped because {k['reason']}" for k in nav["skipped"][:40]]
            lines.append("")
        exp = r.get("exploration") or {}
        if exp and not watched:
            lines.append(f"- Explored: {exp.get('effective_actions')} of {exp.get('actions')} actions reached the "
                         f"app ({exp.get('canvas_taps')} blind screen taps), {len(exp.get('activities') or [])} "
                         f"screen type(s) seen, {exp.get('system_dialogs_closed')} system pop-up(s) closed")
        if exp and not exp.get("explored", True):
            lines += ["", "**The app was not really used during the watch session**, so only the launch and "
                      "leave-the-app checks ran. The ad, spam and functionality policies are not counted as checked."
                      if watched else
                      "**The crawl did not get past the first screen: every action was a Back press.** "
                      "Only the launch check ran. The ad, spam and functionality policies are not counted as "
                      "checked. Try `--game-mode`, the AI-guided taps (leave out `--no-llm`), or use the app "
                      "yourself with `--mode watch`."]
        ads = r.get("ads") or []
        if not ads:
            lines += ["", "No full-screen ad appeared, so the close-button, frequency and ad-on-exit rules had "
                      "nothing to check. If the app shows ads, " + ("use it for longer or reach a point where one "
                      "appears." if watched else "use `--mode watch` and play until one appears.")]
        else:
            def close_cell(ad: dict[str, Any], mark: str) -> str:
                seen = (ad.get("close_at") or {}).get(mark, "gone")
                if seen is True and mark in (ad.get("close_inferred") or []):
                    return "yes (found by its shape, not by a label)"
                return {True: "yes", False: "NO", None: "ad gone", "gone": "ad gone"}[seen]

            def num(value: Any, suffix: str = "s") -> str:
                return "-" if value is None else f"{value}{suffix}"

            deadline = next((m for a in ads for m in (a.get("close_at") or {}) if m != "t5"), "t15")
            lines += ["", "### Full-screen ads seen", "",
                      f"| # | When | Kind | After your last touch | Close control at 5 s | at {deadline[1:]} s | "
                      "On screen | Ended | Screen just before |", "|---|---|---|---|---|---|---|---|---|"]
            for ad in ads:
                when = num(ad.get("at_s")) if ad.get("phase") == "watch" else str(ad.get("phase")).replace("_", " ")
                ended = {"play_store": "Google Play opened", "closed": "closed, back in the app",
                         "left_app": "tapped: it opened another app", "still_open": "still open"
                         }.get(ad.get("ended") or ad.get("tap_result") or "", "-")
                if ad.get("clicked_through") and ad.get("ended") == "closed":
                    ended = "tapped once, then closed"
                before = f"`{ad['before_screenshot']}`" if ad.get("before_screenshot") else "-"
                lines.append(f"| {ad.get('index')} | {when} | {'rewarded' if ad.get('rewarded') else 'interstitial'} | "
                             f"{num(ad.get('seconds_since_last_touch'))} | {close_cell(ad, 't5')} | "
                             f"{close_cell(ad, deadline)} | {num(ad.get('on_screen_s'))} | {ended} | {before} |")
        lines.append("")
    lines += coverage_markdown(report.get("coverage"))
    if report.get("ai_review"):
        a = report["ai_review"]
        lines += ["## AI review (advisory)", "",
                  f"- Reviewer: {a['provider']}",
                  f"- Screenshots reviewed: {a['screens_reviewed']} (failed {a['screens_failed']}, "
                  f"not reviewed {a['screens_not_reviewed']})",
                  f"- Listing text reviewed: {'yes' if a['listing_reviewed'] else 'no'}",
                  f"- Items flagged for a person to check: {a['flags']}", ""]
    if report["llm"]["notes"]:
        lines += ["## Notes", ""] + [f"- {n}" for n in report["llm"]["notes"]] + [""]
    lines += ["---", "_Automated pre-flight check. Scan results are facts about the build; checklist results "
              "are only as accurate as your answers; AI review items are suggestions for a person to check. "
              "Google's reviewers make the final call. Verify against the current Play Console Policy Center._", ""]
    return "\n".join(lines)


def write_reports(report: dict[str, Any], out_dir: str | Path) -> tuple[Path, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "compliance_report.json"
    md_path = out_dir / "COMPLIANCE_REPORT.md"
    write_json(json_path, report)
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return json_path, md_path

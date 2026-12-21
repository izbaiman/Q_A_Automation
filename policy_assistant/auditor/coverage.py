"""Policy coverage: every Policy Center area, and how this audit covered it.

A scan can only prove a few policies. For the rest the tool needs either an AI look at
screenshots/text or the developer's own answer. This module makes that explicit so that no
policy is silently skipped:

  * `policies/policy_map.json` lists every policy with the scan rules, AI rules and
    self-assessment questions that cover it, and the app features it applies to.
  * `feature_profile` works out which features the app has (from the config, or detected).
  * `checklist_findings` turns a non-compliant answer into a normal finding.
  * `build_coverage` gives each policy one status:
        violation / warning   a finding (scan, answer) points at it
        review                an AI review flagged something a person must look at
        needs_answer          a question, or a feature flag, is still unanswered
        not_run               it has scan checks, but that scan did not run
        ok                    everything that applies was checked and nothing fired
        not_applicable        the app does not have the feature the policy is about
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Iterator

from policy_assistant.scanner.common import PROJECT_ROOT, finding, load_json, write_json

POLICY_MAP_PATH = PROJECT_ROOT / "policies" / "policy_map.json"
ANSWERS = ("yes", "no", "na")
DERIVED_FEATURES = ("kids",)   # always taken from target_audience in the app config, never asked
STATUS_ORDER = ["violation", "warning", "review", "needs_answer", "not_run", "ok", "not_applicable"]
STATUS_LABELS = {
    "violation": "Violation", "warning": "Warning", "review": "AI flagged: review",
    "needs_answer": "Needs your answer", "not_run": "Not checked yet", "ok": "OK",
    "not_applicable": "Not applicable",
}
SOURCE_LABELS = {
    "static": "build scan", "network": "network capture", "runtime": "emulator crawl",
    "listing": "store listing check", "config": "app config", "ai_screens": "AI screenshot review",
    "ai_listing": "AI listing review",
}


def load_policy_map(path: str | Path | None = None) -> dict[str, Any]:
    return load_json(path or POLICY_MAP_PATH)


def iter_policies(pmap: dict[str, Any]) -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
    for area in pmap.get("areas", []):
        for policy in area.get("policies", []):
            yield area, policy


def iter_questions(pmap: dict[str, Any]) -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
    for _area, policy in iter_policies(pmap):
        for question in policy.get("questions", []):
            yield policy, question


# --------------------------------------------------------------------------------------
# App feature profile
# --------------------------------------------------------------------------------------
def _as_flag(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("yes", "true", "y", "1"):
        return True
    if isinstance(value, str) and value.strip().lower() in ("no", "false", "n", "0"):
        return False
    return None


def feature_profile(pmap: dict[str, Any], config: dict[str, Any], static_facts: dict[str, Any] | None = None,
                    listing: dict[str, Any] | None = None,
                    network_capture: dict[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    """{feature: {"value": True | False | None, "source": str, "label": str}}. None = not known yet."""
    sdks = (static_facts or {}).get("sdks") or []
    perms = set(((static_facts or {}).get("manifest") or {}).get("permissions") or [])
    flows = (network_capture or {}).get("flows", []) if isinstance(network_capture, dict) else []
    detected: dict[str, tuple[bool, str]] = {}

    def first(kind: str) -> str | None:
        return next((s["name"] for s in sdks if s.get("type") == kind), None)

    if first("ads"):
        detected["ads"] = (True, f"detected: {first('ads')} in the build")
    elif any(f.get("ad_network") for f in flows):
        detected["ads"] = (True, "detected: ad requests in the network capture")
    elif _as_flag((listing or {}).get("contains_ads")) is not None:
        detected["ads"] = (bool(_as_flag(listing["contains_ads"])), "store listing: contains_ads")
    if first("billing") or "com.android.vending.BILLING" in perms:
        detected["iap"] = (True, f"detected: {first('billing') or 'BILLING permission'} in the build")
    elif _as_flag((listing or {}).get("in_app_purchases")) is not None:
        detected["iap"] = (bool(_as_flag(listing["in_app_purchases"])), "store listing: in_app_purchases")
    if first("auth"):
        detected["accounts"] = (True, f"detected: {first('auth')} in the build")
    if any(p.startswith("android.permission.health.") for p in perms):
        detected["health"] = (True, "detected: Health Connect permissions in the build")
    audience = str(config.get("target_audience") or "").lower()
    if audience in ("kids", "mixed"):
        detected["kids"] = (True, f"app config: target_audience={audience}")
    elif audience == "general":
        detected["kids"] = (False, "app config: target_audience=general")

    declared = config.get("features") or {}
    profile: dict[str, dict[str, Any]] = {}
    for name, meta in (pmap.get("features") or {}).items():
        value, source = None, "unknown"
        mine = None if name in DERIVED_FEATURES else _as_flag(declared.get(name))
        if mine is not None:
            value, source = mine, "your answer"
            # A build that contains an ad SDK shows ads whatever the config says.
            if name in detected and detected[name][0] and value is False and detected[name][1].startswith("detected"):
                value, source = True, detected[name][1] + " (your answer said no)"
        elif name in detected:
            value, source = detected[name]
        profile[name] = {"value": value, "source": source, "label": meta.get("label", name), "declared": mine,
                         "derived": name in DERIVED_FEATURES}
    return profile


def applies(when: list[str] | None, profile: dict[str, dict[str, Any]]) -> tuple[bool | None, list[str]]:
    """(applies?, unknown features). None means it depends on a feature nobody has answered yet."""
    values = {name: (profile.get(name) or {}).get("value") for name in when or []}
    if any(v is False for v in values.values()):
        return False, []
    unknown = [name for name, v in values.items() if v is None]
    return (None if unknown else True), unknown


# --------------------------------------------------------------------------------------
# Answers
# --------------------------------------------------------------------------------------
def normalise_answer(value: Any) -> str:
    if isinstance(value, dict):
        value = value.get("answer")
    if isinstance(value, bool):
        return "yes" if value else "no"
    text = str(value or "").strip().lower()
    if text in ("n/a", "not applicable", "none"):
        text = "na"
    if text in ("y", "true"):
        text = "yes"
    if text in ("n", "false"):
        text = "no"
    return text if text in ANSWERS else ""


def normalise_answers(raw: dict[str, Any] | None) -> dict[str, str]:
    return {qid: ans for qid, ans in ((q, normalise_answer(v)) for q, v in (raw or {}).items()) if ans}


def load_answers_file(path: str | Path) -> tuple[dict[str, Any], dict[str, str]]:
    """Read a checklist file written by `write_checklist`. Returns (features, answers)."""
    data = load_json(path)
    features = {k: v for k, v in (data.get("features") or {}).items()
                if _as_flag(v.get("answer") if isinstance(v, dict) else v) is not None}
    features = {k: _as_flag(v.get("answer") if isinstance(v, dict) else v) for k, v in features.items()}
    return features, normalise_answers(data.get("answers"))


def applicable_questions(pmap: dict[str, Any], profile: dict[str, dict[str, Any]],
                         include_unknown: bool = True) -> list[dict[str, Any]]:
    out = []
    for policy, q in iter_questions(pmap):
        ok, unknown = applies((policy.get("when") or []) + (q.get("when") or []), profile)
        if ok is False or (ok is None and not include_unknown):
            continue
        out.append({**q, "policy_id": policy["id"], "policy": policy["title"], "depends_on": unknown})
    return out


def write_checklist(path: str | Path, pmap: dict[str, Any], profile: dict[str, dict[str, Any]],
                    answers: dict[str, str] | None = None) -> Path:
    """Write a fill-in checklist: feature flags first, then every question that applies."""
    answers = answers or {}
    doc = {
        "_how_to": "Features: set answer to true or false, or leave it null to let the tool detect it "
                   "(in_use shows what the audit assumes now, and why). Questions: set answer to yes, no or na "
                   "(not applicable). Then pass this file with --answers; answers here override 'features' in "
                   "the app config. Unanswered items stay open in the report.",
        "features": {name: {"question": f"{p['label']}?", "answer": p.get("declared"), "in_use": p["value"],
                            "source": p["source"]}
                     for name, p in profile.items() if not p.get("derived")},
        "answers": {q["id"]: {"policy": q["policy"], "question": q["text"],
                              "compliant_answer": q.get("ok", "yes"), "answer": answers.get(q["id"], "")}
                    for q in applicable_questions(pmap, profile)},
    }
    write_json(path, doc)
    return Path(path)


def ask_interactively(pmap: dict[str, Any], config: dict[str, Any], profile_fn: Callable[[], dict[str, dict[str, Any]]],
                      answers: dict[str, str], input_fn: Callable[[str], str] = input,
                      print_fn: Callable[[str], None] = print) -> None:
    """Terminal questionnaire. Updates config['features'] and `answers` in place. Blank = skip."""
    features = config.setdefault("features", {})
    for name, p in profile_fn().items():
        if p["value"] is None and not p.get("derived"):
            flag = _as_flag(input_fn(f"{p['label']}? [y/n, Enter to skip] "))
            if flag is not None:
                features[name] = flag
    for q in applicable_questions(pmap, profile_fn(), include_unknown=False):
        if q["id"] in answers:
            continue
        print_fn(f"\n[{q['policy']}]")
        ans = normalise_answer(input_fn(f"{q['text']} [yes/no/na, Enter to skip] "))
        if ans:
            answers[q["id"]] = ans


# --------------------------------------------------------------------------------------
# Findings from answers
# --------------------------------------------------------------------------------------
def question_rules(pmap: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Rule definitions for self-assessment findings, in the rulebook's shape."""
    rules = {}
    for policy, q in iter_questions(pmap):
        rules[q["id"]] = {
            "category": "Self-assessment", "severity": q.get("severity", "WARN"),
            "title": f"{policy['title']}: your answer indicates a violation",
            "policy_ref": policy["title"] + (f" ({policy['url']})" if policy.get("url") else ""),
            "remediation": q.get("fix", ""),
        }
    return rules


def checklist_findings(pmap: dict[str, Any], profile: dict[str, dict[str, Any]],
                       answers: dict[str, str]) -> list[dict[str, Any]]:
    out = []
    for q in applicable_questions(pmap, profile, include_unknown=False):
        ans = answers.get(q["id"])
        if ans and ans != "na" and ans != q.get("ok", "yes"):
            out.append(finding(q["id"], "checklist", f'You answered "{ans}" to: {q["text"]}',
                               policy=q["policy_id"], answer=ans))
    return out


# --------------------------------------------------------------------------------------
# Coverage
# --------------------------------------------------------------------------------------
def build_coverage(pmap: dict[str, Any], profile: dict[str, dict[str, Any]], answers: dict[str, str],
                   findings: list[dict[str, Any]], sources_run: dict[str, bool],
                   rules: dict[str, Any] | None = None) -> dict[str, Any]:
    """Status of every policy for this audit. `findings` must already carry `severity`."""
    by_rule: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        by_rule.setdefault(f["rule_id"], []).append(f)
    rule_defs = (rules or {}).get("rules", {})
    areas = []
    for area in pmap.get("areas", []):
        rows = []
        for policy in area.get("policies", []):
            rows.append(_policy_status(policy, profile, answers, by_rule, sources_run, rule_defs))
        areas.append({"id": area["id"], "title": area["title"], "policies": rows})
    all_rows = [r for a in areas for r in a["policies"]]
    counts = {s: sum(1 for r in all_rows if r["status"] == s) for s in STATUS_ORDER}
    open_questions = sum(len(r["unanswered"]) for r in all_rows)
    unknown_features = sorted({f for r in all_rows for f in r["unknown_features"]})
    missing_sources = sorted({s for r in all_rows for s in r["not_run_sources"]})
    return {
        "map_version": pmap.get("map_version"), "last_verified": pmap.get("last_verified") or None,
        "policies": len(all_rows), "counts": counts,
        "complete": not (counts["needs_answer"] or counts["not_run"]),
        "open_questions": open_questions, "unknown_features": unknown_features,
        "missing_sources": missing_sources,
        "features": profile, "areas": areas,
    }


def _policy_status(policy: dict[str, Any], profile: dict[str, dict[str, Any]], answers: dict[str, str],
                   by_rule: dict[str, list[dict[str, Any]]], sources_run: dict[str, bool],
                   rule_defs: dict[str, Any]) -> dict[str, Any]:
    row: dict[str, Any] = {"id": policy["id"], "title": policy["title"], "url": policy.get("url", ""),
                           "summary": policy.get("summary", ""), "findings": [], "unanswered": [],
                           "unknown_features": [], "not_run_sources": [], "checked_by": []}
    ok, unknown = applies(policy.get("when"), profile)
    if ok is False:
        off = [n for n in policy.get("when") or [] if (profile.get(n) or {}).get("value") is False]
        row.update(status="not_applicable", detail="Not applicable, because this is not true for your app: "
                   + "; ".join(f"{profile[n]['label']} ({profile[n]['source']})" for n in off))
        return row
    row["unknown_features"] = unknown

    rule_ids: list[str] = []
    for source, ids in (policy.get("auto") or {}).items():
        rule_ids += ids
        if sources_run.get(source):
            row["checked_by"].append(SOURCE_LABELS.get(source, source))
        else:
            row["not_run_sources"].append(source)
    ai_ids = policy.get("ai") or []
    ai_sources = sorted({rule_defs.get(r, {}).get("needs", "ai_screens") for r in ai_ids})
    ai_ran = [s for s in ai_sources if sources_run.get(s)]
    row["checked_by"] += [SOURCE_LABELS.get(s, s) for s in ai_ran]
    row["ai_not_run"] = [s for s in ai_sources if not sources_run.get(s)]

    questions = []
    for q in policy.get("questions", []):
        q_ok, q_unknown = applies((policy.get("when") or []) + (q.get("when") or []), profile)
        if q_ok is False:
            continue
        row["unknown_features"] = sorted(set(row["unknown_features"]) | set(q_unknown))
        questions.append(q)
        rule_ids.append(q["id"])
        if q["id"] not in answers:
            row["unanswered"].append({"id": q["id"], "text": q["text"]})
    answered = len(questions) - len(row["unanswered"])
    if answered:
        row["checked_by"].append(f"your answers ({answered}/{len(questions)})")
    row["questions"] = len(questions)

    hits = [f for rid in dict.fromkeys(rule_ids + ai_ids) for f in by_rule.get(rid, [])]
    row["findings"] = sorted({f["rule_id"] for f in hits})
    severities = {f.get("severity") for f in hits}
    if "BLOCK" in severities:
        status = "violation"
    elif "WARN" in severities:
        status = "warning"
    elif "REVIEW" in severities:
        status = "review"
    elif row["unknown_features"] or row["unanswered"]:
        status = "needs_answer"
    elif row["not_run_sources"]:
        status = "not_run"
    else:
        status = "ok"
    row["status"] = status
    row["detail"] = _detail(row, status, profile)
    return row


def _detail(row: dict[str, Any], status: str, profile: dict[str, dict[str, Any]]) -> str:
    parts = []
    if row["findings"]:
        parts.append("Findings: " + ", ".join(row["findings"]))
    if row["unknown_features"]:
        parts.append("Tell the tool: " + "; ".join(f"{profile[n]['label']}?" for n in row["unknown_features"]))
    if row["unanswered"]:
        parts.append(f"{len(row['unanswered'])} question(s) unanswered")
    if row["not_run_sources"]:
        parts.append("Needs: " + ", ".join(SOURCE_LABELS.get(s, s) for s in row["not_run_sources"]))
    if row["checked_by"]:
        parts.append("Checked by: " + ", ".join(row["checked_by"]))
    if row.get("ai_not_run") and status in ("ok", "needs_answer", "not_run"):
        parts.append("AI review not run")
    return ". ".join(parts)

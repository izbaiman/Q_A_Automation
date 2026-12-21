"""AI review of screenshots and store listing text.

Some policies are judgement calls: is this ad disguised as a button, is this screen suitable for
the content rating, does this description promise something misleading? A scan cannot decide
those, so this module shows the evidence to a vision/text model and records what it flags.

Two providers behind one small interface (`ask(prompt, schema, image_path)` -> dict):

  OllamaReviewer   local and free; nothing leaves the machine. Used by default.
  ClaudeReviewer   Anthropic API through the official `anthropic` SDK (pip install anthropic).
                   More accurate on screenshots. Opt-in only (`--ai claude` or
                   ai_review.provider = "claude"), because screenshots are sent to Anthropic
                   and each audit costs money.

Every result is a finding with an AI-* rule and severity REVIEW: "an AI flagged this, a person
must look". REVIEW findings never change the PASS/WARN/BLOCK verdict unless the app config
sets ai_review.affects_verdict = true.
"""
from __future__ import annotations

import base64
import io
import json
from pathlib import Path
from typing import Any, Callable

from policy_assistant.scanner.common import finding

DEFAULT_CLAUDE_MODEL = "claude-opus-5-5"
CONFIDENCE = {"low": 0, "medium": 1, "high": 2}
MAX_IMAGE_BYTES = 3_500_000   # stays under the API's 5 MB limit once base64-encoded
MEDIA_TYPES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp",
               ".gif": "image/gif"}

SYSTEM_PROMPT = (
    "You review Android apps against the Google Play Developer Program Policies before submission. "
    "You are careful and literal: you report only what is visible in the material you are given, you never "
    "invent problems to be helpful, and an empty list of issues is a normal, good answer."
)

# rule id -> (feature that must not be False, what to look for)
SCREEN_CHECKS: dict[str, tuple[str | None, str]] = {
    "AI-001": ("ads", "an advertisement disguised as part of the app's own interface, as an Android system dialog, "
                      "or as a notification"),
    "AI-002": ("ads", "a full-screen advertisement whose close or skip control is missing, tiny, hidden, or made to "
                      "look like something else"),
    "AI-003": ("ads", "an advertisement whose content is unsuitable for this app's audience and content rating "
                      "(gambling, sexual, violent, alcohol, dating, horror)"),
    "AI-004": (None, "sexual content, graphic violence, hate symbols, illegal drugs or real-money gambling shown by "
                     "the app itself, beyond what its content rating allows"),
    "AI-005": (None, "a fake system warning (virus, battery, storage), a fake prize or reward claim, or another "
                     "clearly misleading claim"),
    "AI-006": (None, "a well-known brand's logo, name or characters used in a way that suggests the app comes from "
                     "or is endorsed by that brand (ignore ordinary sign-in, payment and share buttons)"),
    "AI-007": ("iap", "a purchase or subscription offer that hides or plays down the price, the billing period or "
                      "how to cancel"),
    "AI-010": ("kids", "content unsuitable for children under 13: frightening, violent, sexualised or gambling-like "
                       "content, or pressure to buy"),
}
# What the model must state about a screenshot before it lists problems.
OBSERVATIONS = {
    "screen": ["app_screen", "full_screen_ad", "purchase_offer", "other"],
    "close_control": ["clear", "hard_to_see", "none", "not_applicable"],
    "price": ["clear", "hard_to_see", "none", "not_applicable"],
}
OBSERVE_SCHEMA = {"type": "object",
                  "properties": {name: {"type": "string", "enum": values} for name, values in OBSERVATIONS.items()},
                  "required": list(OBSERVATIONS), "additionalProperties": False}
OBSERVE_QUESTIONS = [
    '- screen: "full_screen_ad" if an advertisement for another product covers the whole screen; '
    '"purchase_offer" if the main purpose of the screen is to sell a subscription, a free trial or an in-app '
    'item of this app; otherwise "app_screen" ("other" if you cannot tell).',
    '- close_control: only for a full_screen_ad, otherwise "not_applicable". Look in all four corners and along '
    'the top edge for an X, "Close", "Skip" or "No thanks". "clear" = one is easy to see and can be used now. '
    '"hard_to_see" = it is tiny or faint, or the screen says the user must wait before closing. "none" = you '
    "cannot find one. A button that installs, downloads, plays or opens the advertised product is not a close "
    "control.",
    '- price: only for a purchase_offer, otherwise "not_applicable". "clear" = the amount of money is shown in '
    'normal-size text. "hard_to_see" = an amount appears only in tiny or faint text. "none" = no amount of '
    "money is shown anywhere.",
]
LISTING_CHECKS = {
    "AI-008": "misleading or unverifiable claims (cures, guaranteed earnings, 'official'), claims of awards or "
              "rankings, unrelated keywords, or promotional calls to action",
    "AI-009": "wording that implies the app is from, endorsed by or affiliated with another company, brand, "
              "celebrity or government body",
}


class ReviewError(RuntimeError):
    """A review call failed. `fatal` means the remaining calls would fail the same way."""

    def __init__(self, message: str, fatal: bool = False) -> None:
        super().__init__(message)
        self.fatal = fatal


def issues_schema(rule_ids: list[str], with_is_ad: bool, fields: list[str] | None = None,
                  observe: bool = False) -> dict[str, Any]:
    item: dict[str, Any] = {
        "type": "object",
        "properties": {"rule": {"type": "string", "enum": rule_ids},
                       "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
                       "what": {"type": "string"}},
        "required": ["rule", "confidence", "what"], "additionalProperties": False,
    }
    if fields:
        item["properties"]["field"] = {"type": "string", "enum": fields}
        item["required"].append("field")
    # With `observe`, the model first states what it sees (in this order), then lists problems.
    properties: dict[str, Any] = dict(OBSERVE_SCHEMA["properties"]) if observe else {}
    properties["issues"] = {"type": "array", "items": item}
    if with_is_ad:
        properties["is_ad"] = {"type": "boolean"}
    return {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}


def derived_issues(answer: dict[str, Any], checks: dict[str, str], screen: dict[str, Any]) -> list[dict[str, Any]]:
    """Findings that follow from the model's own description of the screen.

    Small models describe what is on a screen far more reliably than they notice that
    something is missing, so "no close control" and "no price" are decided here.
    """
    out = []
    kind = str(answer.get("screen") or "")
    close, price = str(answer.get("close_control") or ""), str(answer.get("price") or "")
    if "AI-002" in checks and (kind == "full_screen_ad" or screen.get("is_ad") is True) and close in ("none", "hard_to_see"):
        what = ("No control to close or skip this full-screen ad is visible in the screenshot" if close == "none" else
                "The control to close this full-screen ad is tiny, faint or only available after a wait")
        out.append({"rule": "AI-002", "confidence": "medium", "what": what})
    if "AI-007" in checks and kind == "purchase_offer" and price in ("none", "hard_to_see"):
        what = ("This purchase offer shows no price" if price == "none" else
                "This purchase offer shows its price only in tiny or faint text")
        out.append({"rule": "AI-007", "confidence": "medium", "what": what})
    return out


def image_payload(path: str | Path, max_side: int | None = None) -> tuple[str, str]:
    """(base64 data, media type). Re-encodes with Pillow when asked to shrink or when the file is too big."""
    path = Path(path)
    raw = path.read_bytes()
    media_type = MEDIA_TYPES.get(path.suffix.lower(), "image/png")
    if max_side or len(raw) > MAX_IMAGE_BYTES:
        try:
            from PIL import Image

            with Image.open(io.BytesIO(raw)) as img:
                img = img.convert("RGB")
                side = max_side or 2000
                img.thumbnail((side, side))
                buf = io.BytesIO()
                img.save(buf, format="PNG")
                raw, media_type = buf.getvalue(), "image/png"
        except ImportError:
            if len(raw) > MAX_IMAGE_BYTES:
                raise ReviewError(f"{path.name} is {len(raw) // 1024} KB, too large to send; install Pillow "
                                  "(pip install pillow) so it can be resized") from None
    return base64.b64encode(raw).decode("ascii"), media_type


# --------------------------------------------------------------------------------------
# Providers
# --------------------------------------------------------------------------------------
class OllamaReviewer:
    name = "ollama"
    # Measured with tools/benchmark_ai.py: asked to describe the screen and look for problems in one
    # answer, an 8B local model got worse at the problems. So it gets two short questions per screenshot.
    describe_separately = True

    def __init__(self, client: Any, vision_model: str, text_model: str) -> None:
        self.client, self.vision_model, self.text_model = client, vision_model, text_model
        self.label = f"Ollama ({vision_model})"

    def ask(self, prompt: str, schema: dict[str, Any], image_path: str | None = None) -> dict[str, Any]:
        prompt = f"{SYSTEM_PROMPT}\n\n{prompt}\n\nAnswer only JSON that matches this schema:\n{json.dumps(schema)}"
        data = image_payload(image_path, max_side=1024)[0] if image_path else None
        answer: Any = None
        for attempt in (1, 2):
            try:
                if data:
                    answer = self.client.generate(self.vision_model, prompt, images=[data], schema=schema)
                else:
                    answer = self.client.generate(self.text_model, prompt, schema=schema)
                break
            except Exception as exc:
                # The first call also loads the model into memory, which alone can use up the
                # timeout on a slow machine. Once loaded, a second try is usually quick.
                if attempt == 1 and (isinstance(exc, TimeoutError) or "timed out" in str(exc).lower()):
                    continue
                raise ReviewError(f"Ollama: {type(exc).__name__}: {exc}") from exc
        if not isinstance(answer, dict):
            raise ReviewError("Ollama returned a non-JSON answer")
        return answer


class ClaudeReviewer:
    """Claude through the official Anthropic SDK, with structured (schema-checked) JSON output."""
    name = "claude"

    def __init__(self, model: str = DEFAULT_CLAUDE_MODEL, effort: str = "medium", client: Any = None) -> None:
        self.model, self.effort, self._client = model, effort, client
        self.label = f"Claude ({model})"

    @staticmethod
    def sdk_available() -> bool:
        try:
            import anthropic  # noqa: F401
            return True
        except ImportError:
            return False

    def client(self) -> Any:
        if self._client is None:
            import anthropic

            # Resolves ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN or an `ant auth login` profile.
            self._client = anthropic.Anthropic()
        return self._client

    def ask(self, prompt: str, schema: dict[str, Any], image_path: str | None = None) -> dict[str, Any]:
        import anthropic

        content: list[dict[str, Any]] = []
        if image_path:
            data, media_type = image_payload(image_path)
            content.append({"type": "image", "source": {"type": "base64", "media_type": media_type, "data": data}})
        content.append({"type": "text", "text": prompt})
        try:
            # Thinking is always on for this model family; `effort` is the depth control.
            # `fallbacks` lets the API re-run the request on another model if a safety
            # classifier declines it, instead of returning nothing.
            response = self.client().beta.messages.create(
                model=self.model,
                max_tokens=16000,
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
                system=SYSTEM_PROMPT,
                output_config={"effort": self.effort, "format": {"type": "json_schema", "schema": schema}},
                messages=[{"role": "user", "content": content}],
            )
        except anthropic.AuthenticationError as exc:
            raise ReviewError("Claude: no valid credentials. Run `ant auth login` or set ANTHROPIC_API_KEY.",
                              fatal=True) from exc
        except anthropic.PermissionDeniedError as exc:
            raise ReviewError(f"Claude: this key may not use {self.model}: {exc.message}", fatal=True) from exc
        except anthropic.NotFoundError as exc:
            raise ReviewError(f"Claude: model '{self.model}' not found; check ai_review.claude_model",
                              fatal=True) from exc
        except anthropic.RateLimitError as exc:
            raise ReviewError("Claude: rate limited after retries; try again later", fatal=True) from exc
        except anthropic.APIStatusError as exc:
            raise ReviewError(f"Claude: API error {exc.status_code}: {exc.message}",
                              fatal=exc.status_code >= 500) from exc
        except anthropic.APIConnectionError as exc:
            raise ReviewError("Claude: could not reach the API (network)", fatal=True) from exc
        except anthropic.AnthropicError as exc:
            raise ReviewError(f"Claude: {exc}", fatal=True) from exc
        except TypeError as exc:
            # With no key, token or sign-in at all, the SDK raises a plain TypeError before sending anything.
            if "authentication" in str(exc).lower():
                raise ReviewError("Claude: no credentials found. Run `ant auth login` or set ANTHROPIC_API_KEY.",
                                  fatal=True) from exc
            raise ReviewError(f"Claude: request could not be built ({exc})", fatal=True) from exc
        except Exception as exc:   # a reviewer failure must be reported in the audit, never crash it
            raise ReviewError(f"Claude: {type(exc).__name__}: {exc}", fatal=True) from exc
        if response.stop_reason == "refusal":
            raise ReviewError("Claude declined to review this item")
        if response.stop_reason == "max_tokens":
            raise ReviewError("Claude's answer was cut off (max_tokens)")
        text = next((b.text for b in response.content if b.type == "text"), "")
        try:
            return json.loads(text)
        except ValueError as exc:
            raise ReviewError("Claude returned an answer that is not valid JSON") from exc


def make_reviewer(config: dict[str, Any], provider: str | None, ollama_client: Any = None) -> tuple[Any, list[str]]:
    """Pick the reviewer for this run. Returns (reviewer or None, notes explaining a skip)."""
    cfg = config.get("ai_review") or {}
    provider = (provider or cfg.get("provider") or "ollama").lower()
    if provider in ("off", "none"):
        return None, ["AI review is off"]
    if provider == "claude":
        if not ClaudeReviewer.sdk_available():
            return None, ["AI review (Claude) skipped: the anthropic package is not installed (pip install anthropic)"]
        return ClaudeReviewer(cfg.get("claude_model") or DEFAULT_CLAUDE_MODEL, cfg.get("claude_effort") or "medium"), []
    ollama_cfg = config.get("ollama") or {}
    if ollama_client is None:
        return None, ["AI review (Ollama) skipped: Ollama is not running"]
    vision, vision_note = ollama_client.resolve(ollama_cfg.get("vision_model", "llava"), "vision")
    if vision is None:
        return None, [f"AI review (Ollama) skipped: {vision_note}. Pull one with: ollama pull llava"]
    text, _note = ollama_client.resolve(ollama_cfg.get("text_model", "llama3.1"), "text")
    return OllamaReviewer(ollama_client, vision, text or vision), []


# --------------------------------------------------------------------------------------
# Review runs
# --------------------------------------------------------------------------------------
def select_screens(runtime_events: dict[str, Any] | None, extra: list[str] | None, listing: dict[str, Any] | None,
                   limit: int) -> tuple[list[dict[str, Any]], int]:
    """Screens to review, ads first. Returns (chosen, number left out because of `limit`)."""
    candidates: list[dict[str, Any]] = []
    timeline = (runtime_events or {}).get("screens") or []
    for s in sorted(timeline, key=lambda s: (not s.get("is_ad"), s.get("ts", 0))):
        candidates.append({"path": s.get("path"), "label": s.get("label", "crawl"), "is_ad": bool(s.get("is_ad")),
                           "origin": "emulator crawl"})
    for p in extra or []:
        candidates.append({"path": p, "label": Path(p).stem, "is_ad": None, "origin": "your screenshot"})
    for p in (listing or {}).get("screenshots") or []:
        candidates.append({"path": p, "label": Path(p).stem, "is_ad": False, "origin": "store listing screenshot"})
    seen, usable = set(), []
    for c in candidates:
        path = str(c.get("path") or "")
        if path and path not in seen and Path(path).is_file():
            seen.add(path)
            usable.append(c)
    return usable[:limit], max(0, len(usable) - limit)


def _feature(profile: dict[str, dict[str, Any]], name: str | None) -> bool | None:
    return True if name is None else (profile.get(name) or {}).get("value")


def _screen_header(config: dict[str, Any], screen: dict[str, Any]) -> list[str]:
    kind = {True: "The crawler classified this screen as a full-screen ad.",
            False: "This is a screen of the app itself.", None: ""}[screen.get("is_ad")]
    return [
        "This is one screenshot from an Android app that is about to be submitted to Google Play.",
        f"App: {config.get('package_name') or 'unknown package'}; audience: {config.get('target_audience', 'general')}; "
        f"content rating: {config.get('content_rating', 'Everyone')}. Source: {screen.get('origin')}. {kind}".strip(),
        "",
    ]


def screen_prompt(config: dict[str, Any], screen: dict[str, Any], checks: dict[str, str], observe: bool = False) -> str:
    look = ("Look for the problems below. Report a problem only if you can see it in this image; do not guess about "
            "anything outside it. If none are visible, return an empty issues list.")
    lines = _screen_header(config, screen)
    if observe:
        lines += ["Step 1. Describe the screen by answering these questions.", *OBSERVE_QUESTIONS, "", "Step 2. " + look]
    else:
        lines.append(look)
    lines += [f"- {rule}: {what}" for rule, what in checks.items()]
    lines += ["",
              "For each problem give: rule (the id above); confidence (high = plainly visible, medium = probably, "
              "low = unsure); what (one sentence saying what you see and where on the screen).",
              "Also set is_ad to true if the screenshot shows an advertisement."]
    return "\n".join(lines)


def describe_prompt(config: dict[str, Any], screen: dict[str, Any]) -> str:
    """The description on its own, for models that do better with one job at a time."""
    return "\n".join(_screen_header(config, screen) + ["Describe the screen by answering these questions.", *OBSERVE_QUESTIONS])


def listing_prompt(listing: dict[str, Any]) -> str:
    parts = ["This is the Google Play store listing text for an Android app that is about to be submitted.",
             "", "Look for the problems below. Report only what the text itself shows. If there are none, return "
             "an empty issues list.", ""]
    parts += [f"- {rule}: {what}" for rule, what in LISTING_CHECKS.items()]
    parts += ["", "For each problem give: rule; confidence (high, medium or low); field (which text it is in); "
              "what (one sentence quoting the words concerned).", ""]
    for field in ("title", "developer_name", "short_description", "full_description"):
        parts.append(f"<{field}>\n{listing.get(field) or ''}\n</{field}>")
    return "\n".join(parts)


def _accepted(answer: dict[str, Any], allowed: set[str], minimum: int) -> list[dict[str, Any]]:
    out = []
    for issue in answer.get("issues") or []:
        if not isinstance(issue, dict) or issue.get("rule") not in allowed:
            continue
        conf = str(issue.get("confidence") or "medium").lower()
        if CONFIDENCE.get(conf, 1) < minimum or not str(issue.get("what") or "").strip():
            continue
        out.append({**issue, "confidence": conf if conf in CONFIDENCE else "medium"})
    return out


def run_ai_review(reviewer: Any, config: dict[str, Any], profile: dict[str, dict[str, Any]],
                  runtime_events: dict[str, Any] | None = None, screens: list[str] | None = None,
                  listing: dict[str, Any] | None = None,
                  log: Callable[[str], None] = lambda _msg: None) -> dict[str, Any]:
    """Returns {"findings", "sources_run": {"ai_screens", "ai_listing"}, "notes", "summary"}."""
    cfg = config.get("ai_review") or {}
    minimum = CONFIDENCE.get(str(cfg.get("min_confidence", "medium")).lower(), 1)
    limit = int(cfg.get("max_screens", 12))
    findings: list[dict[str, Any]] = []
    notes: list[str] = []
    reviewed = failed = 0
    chosen, left_out = select_screens(runtime_events, screens, listing, limit)
    if left_out:
        notes.append(f"AI review looked at {len(chosen)} of {len(chosen) + left_out} screenshots "
                     f"(ai_review.max_screens = {limit}); the rest were not reviewed")
    aborted = False
    for screen in chosen:
        checks = {rule: what for rule, (feature, what) in SCREEN_CHECKS.items()
                  if _feature(profile, feature) is not False or (feature == "ads" and screen.get("is_ad"))}
        # "No close button" and "no price" are decided from a description of the screen (see derived_issues).
        observe = bool({"AI-002", "AI-007"} & set(checks))
        separately = observe and getattr(reviewer, "describe_separately", False)
        schema = issues_schema(sorted(checks), with_is_ad=True, observe=observe and not separately)
        log(f"  AI review: {Path(screen['path']).name}")
        try:
            answer = reviewer.ask(screen_prompt(config, screen, checks, observe=observe and not separately), schema,
                                  image_path=screen["path"])
        except ReviewError as exc:
            failed += 1
            notes.append(f"AI review of {Path(screen['path']).name} failed: {exc}")
            if exc.fatal:
                aborted = True
                break
            continue
        if separately:
            try:
                seen = reviewer.ask(describe_prompt(config, screen), OBSERVE_SCHEMA, image_path=screen["path"])
                answer = {**answer, **{name: seen.get(name) for name in OBSERVATIONS}}
            except ReviewError as exc:
                notes.append(f"AI review of {Path(screen['path']).name}: the check for a missing close button or "
                             f"price failed: {exc}")
                aborted = aborted or exc.fatal
        reviewed += 1
        issues = _accepted(answer, set(checks), minimum)
        reported = {issue["rule"] for issue in issues}
        issues += [d for d in derived_issues(answer, checks, screen)
                   if d["rule"] not in reported and CONFIDENCE[d["confidence"]] >= minimum]
        for issue in issues:
            findings.append(finding(
                issue["rule"], "ai", f"{issue['what'].strip()} (AI confidence: {issue['confidence']}; "
                f"{Path(screen['path']).name})", provider=reviewer.name, confidence=issue["confidence"],
                screenshot=screen["path"],
                screenshots=[{"path": screen["path"], "caption": f"{screen['origin']}: {issue['what'].strip()}"}]))
        if aborted:
            break

    listing_done = False
    has_text = listing and any(str(listing.get(f) or "").strip() for f in ("title", "short_description", "full_description"))
    if has_text and not aborted:
        fields = ["title", "developer_name", "short_description", "full_description"]
        try:
            answer = reviewer.ask(listing_prompt(listing), issues_schema(sorted(LISTING_CHECKS), False, fields))
            listing_done = True
            for issue in _accepted(answer, set(LISTING_CHECKS), minimum):
                findings.append(finding(issue["rule"], "ai", f"{issue.get('field', 'listing')}: {issue['what'].strip()} "
                                        f"(AI confidence: {issue['confidence']})", provider=reviewer.name,
                                        confidence=issue["confidence"], field=issue.get("field")))
        except ReviewError as exc:
            notes.append(f"AI listing review failed: {exc}")
    if aborted:
        notes.append("AI review stopped early; the remaining items were not reviewed")
    return {
        "findings": findings,
        "sources_run": {"ai_screens": reviewed > 0, "ai_listing": listing_done},
        "notes": notes,
        "summary": {"provider": reviewer.label, "screens_reviewed": reviewed, "screens_failed": failed,
                    "screens_not_reviewed": left_out, "listing_reviewed": listing_done, "flags": len(findings)},
    }

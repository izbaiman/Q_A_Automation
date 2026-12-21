"""Shared helpers: config/rulebook loading and finding construction."""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES_PATH = PROJECT_ROOT / "policies" / "google_play_rules.json"
PLAIN_LANGUAGE_PATH = PROJECT_ROOT / "policies" / "plain_language.json"

DEFAULT_CONFIG: dict[str, Any] = {
    "package_name": "",
    "app_name": "",
    "target_audience": "general",  # general | mixed | kids
    "content_rating": "Everyone",
    "privacy_policy_url": "",
    "data_safety_file": "",
    "first_party_domains": [],
    "families_sdk_allowlist": None,  # None -> use families_certified flags from the rulebook
    "families_sdk_allowlist_last_verified": None,  # YYYY-MM-DD; None -> rulebook families_allowlist_meta
    "known_identifiers": {},
    "dynamic": {"proxy_host_from_emulator": "10.0.2.2", "proxy_port": 8080, "grant_runtime_permissions": True},
    "ollama": {
        "enabled": True,
        "url": "http://localhost:11434",
        "text_model": "llama3.1",
        "vision_model": "llava",
        "timeout_seconds": 120,
    },
}


def find_executable(name: str) -> str | None:
    """A command on PATH, or next to the running Python (a virtual environment that is not activated)."""
    found = shutil.which(name)
    if found:
        return found
    here = Path(sys.executable).parent
    for candidate in (here / name, here / f"{name}.exe", here / "Scripts" / f"{name}.exe", here / "bin" / name):
        if candidate.is_file():
            return str(candidate)
    return None


def load_json(path: str | os.PathLike) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path: str | os.PathLike, data: Any) -> None:
    """Write JSON atomically so a reader never sees a half-written file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


def load_rules(path: str | os.PathLike | None = None) -> dict[str, Any]:
    rules = load_json(path or DEFAULT_RULES_PATH)
    # Plain-language wording lives next to the rulebook and is merged in as plain_title / why / plain_fix.
    plain_path = Path(path).with_name("plain_language.json") if path else PLAIN_LANGUAGE_PATH
    if plain_path.exists():
        for rule_id, text in (load_json(plain_path).get("rules") or {}).items():
            rule = (rules.get("rules") or {}).get(rule_id)
            if rule is not None:
                rule.setdefault("plain_title", text.get("title", ""))
                rule.setdefault("why", text.get("why", ""))
                rule.setdefault("plain_fix", text.get("fix", ""))
    return rules


def _merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config(path: str | os.PathLike | None) -> dict[str, Any]:
    """Load app_config.json merged over defaults; resolves data_safety_file relative to the config."""
    if not path:
        cfg = _merge(DEFAULT_CONFIG, {})
        cfg["_config_dir"] = str(Path.cwd())
        return cfg
    cfg = _merge(DEFAULT_CONFIG, load_json(path))
    cfg["_config_dir"] = str(Path(path).resolve().parent)
    cfg["target_audience"] = str(cfg.get("target_audience", "general")).lower()
    return cfg


def load_data_safety(config: dict[str, Any], override_path: str | None = None) -> dict[str, Any] | None:
    """Return the declared Data Safety dict, or None when nothing was provided."""
    path = override_path or config.get("data_safety_file")
    if not path:
        return None
    p = Path(path)
    if not p.is_absolute():
        p = Path(config.get("_config_dir", ".")) / p
    if not p.exists():
        raise FileNotFoundError(f"Data Safety declaration not found: {p}")
    return load_json(p)


def declared_types(data_safety: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Normalise the declaration to {type: {collected: bool, shared: bool}} for collected types."""
    if not data_safety:
        return {}
    out: dict[str, dict[str, Any]] = {}
    for name, entry in (data_safety.get("data_types") or {}).items():
        if isinstance(entry, bool):
            entry = {"collected": entry, "shared": False}
        if entry.get("collected"):
            out[name] = {"collected": True, "shared": bool(entry.get("shared"))}
    return out


def is_declared(data_type: str, declared: dict[str, dict[str, Any]]) -> bool:
    if data_type in declared:
        return True
    # Declaring precise location also covers approximate location.
    if data_type == "approximate_location" and "precise_location" in declared:
        return True
    return False


def finding(rule_id: str, source: str, evidence: str, **details: Any) -> dict[str, Any]:
    return {"rule_id": rule_id, "source": source, "evidence": evidence, "details": details}


def host_matches(host: str, domains: list[str]) -> bool:
    host = (host or "").lower()
    return any(host == d.lower() or host.endswith("." + d.lower()) for d in domains)


def mask(value: str, keep: int = 4) -> str:
    value = str(value)
    if len(value) <= keep:
        return "*" * len(value)
    return value[:keep] + "*" * min(len(value) - keep, 12)

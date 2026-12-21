"""playaudit: local-first Google Play policy & ad-plan pre-flight auditor.

Examples:
  python main.py app-release.aab --mode static --config examples/sample_app_config.json
  python main.py app-release.apk --config my_app.json --listing store_listing.json --ask
  python main.py --config my_app.json --listing store_listing.json --answers checklist.json   # no build yet
  python main.py app-release.apk --mode full   --config my_app.json --serial emulator-5554
  python main.py app-release.apk --mode watch  --config my_app.json      # you use the app, the tool watches the ads
  python main.py --mode dynamic --config my_app.json --capture out/network_capture.json \
                 --runtime-events out/runtime_events.json      # re-evaluate saved results, no emulator

Exit codes: 0 PASS, 1 WARN, 2 BLOCK, 3 error.
"""
from __future__ import annotations

import argparse
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))     # so `policy_assistant` imports as a package from any folder

from policy_assistant.auditor.policy_engine import (  # noqa: E402
    OllamaClient, compile_report, make_vision_tap_locator, write_reports,
)
from policy_assistant.scanner.runtime_crawler import is_game_engine  # noqa: E402
from policy_assistant.scanner.common import find_executable, load_config, load_data_safety, load_json, load_rules  # noqa: E402
from policy_assistant.scanner.static_audit import extract_facts, prepare_apk, run_static_audit  # noqa: E402
from policy_assistant.auditor.coverage import (  # noqa: E402
    ask_interactively, feature_profile, load_answers_file, load_policy_map, normalise_answers, write_checklist,
)
from policy_assistant.auditor.policy_engine import coverage_line  # noqa: E402
from policy_assistant.scanner.listing_audit import load_listing  # noqa: E402

IMAGE_SUFFIXES = (".png", ".jpg", ".jpeg", ".webp")


def expand_screens(items: list[str]) -> list[str]:
    """Screenshot files, or every image inside the folders given."""
    out: list[str] = []
    for item in items or []:
        p = Path(item)
        if p.is_dir():
            out += [str(f) for f in sorted(p.iterdir()) if f.suffix.lower() in IMAGE_SUFFIXES]
        elif p.is_file():
            out.append(str(p))
        else:
            say(f"[yellow]--screens: {item} not found, skipped[/yellow]")
    return out

EXIT = {"PASS": 0, "WARN": 1, "BLOCK": 2}

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    console: Any = Console()
except ImportError:  # rich is optional at runtime
    console = None


def say(msg: str) -> None:
    if console:
        console.print(msg)
    else:
        print(msg)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Google Play policy & ad-plan pre-flight auditor (local, free).")
    p.add_argument("target", nargs="?", help="Path to the .aab or .apk to audit")
    p.add_argument("--mode", choices=["static", "dynamic", "full", "watch", "policy"], default=None,
                   help="static = scan the build (default when a build is given); dynamic = emulator crawl + "
                        "traffic; full = build scan + crawl; watch = build scan, then YOU use the app on the "
                        "device while the tool times every full-screen ad; policy = no build: checklist, store "
                        "listing and AI review only (default when no build is given)")
    p.add_argument("--explore-minutes", type=float,
                   help="dynamic/full mode: the longest the automatic test may explore the app (default 15; it "
                        "stops sooner when every button on every screen was tried)")
    p.add_argument("--watch-seconds", type=int, default=300,
                   help="watch mode: how long you get to use the app (default 300; Ctrl+C finishes early)")
    p.add_argument("--config", help="app_config.json (audience, content rating, privacy policy, Data Safety file)")
    p.add_argument("--data-safety", help="data_safety_declared.json (overrides data_safety_file in the config)")
    p.add_argument("--rules", help="Alternative rulebook JSON (default: policies/google_play_rules.json)")
    p.add_argument("--out", default="audit_output", help="Output directory (default: ./audit_output)")
    p.add_argument("--serial", help="adb serial of the emulator (default: first device)")
    p.add_argument("--proxy", choices=["auto", "launch", "external", "off"], default="auto",
                   help="auto (default): capture traffic only when the device trusts the capture certificate, "
                        "because otherwise the app's own requests fail and its ads never load; launch: always "
                        "start mitmdump with the audit addon; external: you run mitmdump yourself; off: no capture")
    p.add_argument("--proxy-port", type=int, default=None, help="mitmproxy listen port (default from config, 8080)")
    p.add_argument("--capture", help="Use an existing network_capture.json instead of capturing")
    p.add_argument("--runtime-events", help="Use an existing runtime_events.json instead of crawling")
    p.add_argument("--skip-install", action="store_true", help="App is already installed on the emulator")
    p.add_argument("--no-llm", action="store_true", help="Rule-only mode: no Ollama, no AI review")
    p.add_argument("--listing", help="store_listing.json: title, descriptions, declarations, screenshots")
    p.add_argument("--answers", help="Checklist file with your answers (create it with --write-checklist)")
    p.add_argument("--write-checklist", metavar="FILE",
                   help="Write a fill-in checklist with every question that applies to this app")
    p.add_argument("--ask", action="store_true", help="Answer the open checklist questions in the terminal")
    p.add_argument("--screens", action="append", default=[], metavar="PATH",
                   help="A screenshot file or a folder of screenshots for the AI review; repeat for more "
                        "(crawl screenshots are used automatically)")
    p.add_argument("--ai", choices=["ollama", "claude", "off"], default=None,
                   help="AI reviewer: ollama (local, default), claude (Anthropic API, sends screenshots off this "
                        "machine and costs money) or off")
    p.add_argument("--game-mode", action=argparse.BooleanOptionalAction, default=None,
                   help="Force (--game-mode) or disable (--no-game-mode) game-canvas exploration. "
                        "Default: on when Unity/Unreal is detected")
    args = p.parse_args(argv)
    if args.mode is None:
        args.mode = "static" if args.target else "policy"
    return args


def build_vision_locator(config: dict[str, Any], args: argparse.Namespace):
    """Vision-guided tap fallback for canvas UIs, when Ollama and the vision model are available."""
    ollama = config.get("ollama", {})
    if args.no_llm or not ollama.get("enabled", True):
        return None
    client = OllamaClient(ollama.get("url", "http://localhost:11434"), ollama.get("timeout_seconds", 120))
    if not client.available():
        say("[dim]Ollama offline: vision-guided taps disabled[/dim]")
        return None
    model, note = client.resolve(ollama.get("vision_model", "llava"), "vision")
    if note:
        say(f"[dim]{note}{'' if model else ': vision-guided taps disabled'}[/dim]")
    if not model:
        return None
    return make_vision_tap_locator(client, model, log=say)


def wait_for_port(port: int, timeout: float = 20) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as s:
            s.settimeout(0.5)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.5)
    return False


def start_proxy(args: argparse.Namespace, out: Path, port: int, known_ids: Path) -> subprocess.Popen | None:
    exe = find_executable("mitmdump")
    if not exe:
        raise RuntimeError("mitmdump not found. Install mitmproxy (pip install mitmproxy) or use --proxy external/off.")
    env = dict(os.environ)
    env.update({
        "AUDIT_CAPTURE_OUT": str(out / "network_capture.json"),
        "AUDIT_KNOWN_IDS": str(known_ids),
        "AUDIT_RULES": str(Path(args.rules).resolve()) if args.rules else "",
        "AUDIT_APP_CONFIG": str(Path(args.config).resolve()) if args.config else "",
        "AUDIT_DATA_SAFETY": str(Path(args.data_safety).resolve()) if args.data_safety else "",
        "PYTHONPATH": str(ROOT.parent) + os.pathsep + env.get("PYTHONPATH", ""),
    })
    log = open(out / "mitmdump.log", "w", encoding="utf-8")
    proc = subprocess.Popen([exe, "-s", str(ROOT / "scanner" / "proxy_addon.py"), "--listen-port", str(port),
                             "--set", "block_global=false"], stdout=log, stderr=subprocess.STDOUT, env=env,
                            cwd=str(ROOT))
    if not wait_for_port(port):
        proc.terminate()
        raise RuntimeError(f"mitmdump did not start on port {port}; see {out / 'mitmdump.log'}")
    say(f"[green]mitmdump listening on :{port}[/green] (log: {out / 'mitmdump.log'})")
    return proc


def capture_ca_hash() -> str | None:
    """File name Android gives the capture certificate in its trusted store (OpenSSL's old subject hash)."""
    pem = Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"
    if not pem.exists():
        return None
    try:
        import hashlib

        from cryptography import x509

        subject = x509.load_pem_x509_certificate(pem.read_bytes()).subject.public_bytes()
        return f"{int.from_bytes(hashlib.md5(subject).digest()[:4], 'little'):08x}"
    except Exception:
        return None


def device_trusts_capture_ca(serial: str | None) -> bool:
    """True when the capture certificate is installed as a system certificate on the device."""
    name, adb = capture_ca_hash(), find_executable("adb")
    if not name or not adb:
        return False
    cmd = [adb] + (["-s", serial] if serial else []) + [
        "shell", f"ls /system/etc/security/cacerts/{name}.0 /apex/com.android.conscrypt/cacerts/{name}.0 2>/dev/null"]
    try:
        return bool(subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout.strip())
    except (OSError, subprocess.TimeoutExpired):
        return False


def print_report(report: dict[str, Any], json_path: Path, md_path: Path) -> None:
    if not console:
        print(f"VERDICT: {report['verdict']}  {report['counts']}")
        print(f"COVERAGE: {coverage_line(report.get('coverage'))}")
        for f in report["findings"]:
            print(f"  [{f['severity']}] {f['rule_id']} {f['title']}: {f['evidence']}")
        print(f"Reports: {json_path} , {md_path}")
        return
    table = Table(title="Findings", show_lines=False, expand=True)
    table.add_column("Sev", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Title")
    table.add_column("Evidence", overflow="fold")
    colors = {"BLOCK": "bold red", "WARN": "yellow", "REVIEW": "magenta", "INFO": "cyan"}
    for f in report["findings"]:
        table.add_row(f"[{colors[f['severity']]}]{f['severity']}[/]", f["rule_id"], f["title"], f["evidence"])
    if report["findings"]:
        console.print(table)
    color = {"PASS": "green", "WARN": "yellow", "BLOCK": "red"}[report["verdict"]]
    c = report["counts"]
    cov = report.get("coverage") or {}
    provisional = "" if cov.get("complete", True) else "  [yellow](provisional: coverage incomplete)[/yellow]"
    if provisional and report["verdict"] == "PASS":
        color = "yellow"   # nothing found, but not everything was checked: do not paint it green
    console.print(Panel(f"[bold {color}]{report['verdict']}[/]{provisional}   BLOCK {c['BLOCK']} · WARN {c['WARN']} · "
                        f"AI review {c.get('REVIEW', 0)} · AI: {report['llm']['mode']}\n"
                        f"Coverage: {coverage_line(cov)}\n{json_path}\n{md_path}", title="Verdict"))
    for note in report["llm"]["notes"]:
        console.print(f"[dim]note: {note}[/dim]")


def run(args: argparse.Namespace) -> int:
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    config = load_config(args.config)
    rules = load_rules(args.rules)
    if args.explore_minutes:
        rules["thresholds"]["explore_max_minutes"] = args.explore_minutes
    data_safety = load_data_safety(config, args.data_safety)
    listing = load_listing(args.listing) if args.listing else None
    pmap = load_policy_map()
    answers: dict[str, str] = normalise_answers(config.get("policy_answers"))
    if args.answers and Path(args.answers).exists():
        file_features, file_answers = load_answers_file(args.answers)
        config["features"] = {**(config.get("features") or {}), **file_features}
        answers.update(file_answers)
    if data_safety is None:
        say("[yellow]No Data Safety declaration given: Data Safety cross-checks are skipped.[/yellow]")

    static_result = None
    config_mismatch: dict | None = None
    network_capture = None
    runtime_events = None
    apk_for_device: Path | None = None

    if args.mode in ("static", "full") or (args.mode == "watch" and args.target):
        if not args.target:
            raise SystemExit("static/full mode needs the path to an .aab or .apk")
        say(f"[bold]Static scan[/bold] {args.target}")
        static_result = run_static_audit(args.target, config, rules, data_safety, workdir=out / "bundletool")
        apk_for_device = Path(static_result["facts"]["analyzed_apk"])
        facts = static_result["facts"]
        say(f"  package {facts['manifest']['package']} · targetSdk {facts['manifest']['target_sdk']} · "
            f"{len(facts['manifest']['permissions'])} permissions · SDKs: "
            f"{', '.join(s['name'] for s in facts['sdks']) or 'none'}")
        built = facts["manifest"]["package"]
        if config.get("package_name") and config["package_name"] != built:
            config_mismatch = {"config_package": config["package_name"], "build_package": built,
                               "audience": config.get("target_audience")}
            # The build is what gets installed and launched, so its package wins over a config for another app.
            say(f"[yellow]The config is for {config['package_name']} but this build is {built}. Using the build's "
                "package. The config's other answers may not describe this app.[/yellow]")
        config["package_name"] = built

    if args.mode in ("dynamic", "full", "watch"):
        if args.capture:
            network_capture = load_json(args.capture)
        if args.runtime_events:
            runtime_events = load_json(args.runtime_events)
        if runtime_events is None:
            from policy_assistant.scanner.runtime_crawler import run_dynamic_crawl

            if apk_for_device is None and args.target and not args.skip_install:
                apk_for_device = prepare_apk(args.target, out / "bundletool")
            engines: list[str] = static_result["facts"]["engines"] if static_result else []
            if apk_for_device and (not config.get("package_name") or static_result is None):
                quick = extract_facts(apk_for_device, rules)
                config["package_name"] = config.get("package_name") or quick["manifest"]["package"]
                engines = quick["engines"]
            if not config.get("package_name"):
                raise SystemExit("Set package_name in the config (or pass the APK) for dynamic mode")
            # None = let the crawler decide per screen (an app that draws its own screen has no UI tree).
            game_mode = args.game_mode if args.game_mode is not None else (True if is_game_engine(engines) else None)
            if game_mode and args.mode != "watch":
                why = "forced by --game-mode" if args.game_mode else f"engine detected: {', '.join(engines)}"
                say(f"[cyan]Game-aware crawl mode on ({why})[/cyan]")
            vision_locator = build_vision_locator(config, args) if args.mode != "watch" else None
            dyn = config.get("dynamic", {})
            port = args.proxy_port or int(dyn.get("proxy_port", 8080))
            known_ids = out / "known_ids.json"
            proxy_proc = None
            device_proxy = None
            if args.proxy == "auto":
                if network_capture is not None or device_trusts_capture_ca(args.serial):
                    args.proxy = "launch"
                else:
                    args.proxy = "off"
                    say("[yellow]Traffic capture is off for this run: the device does not trust the capture "
                        "certificate, and with the proxy on the app's requests would fail and its ads would not "
                        "load. Data Safety and ad-request checks are not done. See README > mitmproxy.[/yellow]")
            if args.proxy != "off" and network_capture is None:
                if args.proxy == "launch":
                    proxy_proc = start_proxy(args, out, port, known_ids)
                device_proxy = f"{dyn.get('proxy_host_from_emulator', '10.0.2.2')}:{port}"
            try:
                if args.mode == "watch":
                    from policy_assistant.scanner.watch import run_watch_session

                    say(f"[bold]Watch session[/bold] {config['package_name']}")
                    runtime_events = run_watch_session(
                        None if args.skip_install else apk_for_device, config["package_name"], rules, out,
                        serial=args.serial, proxy=device_proxy, grant=bool(dyn.get("grant_runtime_permissions", True)),
                        known_ids_path=known_ids, watch_seconds=args.watch_seconds,
                        touch_log=os.environ.get("AUDIT_TOUCH_LOG") or None, log=say)
                else:
                    say(f"[bold]Runtime crawl[/bold] {config['package_name']}")
                    runtime_events = run_dynamic_crawl(
                        None if args.skip_install else apk_for_device, config["package_name"], rules, out,
                        serial=args.serial, proxy=device_proxy, grant=bool(dyn.get("grant_runtime_permissions", True)),
                        known_ids_path=known_ids, game_mode=game_mode, vision_locator=vision_locator)
            finally:
                if proxy_proc:
                    time.sleep(3)
                    proxy_proc.terminate()
                    try:
                        proxy_proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proxy_proc.kill()
            exploration = (runtime_events or {}).get("exploration") or {}
            if exploration and not exploration.get("explored", True):
                say("[yellow]The app was not really used during the watch session, so the ad checks are not "
                    "counted as done.[/yellow]" if args.mode == "watch" else
                    "[yellow]The crawl could not get past the first screen (every action was a Back press), so "
                    "the ad checks are not counted as done.[/yellow]")
            capture_file = out / "network_capture.json"
            if network_capture is None and capture_file.exists():
                network_capture = load_json(capture_file)
            elif network_capture is None and args.proxy == "external":
                say("[yellow]--proxy external: pass --capture <network_capture.json> to include network checks"
                    "[/yellow]")

    def profile() -> dict[str, Any]:
        return feature_profile(pmap, config, static_result["facts"] if static_result else None, listing,
                               network_capture)

    if args.ask:
        ask_interactively(pmap, config, profile, answers)
    checklist_path = args.write_checklist or (args.answers if args.ask else None) \
        or (out / "policy_checklist.json" if args.ask else None)
    if checklist_path:
        write_checklist(checklist_path, pmap, profile(), answers)
        say(f"Checklist written to {checklist_path}")

    report = compile_report(config, rules, data_safety, static_result, network_capture, runtime_events,
                            use_llm=not args.no_llm, mode=args.mode, listing=listing, answers=answers,
                            screens=expand_screens(args.screens), ai_provider=args.ai, policy_map=pmap, log=say)
    if config_mismatch:
        report["config_mismatch"] = config_mismatch
    json_path, md_path = write_reports(report, out)
    print_report(report, json_path, md_path)
    return EXIT[report["verdict"]]


def safe_console_output() -> None:
    """Never crash on a character the console cannot show (emoji in a listing title on a cp1252 console)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            if (stream.encoding or "").lower().replace("-", "") != "utf8":
                stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv: list[str] | None = None) -> int:
    safe_console_output()
    args = parse_args(argv)
    try:
        return run(args)
    except SystemExit as exc:
        if isinstance(exc.code, str):
            say(f"[bold red]error:[/bold red] {exc.code}")
            return 3
        raise
    except Exception as exc:
        say(f"[bold red]error:[/bold red] {exc}")
        return 3


if __name__ == "__main__":
    sys.exit(main())

# playaudit: local-first Google Play policy pre-flight auditor

> **Part of the QA Automation Suite.** This folder is the suite's policy engine: the QA server imports it
> (`policy_assistant.scanner` / `policy_assistant.auditor`, see `../play_policy.py`) and checks every upload with it.
> It also runs on its own: `python policy_assistant\main.py ...` from the suite's folder, or `python main.py ...` from
> here. The web UI (`ui/server.py`, `start_ui.bat`), the tests and the sample APKs mentioned below are not part of
> this copy. Rules `SEC-*` (Android security hygiene, INFO) were added for the suite.

Checks an Android app or game against Google Play's Developer Program Policies **before** you
submit it to Play Console. It works with a compiled build (`.aab` / `.apk`, including Unity and
Unreal games), with your store listing, and with no build at all. Everything runs on your machine
with free tools. Nothing leaves it unless you turn on the optional Claude API review.

The report covers **every area of Google's Policy Center** and says, for each policy, whether it
was checked and how. Three kinds of checks feed it:

1. **Automatic checks (facts).** The build, its network traffic, its behaviour on an emulator and
   your store listing text. Only these, and your checklist answers, decide the
   **PASS / WARN / BLOCK** verdict.
2. **AI review (advice).** A vision model looks at screenshots and a text model reads your listing
   for things rules cannot see, such as a fake system warning or an ad dressed up as a menu. These
   findings are labelled *AI review* and do not change the verdict unless you ask them to.
3. **A checklist (your answers).** Questions only you can answer, such as "do you own every image
   in the app?". An answer that breaks a policy becomes a finding. An unanswered one stays open.

A policy that could not be checked is never shown as passed. It is listed as *Needs your answer*
or *Not checked yet*, and the verdict is marked **provisional** until nothing is open.

The automatic checks find:

* **Merged-manifest problems**: low `targetSdkVersion`, debuggable builds, sensitive permissions
  injected by SDKs (background location, contacts, overlay, install packages, all-packages
  query, foreground services, SMS/call log, all-files access, broad photo/video access, exact
  alarms, full-screen intents) and declared accessibility or VPN services.
* **Bundled SDKs and engines**: from DEX class names, manifest components, Unity IL2CPP
  metadata, and native `.so` libraries. For kids apps it also checks ad SDKs against a
  Families self-certified allowlist and flags `AD_ID`.
* **Data Safety mismatches**: identifiers, location, email or phone actually sent over the network
  but not declared in your Data Safety form (via a mitmproxy addon).
* **Ad-request policy problems**: missing child-directed flags, Advertising ID in kids traffic,
  and `max_ad_content_rating` above your app's content rating.
* **Ad-plan behaviour on an emulator**: interstitials before the main UI, too many interstitials
  per action, no close button after 15 s (5 s for apps aimed at children), close buttons that open
  the Play Store, ads on Back/Home, and an app that closes or shows nothing after launch.
* **Store listing problems**: text over Google's length limits, ranking or price words and emoji
  in the title, keyword stuffing, quoted reviews, comparisons with other apps, and a "no ads" or
  "no in-app purchases" declaration that the build or your own answers contradict.
* **Payments and 64-bit**: third-party payment SDKs, an outdated Play Billing Library, and 32-bit
  native code with no 64-bit version.

The output is `compliance_report.json` and `COMPLIANCE_REPORT.md` with a **PASS / WARN / BLOCK** verdict.

---

## Architecture

```
            .aab ──bundletool build-apks --mode=universal──► universal.apk
                                                               │
 scanner/static_audit.py   AXML manifest parser + DEX string tables + lib/*.so + IL2CPP metadata
                           └─► facts + static findings (TECH/PERM/SDK/API/DS-002)
                                                               │
 scanner/runtime_crawler.py adb + uiautomator2 on an emulator  │   emulator proxy → mitmdump
   Phase 1 cold launch  · Phase 2 explore  · Phase 3 t=5/15 s  │   scanner/proxy_addon.py
   close check · Phase 4 Back/Home   └─► runtime_events.json   │   └─► network_capture.json
                                     + screenshots/*.png/.xml  │       (DS/FAM/ADS findings)
                                                               ▼
 auditor/policy_engine.py  policies/google_play_rules.json + app_config.json + data_safety.json
                           deterministic severity → verdict
                           Ollama (optional): vision check of t=15 s screenshot, plain-English
                           remediation (advisory only; never changes the verdict)
                           └─► compliance_report.json + COMPLIANCE_REPORT.md
```

Design rules:

* **Deterministic verdict.** Severity comes only from the rulebook. The LLM adds advisory text.
  The one exception is a fixed mapping: when the UI tree shows no close button but the vision
  model clearly sees one, `BAE-004` (BLOCK) becomes `BAE-008` (WARN, "verify manually").
* **Rule-only fallback.** If Ollama is not running, or a model is not pulled, the audit still
  completes and the report says why the AI step was skipped.
* **Testable without a device.** All decisions are made by pure functions. The crawler accepts
  a fake device and a virtual clock.

```
google policy assistant/
├── main.py                       CLI (--mode static | dynamic | full)
├── scanner/
│   ├── common.py                 config/rulebook loading, finding helpers
│   ├── static_audit.py           .aab/.apk → merged manifest, SDKs, APIs
│   ├── proxy_addon.py            mitmproxy addon + capture analysis
│   ├── runtime_crawler.py        emulator crawl, ad detection, close-button rule
│   └── watch.py                  watch mode: you use the app, every full-screen ad is timed
├── auditor/policy_engine.py      merge, Ollama, verdict, report writers
├── policies/google_play_rules.json
├── examples/sample_app_config.json, sample_data_safety.json
└── tests/test_auditor.py
```

---

## Setup (all free)

### 1. Python

Python 3.10 or newer:

```powershell
cd "google policy assistant"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m pytest -q
```

On Windows you can skip activating the environment: `start_ui.bat` opens the web UI and
`audit.bat` runs the command line, both with the `.venv` Python if it exists.

### 2. bundletool (only for `.aab` input)

1. Download `bundletool-all-<version>.jar` from https://github.com/google/bundletool/releases.
2. Install a JDK 17+ (for example Eclipse Temurin, which is free).
3. Either put the jar in `tools/` inside this folder, or set the path:

```powershell
$env:BUNDLETOOL_JAR = "C:\tools\bundletool-all-1.17.2.jar"
```

`.apk` input needs neither bundletool nor Java.

### 3. Android SDK, emulator and adb (dynamic mode)

1. Install Android Studio (free), or the command-line tools.
2. In SDK Manager install **Platform-Tools**, **Emulator** and a system image. Use a
   **Google APIs** image (for example API 34 x86_64), **not** a "Google Play" image, because
   Google APIs images allow `adb root`, which you need to install the mitmproxy certificate.
3. Create an AVD and start it so it can take a system certificate:

```powershell
emulator -avd Pixel_API_34 -writable-system
adb devices
```

### 4. mitmproxy (HTTPS capture)

`pip install mitmproxy` is already in `requirements.txt`. Run `mitmdump` once so it creates
`%USERPROFILE%\.mitmproxy\mitmproxy-ca-cert.cer`, then install it as a **system** CA on the
emulator. Android 7+ apps ignore user-installed CAs.

On Android 13 and lower (writable system):

```powershell
$hash = (openssl x509 -inform PEM -subject_hash_old -in "$env:USERPROFILE\.mitmproxy\mitmproxy-ca-cert.pem" | Select-Object -First 1)
Copy-Item "$env:USERPROFILE\.mitmproxy\mitmproxy-ca-cert.pem" "$hash.0"
adb root
adb remount
adb push "$hash.0" /system/etc/security/cacerts/
adb shell chmod 644 /system/etc/security/cacerts/$hash.0
adb reboot
```

On Android 14+ the CA store lives in the Conscrypt APEX. Either use an API 33 image, or build
a **debug variant** of your app with a `network_security_config` that trusts user CAs and install
the cert under Settings → Security → Encryption & credentials.

Some SDKs pin certificates. Those flows show up as TLS errors in `mitmdump.log` and cannot be
inspected, and the report will not show them.

`main.py --proxy launch` starts `mitmdump` with the addon and points the emulator at
`10.0.2.2:8080`. It restores the proxy setting when done. The default is `--proxy auto`: the proxy
is started only when the device has the mitmproxy certificate in its system store. On a device
without it (any "Google Play" emulator image, any ordinary phone) every HTTPS request the app makes
through the proxy fails, its ads never load, and an ad check would pass having seen nothing. In that
case the run goes ahead without traffic capture and says so. To run the proxy yourself:

```powershell
$env:AUDIT_APP_CONFIG = "examples\sample_app_config.json"
$env:AUDIT_CAPTURE_OUT = "audit_output\network_capture.json"
mitmdump -s scanner\proxy_addon.py --listen-port 8080
```

### 5. Ollama (optional AI layer)

Install it from https://ollama.com (free), then pull a text model and a vision model:

```powershell
ollama pull llama3.1
ollama pull llava
```

`qwen2.5` / `qwen2.5-vl` (or any other local models) work too. Set them in your config under
`ollama.text_model` and `ollama.vision_model`. If the configured model is not pulled, the tool uses
another pulled local model of the same kind and says so in the report. It never switches to an
Ollama `:cloud` model on its own, because those send your data off this machine. Use `--no-llm` to
skip the AI layer entirely.

### Measuring the AI reviewer

`python tools/benchmark_ai.py` draws 32 labelled mock screens (12 clean, 20 with a violation), 8
hold-out screens that were never used to tune the prompts, and 8 listing texts, runs them through
the same review code the audit uses, and writes the score to `test_apks/ai_benchmark/RESULTS.md`.
Last result with `qwen3-vl:8b-instruct` on an RTX 5060: 17 of 20 violations caught with no false
alarms on the 12 clean screens; 3 of 4 hold-out violations caught with no false alarms; 4 of 4 bad
listings caught. Missing close buttons and missing prices are found by asking the model a second,
separate question that only describes the screen. Run it again after changing `ollama.vision_model` to see
whether a different local model does better. The mock screens are simpler than real apps, so read
the score as how the model does on clear cases.

### 6. Claude API (optional, paid AI review)

The local models are free and private but miss more. For a more accurate screenshot and listing
review you can use Claude instead:

```powershell
pip install anthropic
ant auth login          # or set ANTHROPIC_API_KEY
python main.py --config my_app.json --screens shots --ai claude
```

With `--ai claude` the screenshots and listing text under review are sent to Anthropic and billed
to your account. Nothing is sent unless you pass `--ai claude` or set `ai_review.provider` to
`claude` in the app config. The model (`ai_review.claude_model`, default `claude-opus-5-5`) and
depth (`ai_review.claude_effort`) are configurable.

---

## Web UI

```powershell
python ui/server.py
```

This opens http://127.0.0.1:8765 (local only). The UI has three panels:

* **Emulator (right):** lists your virtual devices and can create new ones (it uses `avdmanager` if
  installed, otherwise it writes the AVD files directly). Start a device and its screen streams
  into the page. Click to tap, drag to swipe; Back/Home/Apps buttons and text input are below the
  screen. **Install & launch build** puts the selected build on the device. Tick *Writable system*
  before starting a device if you need to install the mitmproxy certificate.
* **New audit (left):** upload an `.apk`/`.aab` or paste a path, pick or edit an app config and
  Data Safety declaration (saved copies go to `ui_workspace/configs`), choose Static / Dynamic /
  Full / Watch / No build, and run. In **Watch** you use the app yourself (in the emulator panel or
  the emulator's own window) and press **I am done: write the report** when done; see *Watch mode* below. You can watch the crawl live in the emulator panel while it runs.
  *AI review* picks the local model, Claude, or none. Under *Policy inputs* you answer the
  checklist, paste your store listing, and add screenshots for the AI to look at; these are saved
  per app config and used by every later audit of that app.
* **Policy coverage (centre tab):** every Google Play policy with its status (*Violation*,
  *Warning*, *AI flagged*, *Needs your answer*, *Not checked yet*, *OK*, *Not applicable*), what
  checked it, and what is still needed to finish.
* **Checklist (centre tab):** say what your app does (ads, purchases, accounts, user content and
  so on), then answer the questions that apply. Answers save as you click.
* **Violations (centre tab):** the verdict and every finding, with severity, fix steps and the
  **screenshot(s) of where it happened**. A red box marks the exact spot: where the crawler tapped
  before an interstitial, or the close button that opened the Play Store. Network violations show
  the screen that was up when the data was sent. Click any screenshot to enlarge it and step
  through the evidence. The *Screenshots* tab shows every captured screen in order, and *Log*
  shows the run output.

Uploads, configs and audit results are stored in `ui_workspace/`. The server accepts requests
only from this machine, and only from its own page.

## Usage (command line)

1. Copy `examples/sample_app_config.json` and fill in your package, audience
   (`general` | `mixed` | `kids`), content rating, privacy policy URL and first-party domains.
2. Copy `examples/sample_data_safety.json` and mirror exactly what you declared in
   Play Console → App content → Data safety.

```powershell
# Static only (fast; good for CI)
python main.py app-release.aab --mode static --config my_app.json

# Emulator crawl + traffic capture only
python main.py app-release.apk --mode dynamic --config my_app.json --serial emulator-5554

# Everything
python main.py app-release.aab --mode full --config my_app.json

# Re-score saved dynamic results without an emulator (for example after editing the rulebook)
python main.py --mode dynamic --config my_app.json --capture audit_output\network_capture.json --runtime-events audit_output\runtime_events.json
```

### Watch mode: you use the app, the tool watches the ads

The automatic crawl taps six controls. It cannot play a game, so it seldom reaches the moments where
full-screen ads appear (the end of a level, a reward button). Watch mode is the check to trust for
ads:

```powershell
python main.py app-release.apk --mode watch --config my_app.json --serial emulator-5554
```

1. The tool scans the build, installs it and starts it. **Do not touch it** for the first seconds:
   they are checked for an ad at launch.
2. At **YOUR TURN**, use the app the way a player would, on the emulator window, on a phone, or in
   the web UI: finish a level, open the menus, watch a rewarded ad. You get `--watch-seconds`
   (default 300). Finish early with Ctrl+C, or **I am done: write the report** in the web UI.
3. The tool then leaves the app itself (Back, Home) to see whether an ad appears on the way out.

For every full-screen ad the report lists when it appeared, how long after your last touch, the
screen that was up just before it (saved as a screenshot), whether a close control existed 5 s and
15 s after it appeared, how long it stayed, and where you ended up when it closed. The same rules
as the crawl score it:

* no close control at 15 s (`BAE-004`; 5 s for kids apps, `FAM-004`)
* you tapped the close control and Google Play opened (`BAE-005`). This is raised only when your
  last touch on the ad was on the close control, so tapping the ad's own Install button is not blamed.
* an interstitial after a third or more of your touches (`BAE-002` / `BAE-003`). Touches on an ad
  itself are not counted, and the rule needs at least six touches.
* an ad at launch or on the way out (`BAE-001`, `BAE-006`).

Touches are read from the device's own touch stream, so a finger on a phone and the mouse in the
emulator window are both counted. If no full-screen ad appeared, the report says so and the ad
rules are not shown as checked. Use **test ad units**, as with the crawl.

### What the web page shows during a watch session

On the web page the option is called **I use the app, you watch the ads**. While it runs, the Results tab shows
what to do right now: wait while the app starts, then **Your turn** with a live count of the ads seen, then hands
off while the tool leaves the app. A session nobody touches ends by itself after 2 minutes
(`watch_idle_seconds` in the rulebook thresholds), and a screen that nobody touched is saved once, not every
20 seconds. The finished report starts with **Your session**: how long you used the app and one row per ad.

### Trying watch mode on a real ad (Google's test-ad samples)

`test_apks/admob/` holds two small apps built from Google's own samples
(github.com/googleads/googleads-mobile-android-examples, v25.4.0, Apache-2.0). They show Google's
labelled "Test Ad" units, so the ads are safe to watch and tap:

- `admob-interstitial-example-debug.apk`: press **Retry** and a full-screen ad appears.
- `admob-rewarded-example-debug.apk`: wait for "You Lose!", then press **Watch Video**.

```
python main.py test_apks/admob/admob-interstitial-example-debug.apk --mode watch --watch-seconds 120
```

The verdict for these two is BLOCK for reasons that have nothing to do with their ads: they are debug
builds, target SDK 35, and no privacy policy URL is configured.

To rebuild them: `sh tools/adbuild/build_samples.sh` (Git Bash). It uses Android Studio's bundled Java and
the installed Android SDK, and keeps everything Gradle downloads in `tools/adbuild/gradle_home` (about
1.4 GB, safe to delete; `tools/adbuild` is ignored by git).

What the real ads taught the tool:

- An ad you tap opens a browser or Google Play. When you come back to it, it is still the same ad: it is
  counted once and shown as "tapped once, then closed".
- Web-drawn ads often show their close "X" as a picture with no text. The tool now also accepts a small
  unlabelled icon in a top corner of the ad as the close control, and says so in the report ("unlabelled
  corner icon").

### Checklist, store listing and no-build mode

```powershell
# 1. Write the checklist for your app, then fill in the "answer" fields (yes / no / na)
python main.py --config my_app.json --write-checklist my_checklist.json

# 2. Audit with no build: your answers, your listing, and screenshots for the AI review
python main.py --config my_app.json --answers my_checklist.json --listing my_listing.json --screens shots

# The same inputs work together with a build
python main.py app-release.aab --mode full --config my_app.json --answers my_checklist.json --listing my_listing.json
```

* `--write-checklist FILE` writes the questions that apply to your app. `--ask` asks them in the
  terminal instead. `--answers FILE` reads the filled-in file.
* `--listing FILE` is a copy of your Play Console store listing; see
  `examples/sample_store_listing.json`.
* `--screens PATH` adds screenshots (a file or a folder; repeat the flag for more) for the AI
  review. Screens captured by the emulator crawl are reviewed automatically.
* `--ai ollama|claude|off` picks the AI reviewer (default: local Ollama).
* Leaving out the build path runs the no-build mode (`--mode policy`).
* The `features` block in the app config says what your app does (`ads`, `iap`, `subscriptions`,
  `accounts`, `ugc`, `health`, `finance`, `gambling`, `news`, `ai_generated`, `social`). Policies
  that do not apply are marked *Not applicable* and their questions are not asked. An ad or billing
  SDK found in the build overrides a "no".

Useful flags: `--out DIR` (default `audit_output`), `--data-safety FILE`, `--rules FILE`,
`--proxy auto|launch|external|off`, `--proxy-port`, `--skip-install`, `--no-llm`, `--watch-seconds`,
`--game-mode` / `--no-game-mode`, `--listing`, `--answers`, `--write-checklist`, `--ask`,
`--screens`, `--ai`.

### Automatic test: going through the whole app

`--mode dynamic` (or `full`) no longer stops after six taps. It keeps a map of the app's screens and
tries every button on each screen once:

* a screen is done when each of its buttons was tapped (it also scrolls to find more);
* then it presses Back; when Back leads nowhere it restarts the app and repeats the taps that first
  led to a screen that still has untried buttons;
* it stops when nothing is left, or after `--explore-minutes` (default 15; `thresholds.explore_max_minutes`
  and `thresholds.explore_max_actions` in the rulebook). On the web page, "Stop here and write the report"
  ends it early.

It never taps: payment buttons (buy, purchase, subscribe), sign-in buttons, links that leave the app
(privacy policy, rate, share), delete or log-out buttons, rewarded-ad buttons, anything inside an ad
(banner, native ad, ad web view), text fields, and languages other than English on a language picker.
Those are listed in the report under "Left alone on purpose" so you can check them by hand. A list of
eight or more look-alike rows is sampled (the first four). Ad screens are recognised by the SDK's
activity name (the rulebook's `ad_activity_patterns`, plus any `...ads...Activity` or `...AdActivity`).

Order: wide before deep. Screens up to two taps from the start are finished first, then one level deeper
at a time, so a time limit cuts off the far corners of the app and not half of its main menu.

Ads during the test: each full-screen ad is checked 5 s after it appears. If a close button is there, it
is tapped at once (the ad is not sat through to 15 s); if that does not close the ad, the normal 15 s
check follows. Some ads draw their X without listing it in the UI tree: then the screenshot's top
corners are searched for a button-sized shape, and it only counts as a close button if tapping it
really closes the ad.

The report shows every screen found, how many of its buttons were tried, and why the test stopped. A
large app with many ads may need `--explore-minutes 30` or `60` to be gone through completely.

### Game-aware crawl (Unity / Unreal)

Game engines draw their UI on one `SurfaceView`, so the UI tree has nothing to tap. When Unity or
Unreal is detected (or with `--game-mode`), the crawler instead taps standard hotspots in order:
centre (50%, 50%) for Play/Start, bottom-centre (50%, 80%), bottom-right (85%, 85%) for
Next/Continue, and top-right (90%, 10%) for settings/pause.

If Ollama is running and the vision model is pulled (for example `qwen3-vl:8b-instruct`), screens
with fewer than 2 clickable nodes are first sent to the vision model as a downscaled screenshot.
The crawler taps the Play/Start/Continue/Accept button it returns. If the model finds nothing,
the crawler falls back to the hotspot grid.

### Pinned / uninspected traffic

When an SDK rejects the mitmproxy certificate (certificate pinning), the addon records the domain
in `pinned_domains` in `network_capture.json`. The report then raises **NET-001 "Uninspected
pinned traffic"** (WARN), listing those domains and the SDK that owns them where known, because
their payloads were not checked against your Data Safety form. OS-level Google hosts are
excluded via `tls_ignore_hosts` in the rulebook.

### 2026 technical checks

* **Target API:** below 35 → `TECH-001` BLOCK; 35 → `TECH-005` WARN; 36+ passes. Set
  `thresholds.target_sdk_warn_floor` to 36 to block API 35 as well.
* **16 KB page size:** every 64-bit `.so` (arm64-v8a, x86_64) must have all `PT_LOAD` segments
  aligned to at least 16 KB, otherwise `TECH-006` BLOCK. The ELF headers are parsed in Python,
  with `llvm-readelf`/`readelf` as a fallback. Libraries that can't be parsed show as
  "unverified" in the report. 32-bit libraries are exempt.
* **16 KB zip alignment:** a 64-bit `.so` that is stored uncompressed in the APK is mapped
  straight from the file, so its data must also start on a 16 KB boundary, otherwise `TECH-007`
  BLOCK. This is the same test as `zipalign -c -P 16 -v 4 app.apk`. Compressed libraries are
  extracted at install time and are not checked.
* **Families allowlist age:** for kids/mixed apps, `SDK-004` WARN appears when the allowlist's
  `last_verified_date` is empty or older than 90 days. Set `families_sdk_allowlist_last_verified`
  in your app config (or `families_allowlist_meta.last_verified_date` in the rulebook) after you
  check it against Google's current list.

**Exit codes:** `0` PASS, `1` WARN, `2` BLOCK, `3` error. Gate CI on `$LASTEXITCODE -lt 2`.

### Output

* `audit_output/compliance_report.json`: machine-readable verdict and findings
* `audit_output/COMPLIANCE_REPORT.md`: human-readable report with remediation steps
* `audit_output/runtime_events.json`, `network_capture.json`, `screenshots/`: raw evidence

Captured values are masked in the capture file (first 4 characters only).

---

## Rules

Rule IDs: `TECH-*` technical, `PERM-*` permissions, `SDK-*` Families SDKs, `API-*` sensitive
APIs, `DS-*` Data Safety, `FAM-*`/`ADS-*` ad requests, `BAE-*` Better Ads Experiences, `LIST-*`
store listing, `PAY-*` payments, `RUN-*` launch behaviour, `AI-*` AI review (severity `REVIEW`,
advisory), and `SELF-*` checklist answers.

`policies/policy_map.json` is the coverage table: every Policy Center area, the rules and AI checks
that cover it, the features it depends on, and the checklist questions. Its `last_verified` date
says when it was last compared with Google's pages. To let AI flags count towards the verdict (as
WARN), set `ai_review.affects_verdict` to `true` in the app config.

Severities,
thresholds (interstitial ratio, 15 s deadline, min target SDK), the SDK catalog, ad hosts and ad
activity patterns all live in `policies/google_play_rules.json`. Edit that file; no code changes
are needed.

**Sensitive API rules (`API-*`)** match real method references in the DEX, not bare names. A
`sensitive_api_signatures` key written as `Lpkg/Class;->method` only matches that method of that
class, so `KeyEvent.getDeviceId()` (a controller id that every game uses) is not mistaken for
`TelephonyManager.getDeviceId()`. A key without `->` matches any DEX string. `API-001` is
reported only when the manifest also requests `READ_PHONE_STATE`
(`sensitive_api_permission_gates`), because support libraries such as AndroidX reference these
methods in every app and the call fails without that permission.

**Permission rules that need a Play Console declaration:** `PERM-008` all-files access,
`PERM-009` broad photo/video access, `PERM-010` accessibility service, `PERM-011`
`USE_EXACT_ALARM`, `PERM-012` full-screen intent, `PERM-013` VPN service. Accessibility and VPN
are detected from the `android:permission` a `<service>` is protected by
(`sensitive_service_permissions`). These are WARN: the tool cannot see your declaration, so it
tells you one is needed.

The **Families self-certified SDK list** in the rulebook and sample config is an editable
snapshot. Check it against Google's current list before you rely on SDK-001.

### Plain-language wording

`policies/plain_language.json` gives every rule a title, a "why it matters" line and a fix written for someone
who is not a developer. The web page and the report show those first; the rulebook's own title and remediation
stay as the technical version under **For your developer**. When you add a rule to the rulebook, add its entry
there too (a test fails otherwise).

## Limits

* This is a pre-flight check, not Google's review. Automatic findings are facts about your build
  and listing. Checklist results are only as true as your answers. AI flags come from a model that
  can miss things and can be wrong. Google's reviewers, and account-level signals no tool can see,
  make the final call.
* A complete coverage table means every policy area was looked at by at least one of the three
  methods. It does not mean every possible violation was found.
* Google changes its policies several times a year. The rulebook and the policy map record the
  date they were last checked (`facts_verified`, `last_verified`). Re-check them against the
  Policy Center when that date is old, above all the Families self-certified SDK list.
* The AI review sees only the screenshots it is given: screens from the emulator crawl, files
  passed with `--screens`, and listing screenshots. Content it never sees is not reviewed.
* Local vision models are slow without a fast GPU; a screenshot can take a minute or more.
* The automatic test goes through every screen it can reach, but it cannot type text, sign in or pay,
  so screens behind a search box, an account or a purchase stay unvisited (the report lists what it
  left alone). On screens it cannot read (games, maps) it only taps fixed spots: it does not play.
  When it finds nothing to tap it is reported as not having explored, and the ad policies are then
  not shown as checked.
* Watch mode sees only what you do while it runs. An ad format you never triggered is not checked.
* The ad-behaviour checks need a running emulator and a build that shows (test) ads. Without them
  the ads policies stay *Not checked yet*.
* Sensitive API rules show that code *references* an API, not that your app calls it. A
  reference can come from an SDK or support library you never use.
* The crawler taps the first unvisited, safe-looking control on each screen. It skips buy,
  subscribe, rate, share, delete and similar controls. Game-mode hotspot taps are blind: they can
  land on an in-game shop or a purchase button, so use a test account with no payment method.
* 16 KB checks run on the APK the scan sees. For `.aab` input that is bundletool's universal APK,
  not the split APKs Play will generate.
* Use **test ad units** or test-device mode so the audit does not create invalid impressions.
* Protobuf or encrypted payloads are matched only against known identifier values (the device's
  `android_id` is captured automatically; add your test AAID under `known_identifiers`).

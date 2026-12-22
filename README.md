# QA Automation Suite

Automated QA for Android apps. Upload an APK in the web dashboard. It is tested on a real phone (or a
virtual phone) attached to **the tester's own computer**, and you get a readable pass/fail report with
screenshots, steps to reproduce every crash, a policy & security audit, and a compatibility forecast
for ~8,000 Android phone models.

It is meant to cut the repetitive part of manual QA. Installing, starting, rotating, backgrounding,
opening every screen and tapping through the app all happen automatically, so testers only look at
what the report flags.

---

## How it works

```
 ┌──────────────── QA server (app.py) ────────────────┐        ┌──── tester's PC ────┐
 │ Dashboard  →  upload APK  →  checks the file        │        │ QA Agent            │
 │            →  patches it (apktool, re-sign)         │  HTTP  │  (qa_agent.exe)     │
 │            →  queues a run  ◄────────────────────── │◄──────►│   │  adb            │
 │ Report  ◄── results, screenshots, live screen ◄──── │        │   ▼                 │
 │ Static forecast (static_worker.py + mobile.csv)     │        │ phone / virtual     │
 └─────────────────────────────────────────────────────┘        │ phone               │
                                                                 └─────────────────────┘
```

1. A tester signs in to the dashboard and uploads an `.apk`. The phone it is tested on is either one attached to the
   tester's computer through the QA Agent, or a **virtual phone that runs on the QA server** and is used right in the
   browser (nothing to install, see [Virtual phone in the dashboard](#virtual-phone-in-the-dashboard)).
2. The server checks the upload: app bundles (`.aab`, `.xapk`), split APKs and broken files are refused
   without using a trial. It then makes every screen launchable, re-signs the app and queues the run.
3. The tester's **QA Agent** picks up the run and tests it on every phone attached to that computer, in parallel:
   - install and **cold start** time
   - **rotation** and **background / resume**
   - **automatic exploration**: taps through the app and fills text fields with test values. It never taps
     Delete, Pay, Buy, Log out, Send, Share, trials or prices, closes full-screen ads, and stops at sign-in screens
   - **opens every screen directly**, with memory and CPU measured for each
   - crash, ANR and freeze detection from the phone's crash log, with a screenshot of the screen before the problem
4. While it runs, the dashboard shows results as they arrive and a **live view of the phone screen** (about once a second).
5. Alongside the phone test the server runs the **policy & security check** on the APK as uploaded (see
   [Policy & security check](#policy--security-check)): Google Play's policies and Android security hygiene.
6. Last come the **compatibility forecast** and the **report**, which can be printed or saved as PDF.

> The compatibility forecast is an estimate from phone specifications. Nothing is run on those phones.
> Only the device tests are real.

### How the forecast decides, and how sure it is

Every forecast row starts with how sure it is:

- **Tested**: this model (or a regional variant of it) was tested in this run, so its real result is shown.
- **Certain**: a hard requirement the phone does not meet. Its Android version is below the app's `minSdk`;
  Android 14+ refuses the app because its `targetSdk` is too old (below 23, or below 24 on Android 15); or the
  app's native code does not run on the chip (64-bit-only code on a 32-bit CPU, 32-bit-only code on chips that
  run only 64-bit apps, such as Tensor G2+, Snapdragon 8 Gen 3 and Dimensity 9300, or x86-only code on ARM).
- **From the real test**: scaled from what the QA Agent measured on the tested phone. It reads that phone's
  RAM, CPU clock and cores, screen size and Android version, then scales the memory used (a little more on
  bigger screens), the busiest CPU load and the cold start time to each model's speed. Speed per core
  allows for newer cores doing more per MHz (about 10% a year, from the release year).
- **Estimate**: only the build and the specifications were available (no phone tested, or the value was
  not measurable).

A real phone is preferred as the reference. On an emulator, memory is still measured, but its CPU says
nothing about real phones, so CPU and start-up use the specification rules. Crashes found in the real test
are bugs that most likely happen on every phone. The forecast's scope note says so, rather than repeating
them in every row.

`mobile.csv` lists each phone's **launch** Android version and ends in 2023. Phones updated since then can
behave differently, which the forecast cannot know.

---

## Project layout

| Path | What it is |
|---|---|
| `app.py` | Flask + Socket.IO server: dashboard, sign-in, trial limits, upload checks, APK patching, agent API, reports |
| `server_phones.py` | Virtual phones on the server for the dashboard: start/stop, screen, taps and typing, built-in agent |
| `play_policy.py` | Runs the policy & security check on each upload and turns its findings into results |
| `policy_assistant/` | The policy engine (rulebook, build scanner, checklist, emulator crawl, ad watch, AI review); also a command-line tool, see its README |
| `config.py` | All settings (environment variables / `qa_config.json`) and tool auto-detection |
| `qa_agent.py` | The QA Agent testers run on their own PC (standard library only) |
| `build_agent.bat` | Builds `agent_dist\qa_agent.exe` so testers need no Python |
| `agent_dist/` | The built agent exe the server hands out |
| `static_worker.py` | Compatibility forecast |
| `live_worker.py` | Optional: tests on phones plugged into the **server** (`QA_SERVER_DEVICES=1`) |
| `intent_utils.py` | Helpers for launching screens |
| `mobile.csv` | Phone model specifications used by the forecast |
| `templates/index.html` | Dashboard |
| `templates/report.html` | Test report |
| `web/`, `vercel.json` | The web edition for Vercel: policy check, phone forecast and history in the browser |
| `sample_reports/` | Example reports (images inlined) |
| `old/` | Earlier versions, kept for reference |

---

## Running the server

### Requirements

- **Python 3.10+**
- **Java 11+** (a JDK; Android Studio's bundled `jbr` also works)
- **apktool** jar, put in a `tools/` folder next to `app.py` (or set `QA_APKTOOL_JAR`)
- **An APK signer**: `uber-apk-signer-x.y.z.jar` in `tools/`, or Android SDK build-tools (`apksigner`)

### Install and start

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

At start-up the server prints a tool check (`[ok]` / `[MISSING]`) and the addresses testers should open, e.g.

```
  Dashboard (this machine):  http://127.0.0.1:5000
  Dashboard (for testers):   http://192.168.1.20:5000
```

Testers on the same network open the second address. Make sure the server's firewall allows that port.

### Settings

Set them as environment variables, or put them in a `qa_config.json` next to `app.py`
(e.g. `{"QA_PORT": 8080}`).

| Setting | Default | Meaning |
|---|---|---|
| `QA_BASE` | `C:\qa_ws` (Windows), `~/qa_ws` | Workspace: database, uploads, screenshots, reports |
| `QA_HOST` / `QA_PORT` | `0.0.0.0` / `5000` | Where the server listens |
| `QA_JAVA`, `QA_APKTOOL_JAR`, `QA_SIGNER_JAR` | auto-detected | Tool paths, if auto-detection fails |
| `QA_ADMINS` | — | Extra admin usernames, comma separated |
| `QA_DEFAULT_DAILY_TRIALS` | `2` | Runs per user per day (admins can change it per user) |
| `QA_AGENT_WAIT_SECONDS` | `600` | How long a run waits for the tester's agent before finishing with the forecast only |
| `QA_PIPELINE_TIMEOUT_SECONDS` | `600` | Time limit for patching an APK |
| `QA_SERVER_DEVICES` | `0` | `1` = if the tester has no agent online, use phones plugged into the server instead |
| `HRANGO_LOGIN_URL` | Hrango login API | Where sign-in is checked |
| `QA_VIRTUAL_PHONES` | `1` | How many virtual phones the server may run at once (`0` turns the feature off) |
| `QA_VIRTUAL_IDLE_MINUTES` | `30` | Stop a virtual phone nobody has used or watched for this long |
| `QA_PLAY_POLICY` | `1` | `0` turns the policy & security check of uploads off |
| `QA_POLICY_CONFIG` | — | App config for that check (privacy policy URL, audience, what the app does) |

### Hosting

The server needs a machine that **stays running**. It keeps WebSocket connections and the job queue in
memory, stores files on disk, accepts large uploads and runs Java tools. A PC or server in the office, a VPS,
or a container host with a persistent disk (Render, Railway, Fly.io) all work.
**Serverless platforms such as Vercel do not.** For Vercel there is a smaller edition, described next.

### Web edition on Vercel

`web/` is a separate page that needs no server. It runs the project's own Python in the browser (with
[Pyodide](https://pyodide.org)), so the APK is never uploaded, and it keeps its data in that browser (IndexedDB).

| | QA server (`app.py`) | Web edition (`web/`) |
|---|---|---|
| Google Play policy and security check | Yes | Yes, same engine and rules |
| Compatibility forecast | Yes, scaled from the tested phone | Yes, from specifications only |
| Tests on real and virtual phones, live screen, crash reports | Yes | No |
| Policy checklist and store listing check | Command line | Yes, on the page |
| Comparison with the build checked before | No | Yes |
| Sign-in, daily limits, admin panel | Yes | No. Anyone with the link can use it, and each browser sees only its own checks |

**Deploy:** import the GitHub repository in Vercel and keep the settings it reads from `vercel.json` (root directory:
the repository root). Every push then deploys again. `.vercelignore` keeps everything but the web edition out.

**Try it on this computer** (Node 18+):

```powershell
node web/build.mjs
node web/serve.mjs
```

`web/build.mjs` copies `play_policy.py`, `static_worker.py`, `policy_assistant/` and the needed columns of `mobile.csv`
unchanged, so a rule edited there changes in both editions. A new file imported by the engine must be added to its list.

**The saved data** belongs to one browser on one computer. Clearing site data deletes it, and it is not shared between
people. **Save backup** and **Load backup** move it to another browser. The first check downloads about 16 MB from
`cdn.jsdelivr.net`; the browser caches it.

---

## Virtual phone in the dashboard

Testers who have no phone can use one in the browser. In the dashboard's **Virtual phone** panel click **Start**:

- The server boots a fresh Android phone and shows its screen in the panel. **Click to tap, drag to swipe, hold to
  long-press, scroll with the mouse wheel**. Use the ◁ ○ ▢ buttons for Back, Home and Recent apps, ⟳ to rotate, and
  the text box to type.
- It appears under **Test devices** like any phone. **Uploaded APKs are tested on it automatically**, and the panel
  shows the test as it runs.
- **Every start is a clean phone.** A fresh copy is saved after the very first boot, so later starts take a few
  seconds, and nothing one tester did is kept for the next one.
- **Stop** discards the phone. It also stops by itself after `QA_VIRTUAL_IDLE_MINUTES` without use.
- Each tester gets their own phone, up to `QA_VIRTUAL_PHONES` at a time. Nobody else can see or control it.

**What the server needs:** nothing from Android Studio. The emulator engine and an Android phone image (Google's,
about 2 GB, downloaded once from `dl.google.com`) are used from an existing Android SDK on the server if there is one.
Otherwise an admin clicks **Set up virtual phones on this server** in the panel, which also accepts
[Google's Android SDK License](https://developer.android.com/studio/terms). Each running phone needs about 3 GB of
RAM. The server must have virtualization turned on (BIOS: Intel VT-x / AMD-V; Windows: *Windows Hypervisor
Platform*). The first start takes 2–3 minutes. Files are kept in `virtual_phone/`, which git ignores.

---

## Policy & security check

Every uploaded APK is checked by the policy engine in `policy_assistant/` (it started as the separate "Google Play
policy assistant" and is now part of this tool). The server calls it directly in its build-only mode: no emulator, no
traffic capture and no AI, so it takes a few seconds and needs no extra install. It checks the file exactly as
uploaded, before the server re-signs a copy for the phone test (re-signing changes the 16 KB zip alignment it checks).

How it decides:

1. **Facts from the build.** It reads the manifest, the code (DEX) and the native libraries itself: target API,
   debuggable, permissions, bundled SDKs (ads, payments, analytics), engines, risky APIs, 64-bit and 16 KB alignment,
   backup and network settings, and screens other apps can open.
2. **The rulebook.** `policy_assistant/policies/google_play_rules.json` gives each finding its severity, so the verdict
   is always the same for the same build. **BLOCK** means Google Play is likely to reject the app, **WARN** needs a
   review or a Play Console declaration, **INFO** is advice that never changes the verdict. Rules `SEC-*` are the
   Android security checks (backup, network security config, exported screens, runtime permissions); they are INFO
   because they are good practice, not Google Play policies. `plain_language.json` holds the wording for
   non-developers. Edit those two files to change a rule; no code change is needed.
3. **Coverage.** `policy_map.json` lists every Google Play policy area and what can check it. Areas the build cannot
   show (store listing, Data Safety form, how ads behave on a phone, questions only you can answer) are reported as
   needing your answers, never as passed.

Choosing it per run: under **What to check** in **New test**, tick *Test on a phone*, *Google Play policy*, or both.
With only *Google Play policy* ticked, no phone is needed, nothing is installed, and the result is ready in seconds.
Every run uses one of the day's trials, whatever it checks. A run with neither ticked is refused (no trial used).

What you see:

- The summary at the top of the dashboard has a **Google Play policy** tile (Pass / Warn / Block, with the number
  of blockers, warnings and notes) and a **Security** tile (the `SEC-*` findings). A check that was not asked for
  says *Not run*.
- The **Google Play** tab lists each finding with what to do. Click one for the rule, the evidence and the
  developer's fix. It fills in a few seconds after the upload is unpacked, and comes back when you reload the page.
- The report has a **Policy & security** section: the verdict, then each finding with why it matters, what to do,
  and a "For your developer" part.
- Google Play blockers do not turn a clean device test into FAIL. They are named in the overall verdict.

Google Play needs a privacy policy for almost every app. Put its link in the **Privacy policy URL** box when you
upload; otherwise the check reports **DS-003 Privacy policy URL missing**. The link is remembered for that app (by
package name), so later uploads of the same app can leave the box empty. The report says which link was checked.

To also say who the app is for and what it does (kids, ads, purchases and so on), copy
`policy_assistant/examples/sample_app_config.json`, fill it in and set `QA_POLICY_CONFIG` to its path. That config is
used for every upload; a privacy policy URL given with an upload replaces the one in it.

The engine's other checks run from the command line, for example the checklist, the store listing check, the
emulator crawl with traffic capture, and watch mode for ads (`policy_assistant/README.md` explains each):

```powershell
python policy_assistant\main.py app-release.apk --mode full --config my_app.json --listing my_listing.json
```

---

## For testers: the QA Agent

1. Sign in to the dashboard and click **Download QA Agent**. The zip is already linked to your account.
2. Unzip it and double-click **`qa_agent.exe`**. On Mac/Linux run `sh start_agent.sh`, which needs Python 3.8+.
   If adb is missing, the agent offers to download it.
3. Plug in a phone with **USB debugging** on: Settings › About phone › tap *Build number* 7 times, then
   Settings › Developer options › *USB debugging*. Tap **Allow** on the phone.
4. The dashboard's **Test devices** panel shows the phone as ready. Upload your APK.

Keep the agent window open while testing. The folder contains your personal sign-in token, so don't share it.

### No phone? Use the virtual phone

The easiest way is the [Virtual phone in the dashboard](#virtual-phone-in-the-dashboard), which needs nothing on your
computer. To run a virtual phone on **your own** computer instead, start the agent without a phone and answer **y** to *"Use a virtual phone instead?"*, or run it with `--virtual`.

- The first time, it downloads **Google's Android emulator and an Android 14 phone image** from
  `dl.google.com`. That's about 2 GB, downloaded once into `virtual_phone\` next to the agent.
  It shows the sizes and asks first. Agreeing accepts
  [Google's Android SDK License](https://developer.android.com/studio/terms).
- **Android Studio is not needed.** If Android Studio's emulator is already installed, the agent uses it
  and downloads nothing.
- Needs ~4 GB free memory, ~5 GB free disk and **virtualization turned on**: Intel VT-x / AMD-V in the BIOS,
  plus the *Windows Hypervisor Platform* feature on Windows. The agent says what to switch on if it is missing.
- It runs hidden, on its own port (`emulator-5580`), and stops when the agent stops.

### Agent options

| Option | What it does |
|---|---|
| `--virtual` / `--no-virtual` | Always / never use the virtual phone (the choice is remembered) |
| `--show-phone` | Show the virtual phone's window |
| `--devices SERIAL1,SERIAL2` | Test only these phones (by default all attached phones are tested in parallel) |
| `--keep-app` | Leave the app installed after the run (by default it is removed before and after) |
| `--no-live` | Don't send the live screen to the dashboard |
| `--server URL`, `--login`, `--token` | Connect to a different server or account |
| `--yes` | Answer yes to download prompts (adb, virtual phone) |

### Tips

- **Apps that need sign-in:** tick *"App needs sign-in — give me 60 s on the phone first"* when uploading,
  then sign in on the phone before the automatic tests start.
- **The dashboard** has three columns. On the left, the **New test** form. In the middle, the run: its status,
  the phone test / Google Play / security tiles, a **Summary** chart (passed, warnings and failures of the phone test;
  blockers, warnings and notes of the policy check; hover a bar for the numbers, or *Show as table*), then the tabs
  *Phone test*, *Google Play* and *Log*. On the right, a small **Phone** card with the virtual phone and your
  connected devices.
- **The slider** between the form and the run: drag it to make the form wider or narrower, drag it all the way
  left or double-click it to hide the form (**+ New test** brings it back).
- **The phone card** can be dragged by its title bar anywhere in the window; double-click the title bar to put it
  back. **–** makes it small, **✕** hides it (the **Phone** button brings it back). The page remembers all of this.
- **Test depth:** *Quick* (~2 min) skips exploration. *Standard* (~10 min, up to 150 taps) and *Deep* (up to ~30 min,
  up to 400 taps) tap through the app. Exploration ends sooner when every reachable button has been tried; the
  exploration summary says whether it finished or how many buttons were left untried and why.
- Only single `.apk` files can be tested. Build a universal APK from an app bundle before uploading.

---

## Building the agent exe

After changing `qa_agent.py`, rebuild the exe:

```powershell
build_agent.bat
```

The server only hands out `agent_dist\qa_agent.exe` while it is **newer than `qa_agent.py`**. Otherwise testers
get the Python version and the start-up message says the exe is stale.

---

## Admin

Admins see an **Admin panel** button in the top bar:

- **Users:** today's usage per user, set a user's daily limit, reset today's usage.
- **Run history:** every run with crash, risk and stable counts, its failures, report and JSON download.

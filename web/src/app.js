import * as store from "./store.js";

const $ = (id) => document.getElementById(id);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const link = (url, text) => (/^https:\/\//.test(url || "") ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${text}</a>` : "");
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const when = (iso) => new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });

// ---------------------------------------------------------------- the engine (worker.js)
const waiting = new Map();
let worker, nextId = 1;
function engine(command, args) {
  if (!worker) {
    worker = new Worker("worker.js", { type: "module" });
    worker.onmessage = ({ data }) => {
      if (data.progress) return status(data.progress);
      const w = waiting.get(data.id);
      waiting.delete(data.id);
      data.error ? w.reject(new Error(data.error)) : w.resolve(data.result);
    };
    worker.onerror = () => {
      for (const w of waiting.values()) w.reject(new Error("The checker stopped. Reload the page and try again."));
      waiting.clear(); worker = undefined;
    };
  }
  return new Promise((resolve, reject) => {
    const id = nextId++;
    waiting.set(id, { resolve, reject });
    worker.postMessage({ id, command, args });
  });
}

function status(text, bad = false) {
  $("status").textContent = text;
  $("status").classList.toggle("bad", bad);
}

// ---------------------------------------------------------------- state
let runs = [];            // newest first
let current = null;       // the run on screen
let forecast = null;      // its forecast rows, once loaded
let tab = "findings";
let file = null, busy = false;

const label = (run) => run.settings?.listing?.title || run.package;
const verdictClass = { BLOCK: "bad", WARN: "warn", PASS: "good" };
const verdictText = { BLOCK: "Likely to be rejected", WARN: "Needs a look", PASS: "No problems found in the build" };
const severityName = { BLOCK: "Blocker", WARN: "Warning", REVIEW: "Review", INFO: "Note" };
const severityClass = { BLOCK: "bad", WARN: "warn", REVIEW: "info", INFO: "info" };

// ---------------------------------------------------------------- new check
function choose(f) {
  if (busy) return;
  file = f || null;
  $("fileName").textContent = file ? file.name : "Choose an APK or drop it here";
  $("fileHint").textContent = file ? `${(file.size / 1048576).toFixed(1)} MB` : "It stays on your computer. Nothing is uploaded.";
  $("drop").classList.toggle("has-file", !!file);
  $("go").disabled = !file;
  status("");
}
$("apk").onchange = (e) => { if (e.target.files[0]) choose(e.target.files[0]); };
for (const type of ["dragenter", "dragover"]) $("drop").addEventListener(type, (e) => { e.preventDefault(); $("drop").classList.add("over"); });
for (const type of ["dragleave", "drop"]) $("drop").addEventListener(type, (e) => { e.preventDefault(); $("drop").classList.remove("over"); });
$("drop").addEventListener("drop", (e) => choose(e.dataTransfer.files[0]));

$("newCheck").onsubmit = async (e) => {
  e.preventDefault();
  if (!file || busy) return;
  const apk = file, wantForecast = $("wantForecast").checked, url = $("privacyUrl").value.trim();
  busy = true; $("go").disabled = true;
  try {
    navigator.storage?.persist?.();
    const read = await engine("inspect", { file: apk });
    if (read.problem) throw new Error(read.problem);
    const m = read.facts.manifest;
    const saved = await store.get("apps", m.package);
    const settings = { audience: "general", features: {}, answers: {}, listing: null, privacyUrl: "", ...saved?.settings };
    if (url) settings.privacyUrl = url;
    status("Checking Google Play policies and security…");
    const checked = await engine("evaluate", { facts: read.facts, settings });
    if (checked.problem) throw new Error(checked.problem);
    const run = {
      id: crypto.randomUUID(), created: new Date().toISOString(), file: apk.name, size: apk.size, package: m.package,
      version: m.version_name == null ? "" : String(m.version_name), versionCode: m.version_code,
      facts: read.facts, settings, ...checked, forecast: null,
    };
    await store.put("runs", run);
    await store.put("apps", { package: m.package, settings });
    runs.unshift(run);
    $("privacyUrl").value = "";
    await show(run, "findings");
    if (wantForecast) await addForecast(run, apk);
    status("Done. Saved in this browser.");
  } catch (err) {
    status(err.name === "QuotaExceededError" ? "This browser has no space left for more checks. Delete some from the history." : err.message, true);
  } finally {
    busy = false; $("go").disabled = !file;
  }
};

async function addForecast(run, apk) {
  try {
    const result = await engine("forecast", { file: apk });
    if (!runs.includes(run)) return;                       // deleted meanwhile
    const counts = {};
    for (const r of result.rows) counts[r[1]] = (counts[r[1]] || 0) + 1;
    run.forecast = { total: result.rows.length, counts, scope: result.scope, app: result.app };
    await store.put("forecasts", { id: run.id, rows: result.rows });
    await store.put("runs", run);
    if (current === run) { forecast = result.rows; render(); }
  } catch (err) {
    throw new Error(`The policy check is saved, but the phone forecast failed: ${err.message}`);
  }
}

// ---------------------------------------------------------------- answers change, the verdict follows
let recheckTimer;
function changeSettings(change) {
  const run = current;
  change(run.settings);
  clearTimeout(recheckTimer);
  recheckTimer = setTimeout(() => recheck(run), 250);
}
async function recheck(run) {
  try {
    const checked = await engine("evaluate", { facts: run.facts, settings: run.settings });
    if (checked.problem) throw new Error(checked.problem);
    if (!runs.includes(run)) return;
    Object.assign(run, checked);
    await store.put("runs", run);
    await store.put("apps", { package: run.package, settings: run.settings });
    status("Saved. The result is up to date.");
    renderHistory();
    if (current === run) {
      const { name, value } = document.activeElement;            // keep the keyboard where it was
      render();
      if (name) [...document.getElementsByName(name)].find((el) => el.value === value)?.focus({ preventScroll: true });
    }
  } catch (err) { status(err.message, true); }
}

// ---------------------------------------------------------------- history
function renderHistory() {
  const q = $("historySearch").value.trim().toLowerCase();
  $("historySearch").hidden = runs.length < 6;
  $("clearBtn").hidden = !runs.length;
  const list = runs.filter((r) => `${label(r)} ${r.package} ${r.file}`.toLowerCase().includes(q));
  $("history").innerHTML = list.map((r) => `
    <li class="${r === current ? "on" : ""}">
      <button class="open" data-open="${esc(r.id)}" ${r === current ? 'aria-current="true"' : ""}>
        <span class="dot ${verdictClass[r.report.verdict] || "info"}"></span>
        <span class="grow"><b>${esc(label(r))}</b><small>${esc(r.version && `v${r.version} · `)}${esc(when(r.created))}</small></span>
      </button>
      <button class="x" data-delete="${esc(r.id)}" aria-label="Delete this check of ${esc(label(r))}" title="Delete">×</button>
    </li>`).join("") || `<li class="empty">${runs.length ? "No app matches." : "No checks yet."}</li>`;
}
$("historySearch").oninput = renderHistory;
$("history").onclick = async (e) => {
  const open = e.target.closest("[data-open]"), del = e.target.closest("[data-delete]");
  if (open) return show(runs.find((r) => r.id === open.dataset.open));
  if (!del) return;
  const run = runs.find((r) => r.id === del.dataset.delete);
  if (!confirm(`Delete the check of ${label(run)} from ${when(run.created)}? This cannot be undone.`)) return;
  await store.deleteRun(run.id);
  runs = runs.filter((r) => r !== run);
  if (current === run) show(runs[0] || null); else renderHistory();
};
$("clearBtn").onclick = async () => {
  if (!confirm(`Delete all ${plural(runs.length, "check")} and every saved answer from this browser? This cannot be undone.`)) return;
  await store.clearAll();
  runs = []; show(null);
};

function download(name, text, type) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
$("exportBtn").onclick = async () => download(`qa-backup-${new Date().toISOString().slice(0, 10)}.json`,
  JSON.stringify(await store.exportAll()), "application/json");
$("importBtn").onclick = () => $("importFile").click();
$("importFile").onchange = async (e) => {
  const f = e.target.files[0]; e.target.value = "";
  if (!f) return;
  try {
    const n = await store.importAll(JSON.parse(await f.text()));
    await load();
    status(`Loaded ${plural(n, "check")} from the backup.`);
  } catch (err) { status(err instanceof SyntaxError ? "This file is not a backup made by this page." : err.message, true); }
};

// ---------------------------------------------------------------- compare with the build checked before
const key = (f) => [f.rule_id, f.details?.permission || f.details?.sdk || f.details?.service || f.details?.field || ""].join("|");
function comparison(run) {
  const before = runs.find((r) => r.package === run.package && r.created < run.created);
  if (!before) return null;
  const old = new Set(before.report.findings.map(key)), now = new Set(run.report.findings.map(key));
  return { before, added: run.report.findings.filter((f) => !old.has(key(f))), fixed: before.report.findings.filter((f) => !now.has(key(f))) };
}

// ---------------------------------------------------------------- the run on screen
async function show(run, openTab) {
  current = run; forecast = null;
  if (openTab) tab = openTab;
  renderHistory(); render();
  if (run?.forecast) {
    const saved = await store.get("forecasts", run.id);
    if (current === run && saved) { forecast = saved.rows; if (tab === "phones") render(); }
  }
}

const tabs = { findings: "Findings", checklist: "Checklist", listing: "Store listing", phones: "Phone forecast", app: "App details" };

function render() {
  const run = current;
  if (!run) {
    $("run").innerHTML = `<div class="card welcome"><h1>Check an Android app before you send it to Google Play</h1>
      <p>Choose an APK on the left. You get the Google Play policy problems, the security notes and a forecast for about 8,000 phone models.</p>
      <ul><li>The app is read inside this browser. It is never uploaded.</li>
      <li>Every check is kept in the history, so you can compare a new build with the last one.</li>
      <li>Tests on a real or virtual phone need the full QA server. This page does not do them.</li></ul></div>`;
    return;
  }
  const { report } = run, c = report.counts, cov = report.coverage;
  const open = (cov.counts.needs_answer || 0);
  const security = report.findings.filter((f) => f.rule_id.startsWith("SEC-")).length;
  $("run").innerHTML = `
    <div class="card head ${verdictClass[report.verdict]}">
      <div class="grow">
        <h1>${esc(label(run))}</h1>
        <p class="muted">${esc(run.package)}${run.version ? ` · version ${esc(run.version)}` : ""} · ${(run.size / 1048576).toFixed(1)} MB · checked ${esc(when(run.created))}</p>
        <p class="verdict"><b>${verdictText[report.verdict]}</b> ${plural(c.BLOCK, "blocker")}, ${plural(c.WARN, "warning")}, ${plural(c.INFO + c.REVIEW, "note")} (${security} about security).
        ${open ? `${open} of ${cov.policies} policies still need your answers.` : ""}</p>
      </div>
      <div class="actions"><button class="b" data-do="print">Print or save PDF</button><button class="b" data-do="markdown">Download report</button></div>
    </div>
    <nav class="tabs" role="tablist">${Object.entries(tabs).map(([id, name]) => `<button role="tab" aria-selected="${tab === id}" data-tab="${id}">${name}${
      id === "findings" ? ` <span>${report.findings.length}</span>` : id === "checklist" && open ? ` <span>${open} open</span>` : ""}</button>`).join("")}</nav>
    <div class="card pane" role="tabpanel">${views[tab](run)}</div>`;
  for (const bar of $("run").querySelectorAll("[data-w]")) bar.style.width = `${bar.dataset.w}%`;
  if (tab === "phones") fillPhones();
}

const findingHtml = (f) => `<details class="finding ${severityClass[f.severity]}">
  <summary><span class="tag">${severityName[f.severity] || esc(f.severity)}</span><span class="grow"><b>${esc(f.plain_title || f.title)}</b>
  <small>${esc(f.plain_fix || f.remediation)}</small></span></summary>
  <dl>${f.why ? `<dt>Why it matters</dt><dd>${esc(f.why)}</dd>` : ""}<dt>What was found</dt><dd class="mono">${esc(f.evidence)}</dd>
  <dt>For your developer</dt><dd>${esc(f.title)}. ${esc(f.remediation)}</dd><dt>Rule</dt><dd>${esc(f.rule_id)}${f.policy_ref ? ` · ${esc(f.policy_ref)}` : ""}</dd></dl></details>`;

const yesNo = (name, value, options, title) => `<span class="seg" role="radiogroup" aria-label="${esc(title)}">${options.map(([v, text]) =>
  `<label><input type="radio" name="${esc(name)}" value="${v}" ${v === value ? "checked" : ""}><span>${text}</span></label>`).join("")}</span>`;

const views = {
  findings(run) {
    const cmp = comparison(run);
    const name = (f) => `<li>${esc(f.plain_title || f.title)}</li>`;
    return (cmp ? `<div class="compare"><b>Compared with ${cmp.before.version ? `version ${esc(cmp.before.version)}, ` : "the check "}${esc(when(cmp.before.created))}</b>
        ${!cmp.added.length && !cmp.fixed.length ? "<p>The findings are the same.</p>" : ""}
        ${cmp.fixed.length ? `<p class="good-text">${cmp.fixed.length} gone</p><ul>${cmp.fixed.map(name).join("")}</ul>` : ""}
        ${cmp.added.length ? `<p class="bad-text">${cmp.added.length} new</p><ul>${cmp.added.map(name).join("")}</ul>` : ""}</div>` : "")
      + (run.report.findings.map(findingHtml).join("") || "<p>Nothing was found in this build.</p>")
      + `<p class="muted small">Rulebook ${esc(run.report.rulebook_version)}. This is a check before you submit. Google makes the final decision.</p>`;
  },

  checklist(run) {
    const s = run.settings, groups = new Map();
    for (const q of run.questions) groups.set(q.policy_id, [...(groups.get(q.policy_id) || []), q]);
    const status = Object.fromEntries(run.report.coverage.areas.flatMap((a) => a.policies.map((p) => [p.id, p])));
    const features = Object.entries(run.report.coverage.features).filter(([, f]) => !f.derived);
    return `<p>A build cannot show everything Google checks. Your answers fill the gaps, update the result at once and are used again for the next build of this app.</p>
      <label class="field">Privacy policy URL <input type="url" data-set="privacyUrl" value="${esc(s.privacyUrl)}" placeholder="https://…" maxlength="500"></label>
      <h3>About the app</h3>
      <div class="q"><span class="grow">Who is the app for?</span>${yesNo("audience", s.audience, [["general", "13 and older"], ["mixed", "All ages"], ["kids", "Children"]], "Who is the app for?")}</div>
      ${features.map(([id, f]) => `<div class="q"><span class="grow">${esc(f.label)}${f.source.startsWith("detected") ? `<small>${esc(f.source)}</small>` : ""}</span>${
        yesNo(`f:${id}`, String(s.features[id] ?? ""), [["true", "Yes"], ["false", "No"], ["", "Not set"]], f.label)}</div>`).join("")}
      <h3>Policies</h3>
      ${[...groups].map(([id, qs]) => { const p = status[id]; return `<section class="policy"><h4>${esc(qs[0].policy)} <span class="state ${esc(p?.status)}">${stateName[p?.status] || ""}</span> ${link(p?.url, "Google's policy")}</h4>
        ${qs.map((q) => { const a = s.answers[q.id]; const wrong = a && a !== "na" && a !== (q.ok || "yes");
          return `<div class="q ${wrong ? "wrong" : ""}"><span class="grow">${esc(q.text)}${wrong ? `<small>${esc(q.fix)}</small>` : ""}</span>${
            yesNo(`a:${q.id}`, a || "", [["yes", "Yes"], ["no", "No"], ["na", "N/A"]], q.text)}</div>`; }).join("")}</section>`; }).join("")}`;
  },

  listing(run) {
    const l = run.settings.listing || {};
    const text = (id, name, max, area) => `<label class="field">${name} <small class="count">${(l[id] || "").length} of ${max}</small>
      ${area ? `<textarea data-l="${id}" rows="${area}">${esc(l[id])}</textarea>` : `<input data-l="${id}" value="${esc(l[id])}">`}</label>`;
    const found = run.report.findings.filter((f) => f.source === "listing");
    return `<p>Paste the texts from your Play Store page. They are checked for length, promotional words, keyword stuffing and claims that do not match the app.</p>
      <form id="listingForm">${text("title", "App title", 30)}${text("developer_name", "Developer name", 64)}
      ${text("short_description", "Short description", 80, 2)}${text("full_description", "Full description", 4000, 8)}
      <div class="q"><span class="grow">The store page says it contains ads</span>${yesNo("contains_ads", String(l.contains_ads ?? ""), [["true", "Yes"], ["false", "No"]], "Contains ads")}</div>
      <div class="q"><span class="grow">The store page says it has in-app purchases</span>${yesNo("in_app_purchases", String(l.in_app_purchases ?? ""), [["true", "Yes"], ["false", "No"]], "In-app purchases")}</div>
      <p class="row"><button class="b b-primary">Check the listing</button>${run.settings.listing ? '<button type="button" class="b" data-do="noListing">Remove it</button>' : ""}</p></form>
      ${run.settings.listing ? `<h3>${found.length ? plural(found.length, "problem") : "No problems found in the listing"}</h3>${found.map(findingHtml).join("")}` : ""}`;
  },

  phones(run) {
    const f = run.forecast;
    if (!f) return `<p>${busy ? "The forecast for this app appears here when it is ready." : "This check has no phone forecast. To get one, check the APK again with the forecast ticked."}</p>`;
    const rows = Object.entries(f.counts).sort((a, b) => b[1] - a[1]);
    return `<p>An estimate from phone specifications. Nothing was run on these phones.</p>
      <table class="bars"><thead><tr><th>Expected result</th><th></th><th>Phones</th></tr></thead><tbody>${rows.map(([name, n]) => `<tr><td>${esc(name)}</td>
        <td><span class="bar ${tone(name)}" data-w="${(n * 100 / f.total).toFixed(2)}"></span></td><td>${n.toLocaleString()} (${(n * 100 / f.total).toFixed(1)}%)</td></tr>`).join("")}</tbody></table>
      <div class="row filters"><input type="search" id="phoneSearch" placeholder="Find a phone, for example Galaxy A14" aria-label="Find a phone">
        <select id="phoneStatus" aria-label="Expected result"><option value="">All results</option>${rows.map(([n]) => `<option>${esc(n)}</option>`).join("")}</select>
        <button class="b" data-do="csv">Download CSV</button></div>
      <div id="phoneRows"><p class="muted">Loading…</p></div>
      <details class="scope"><summary>What this forecast is based on</summary><p>${esc(f.scope)}</p></details>`;
  },

  app(run) {
    const f = run.facts, m = f.manifest;
    const list = (items) => (items.length ? `<ul class="cols">${items.map((i) => `<li>${esc(i)}</li>`).join("")}</ul>` : "<p class='muted'>None found.</p>");
    return `<dl class="facts"><dt>File</dt><dd>${esc(run.file)}</dd><dt>Version</dt><dd>${esc(run.version || "not set")} (code ${esc(run.versionCode ?? "not set")})</dd>
      <dt>Android versions</dt><dd>Runs on API ${esc(m.min_sdk ?? "?")} and newer, built for API ${esc(m.target_sdk ?? "?")}</dd>
      <dt>Made with</dt><dd>${esc(f.engines.join(", ") || run.forecast?.app.framework || "Not known")}</dd>
      <dt>Screens</dt><dd>${m.activities.length}</dd><dt>Native code</dt><dd>${esc([...new Set(f.native_alignment.map((a) => a.abi))].join(", ") || "None")}</dd></dl>
      <h3>SDKs in the build</h3>${list(f.sdks.map((s) => `${s.name} (${s.type})`))}
      <h3>Permissions</h3>${list(m.permissions.map((p) => p.replace(/^android\.permission\./, "")))}`;
  },
};
const stateName = { violation: "Violation", warning: "Warning", review: "Review", needs_answer: "Needs your answer", not_run: "Partly checked", ok: "OK", not_applicable: "Does not apply" };
const tone = (s) => (s.includes("STABLE") ? "good" : /CRASH|MISMATCH|BLOCKED|INCOMPATIBLE/.test(s) ? "bad" : "warn");

function phonesShown() {
  const words = $("phoneSearch").value.toLowerCase().split(/\s+/).filter(Boolean), want = $("phoneStatus").value;
  return (forecast || []).filter((r) => (!want || r[1] === want) && words.every((w) => r[0].toLowerCase().includes(w)));
}
function fillPhones() {
  if (!forecast || !$("phoneRows")) return;
  const rows = phonesShown();
  $("phoneRows").innerHTML = rows.length ? `<table class="phones"><thead><tr><th>Phone</th><th>Expected result</th><th>Why</th></tr></thead><tbody>${
    rows.slice(0, 100).map((r) => `<tr><td>${esc(r[0])}</td><td><span class="${tone(r[1])}-text">${esc(r[1])}</span></td><td>${esc(r[2])}<small>${
      r[3] === "certain" ? "Certain" : "Estimate"}</small></td></tr>`).join("")}</tbody></table>
    ${rows.length > 100 ? `<p class="muted small">Showing 100 of ${rows.length.toLocaleString()}. Search to narrow it down, or download the CSV.</p>` : ""}` : "<p>No phone matches.</p>";
}

// ---------------------------------------------------------------- events inside the run
$("run").addEventListener("click", async (e) => {
  const t = e.target.closest("[data-tab]")?.dataset.tab, action = e.target.closest("[data-do]")?.dataset.do, run = current;
  if (t) { tab = t; render(); $("run").querySelector(`[data-tab="${t}"]`).focus(); }
  if (action === "print") { tab = "findings"; render(); for (const d of $("run").querySelectorAll("details")) d.open = true; print(); }
  if (action === "markdown") {
    try { download(`${run.package}-${run.version || "build"}-report.md`, await engine("markdown", { report: run.report }), "text/markdown"); status("Report downloaded."); }
    catch (err) { status(err.message, true); }
  }
  if (action === "noListing") changeSettings((s) => { s.listing = null; });
  if (action === "csv" && forecast) {
    // A leading =, +, - or @ would run as a formula in a spreadsheet.
    const cell = (v) => `"${String(v).replace(/^[=+\-@]/, "'$&").replaceAll('"', '""')}"`;
    download(`${run.package}-phones.csv`, "\uFEFF" + [["Phone", "Expected result", "Why", "How sure", "Android API"], ...phonesShown()]
      .map((r) => r.map(cell).join(",")).join("\r\n"), "text/csv");
  }
});
$("run").addEventListener("input", (e) => {
  if (e.target.id === "phoneSearch") fillPhones();
  if (e.target.dataset.l) { const c = e.target.closest("label").querySelector(".count"); c.textContent = c.textContent.replace(/^\d+/, e.target.value.length); }
});
$("run").addEventListener("change", (e) => {
  const { name, value, dataset } = e.target;
  if (e.target.id === "phoneStatus") return fillPhones();
  if (dataset.set) return changeSettings((s) => { s[dataset.set] = value.trim(); });
  if (name === "audience") return changeSettings((s) => { s.audience = value; });
  if (name?.startsWith("f:")) return changeSettings((s) => { if (value) s.features[name.slice(2)] = value === "true"; else delete s.features[name.slice(2)]; });
  if (name?.startsWith("a:")) changeSettings((s) => { s.answers[name.slice(2)] = value; });
});
$("run").addEventListener("submit", (e) => {
  e.preventDefault();
  const listing = {};
  for (const el of e.target.querySelectorAll("[data-l]")) listing[el.dataset.l] = el.value.trim();
  for (const id of ["contains_ads", "in_app_purchases"]) {
    const on = e.target.querySelector(`[name="${id}"]:checked`);
    if (on) listing[id] = on.value === "true";
  }
  status("Checking the listing…");
  changeSettings((s) => { s.listing = listing; });
});

// ---------------------------------------------------------------- start
async function load() {
  runs = (await store.all("runs")).sort((a, b) => b.created.localeCompare(a.created));
  await show(runs[0] || null);
}
load().catch(() => { render(); status("This browser does not allow saved data here (private window?), so checks cannot be kept.", true); });

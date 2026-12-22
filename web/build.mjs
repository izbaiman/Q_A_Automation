// Builds the web edition into web/dist. Node only, no packages to install.
// The Python engine is copied from the project as it is, so a rule changed there changes here too.
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const web = dirname(fileURLToPath(import.meta.url));
const root = dirname(web);
const dist = join(web, "dist");

const ENGINE = [
  "play_policy.py",
  "static_worker.py",
  "policy_assistant/__init__.py",
  "policy_assistant/auditor/__init__.py",
  "policy_assistant/auditor/ai_review.py",
  "policy_assistant/auditor/coverage.py",
  "policy_assistant/auditor/policy_engine.py",
  "policy_assistant/scanner/__init__.py",
  "policy_assistant/scanner/common.py",
  "policy_assistant/scanner/listing_audit.py",
  "policy_assistant/scanner/proxy_addon.py",
  "policy_assistant/scanner/runtime_crawler.py",
  "policy_assistant/scanner/static_audit.py",
  "policy_assistant/policies/google_play_rules.json",
  "policy_assistant/policies/plain_language.json",
  "policy_assistant/policies/policy_map.json",
];
// The columns static_worker.py reads; the other 35 would only make the download bigger.
const COLUMNS = ["Brand", "Model", "Released", "Operating System", "CPU Clock", "CPU", "RAM Capacity (converted)",
  "Resolution", "Display Refresh Rate", "GPU Clock:", "Nominal Battery Capacity"];

function parseCsv(text) {
  const rows = [];
  let row = [], field = "", quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c !== '"') field += c;
      else if (text[i + 1] === '"') { field += '"'; i++; }
      else quoted = false;
    } else if (c === '"') quoted = true;
    else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\n") { row.push(field); rows.push(row); row = []; field = ""; }
    else if (c !== "\r") field += c;
  }
  if (field || row.length) { row.push(field); rows.push(row); }
  return rows;
}

rmSync(dist, { recursive: true, force: true });
mkdirSync(dist, { recursive: true });
for (const f of ["index.html", "styles.css", "app.js", "store.js", "worker.js"]) cpSync(join(web, "src", f), join(dist, f));

const files = {};
for (const f of ENGINE) files[f] = readFileSync(join(root, f), "utf8");
for (const f of ["config.py", "browser_engine.py"]) files[f] = readFileSync(join(web, "src", "python", f), "utf8");
writeFileSync(join(dist, "engine.json"), JSON.stringify({ files }));

const [head, ...rows] = parseCsv(readFileSync(join(root, "mobile.csv"), "utf8").replace(/^\uFEFF/, ""));
const picked = COLUMNS.map((c) => {
  const i = head.indexOf(c);
  if (i < 0) throw new Error(`mobile.csv has no column "${c}"`);
  return i;
});
const cell = (v = "") => (/[",\n]/.test(v) ? `"${v.replaceAll('"', '""')}"` : v);
writeFileSync(join(dist, "phones.csv"),
  [COLUMNS, ...rows.filter((r) => r.length > 1).map((r) => picked.map((i) => r[i]))].map((r) => r.map(cell).join(",")).join("\n"));
console.log(`web/dist ready: ${ENGINE.length} engine files, ${rows.length} phone models`);

// Everything the web edition remembers, kept in this browser (IndexedDB). Nothing is sent to a server.
//   runs       one entry per checked APK: facts, report, summary of the forecast
//   forecasts  the ~8,000 forecast rows of a run (kept apart so the history list stays fast)
//   apps       per package name: privacy policy URL, audience, checklist answers, store listing
const STORES = { runs: "id", forecasts: "id", apps: "package" };
let opening;

function open() {
  return opening ??= new Promise((resolve, reject) => {
    const req = indexedDB.open("qa-suite", 1);
    req.onupgradeneeded = () => {
      for (const [name, keyPath] of Object.entries(STORES)) req.result.createObjectStore(name, { keyPath });
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => { opening = undefined; reject(req.error); };
  });
}

async function tx(stores, mode, work) {
  const db = await open();
  return new Promise((resolve, reject) => {
    const t = db.transaction(stores, mode);
    let result;
    const req = work(t);
    if (req) req.onsuccess = () => { result = req.result; };
    t.oncomplete = () => resolve(result);
    t.onerror = t.onabort = () => reject(t.error);
  });
}

export const put = (store, value) => tx([store], "readwrite", (t) => t.objectStore(store).put(value));
export const get = (store, key) => tx([store], "readonly", (t) => t.objectStore(store).get(key));
export const all = (store) => tx([store], "readonly", (t) => t.objectStore(store).getAll());

export const deleteRun = (id) => tx(["runs", "forecasts"], "readwrite", (t) => {
  t.objectStore("runs").delete(id);
  t.objectStore("forecasts").delete(id);
});

export const clearAll = () => tx(Object.keys(STORES), "readwrite", (t) => {
  for (const name of Object.keys(STORES)) t.objectStore(name).clear();
});

export async function exportAll() {
  const out = { format: "qa-suite-backup", version: 1, saved: new Date().toISOString() };
  for (const name of Object.keys(STORES)) out[name] = await all(name);
  return out;
}

export async function importAll(data) {
  const ok = data?.format === "qa-suite-backup" && data.version === 1 && Object.entries(STORES).every(([name, key]) =>
    Array.isArray(data[name]) && data[name].every((x) => x && typeof x[key] === "string"))
    && data.runs.every((r) => r.report?.counts && Array.isArray(r.report.findings) && r.report.coverage?.areas && r.facts?.manifest);
  if (!ok) throw new Error("This file is not a backup made by this page.");
  await tx(Object.keys(STORES), "readwrite", (t) => {
    for (const name of Object.keys(STORES)) for (const item of data[name]) t.objectStore(name).put(item);
  });
  return data.runs.length;
}

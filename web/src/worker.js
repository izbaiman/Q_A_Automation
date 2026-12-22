// Runs Python (the project's own engine) off the page's main thread. The APK is read in place, never uploaded.
const PYODIDE = "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/";
const say = (text) => postMessage({ progress: text });
let ready, engine, pandas;

async function start() {
  say("Loading the checker (first time only, about 6 MB)…");
  const { loadPyodide } = await import(PYODIDE + "pyodide.mjs");
  const [py, bundle] = await Promise.all([loadPyodide({ indexURL: PYODIDE }), get("engine.json").then((r) => r.json())]);
  for (const [path, text] of Object.entries(bundle.files)) {
    const full = "/engine/" + path;
    py.FS.mkdirTree(full.slice(0, full.lastIndexOf("/")));
    py.FS.writeFile(full, text);
  }
  py.FS.mkdirTree("/apk");
  py.runPython("import sys; sys.path.insert(0, '/engine')");
  engine = py.pyimport("browser_engine");
  return py;
}

async function get(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`Could not load ${url} (${r.status})`);
  return r;
}

let mounted = false;
function mount(py, file) {
  if (mounted) py.FS.unmount("/apk");
  py.FS.mount(py.FS.filesystems.WORKERFS, { blobs: [{ name: "app.apk", data: file }] }, "/apk");
  mounted = true;
}

const commands = {
  async inspect(py, { file }) {
    say("Reading the APK…");
    mount(py, file);
    return JSON.parse(engine.inspect(file.name));
  },
  async evaluate(py, { facts, settings }) {
    return JSON.parse(engine.evaluate(JSON.stringify(facts), JSON.stringify(settings)));
  },
  async forecast(py, { file }) {
    say("Loading the phone list (first time only, about 10 MB)…");
    pandas ??= Promise.all([py.loadPackage(["pandas"], { messageCallback() {} }), get("phones.csv").then((r) => r.text())
      .then((t) => py.FS.writeFile("/engine/mobile.csv", t))]).catch((e) => { pandas = undefined; throw e; });
    await pandas;
    say("Forecasting about 8,000 phone models…");
    mount(py, file);
    return JSON.parse(engine.forecast());
  },
  async markdown(py, { report }) { return engine.markdown(JSON.stringify(report)); },
};

// One command at a time: Python and the mounted APK are shared.
let queue = Promise.resolve();
onmessage = ({ data: { id, command, args } }) => {
  queue = queue.then(async () => {
    try {
      ready ??= start().catch((e) => { ready = undefined; throw e; });
      postMessage({ id, result: await commands[command](await ready, args) });
    } catch (e) {
      console.error(e);
      const last = String(e.message || e).trim().split("\n").pop();
      postMessage({ id, error: last });
    }
  });
};

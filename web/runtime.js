// Runs this project's own Python in the browser with Pyodide, so the demo can never drift from the code.
// Nothing typed on the page is sent anywhere.
const BASE = 'https://cdn.jsdelivr.net/npm/pyodide@314.0.8/';

export async function start(onInitial) {
  const status = document.querySelector('.status');
  const bundle = await (await fetch('bundle.json')).json();
  onInitial(bundle.initial);
  status.textContent = 'Loading Python. The first visit takes a few seconds.';
  try {
    const { loadPyodide } = await import(BASE + 'pyodide.mjs');
    const py = await loadPyodide({ indexURL: BASE });
    for (const [path, source] of Object.entries(bundle.files)) {
      const full = '/app/' + path;
      py.FS.mkdirTree(full.slice(0, full.lastIndexOf('/')));
      py.FS.writeFile(full, source);
    }
    py.runPython("import sys; sys.path.insert(0, '/app')");
    const api = py.pyimport('web_api');
    status.textContent = "Running this project's Python in your browser. Nothing you type leaves this page.";
    status.classList.add('ready');
    return (action, data = {}) => JSON.parse(api.handle(action, JSON.stringify(data)));
  } catch (err) {
    console.error(err);
    status.textContent = "Python couldn't load, so you're seeing a saved example. Check your connection and reload.";
    status.classList.add('fail');
    return null;
  }
}

export const $ = (s) => document.querySelector(s);
export function el(tag, props = {}, ...kids) {
  const { class: cls, ...rest } = props;
  const n = Object.assign(document.createElement(tag), rest);
  if (cls) n.className = cls;
  n.append(...kids.filter((k) => k != null));
  return n;
}
export function ticks(node, value, { max = 100, hotFrom = 60, count = 50 } = {}) {
  node.replaceChildren(...Array.from({ length: count }, (_, i) => {
    const at = ((i + 1) / count) * max;
    return el('i', { class: at <= value + 1e-9 ? (value >= hotFrom ? 'hot' : 'on') : '' });
  }));
}
export function debounce(fn, ms = 180) { let t; return () => { clearTimeout(t); t = setTimeout(fn, ms); }; }

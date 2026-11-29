#!/usr/bin/env node
// Screenshots and the animated GIF for the README, taken with headless Chrome over the DevTools protocol.
//
//   .venv/bin/python run.py --demo --no-browser --port 8790      (in another terminal)
//   node scripts/screenshots.mjs shots                 all screenshots into docs/screenshots
//   node scripts/screenshots.mjs shots orbit-dark      only the named ones
//   node scripts/screenshots.mjs gif                   docs/screenshots/animations.gif
//   options: --out DIR   --base URL
//
// Needs Node 22+ (built-in WebSocket) and Google Chrome (or set CHROME to its path). The GIF step runs
// scripts/make_gif.py with the project's .venv Python (needs Pillow). Shots and scenes are in screenshots.json.
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CONFIG = JSON.parse(readFileSync(join(ROOT, "scripts", "screenshots.json"), "utf8"));
const sleep = ms => new Promise(r => setTimeout(r, ms));

const argv = process.argv.slice(2);
const opt = name => { const i = argv.indexOf(name); return i >= 0 ? argv.splice(i, 2)[1] : null; };
const out = resolve(opt("--out") || join(ROOT, "docs", "screenshots"));
const base = (opt("--base") || CONFIG.base).replace(/\/$/, "");
const [mode, ...names] = argv;
if (!["shots", "gif"].includes(mode)) {
  console.error("usage: node scripts/screenshots.mjs shots [name ...] | gif  [--out DIR] [--base URL]");
  process.exit(2);
}

const unknown = mode === "shots" ? names.filter(n => !CONFIG.shots.some(s => s.name === n)) : [];
if (unknown.length) {
  console.error(`unknown shot ${unknown.join(", ")}; shots are: ${CONFIG.shots.map(s => s.name).join(", ")}`);
  process.exit(2);
}

function chromePath() {
  if (process.env.CHROME) return process.env.CHROME;
  const candidates = {
    darwin: ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium"],
    win32: [join(process.env.PROGRAMFILES || "C:\\Program Files", "Google\\Chrome\\Application\\chrome.exe"),
            join(process.env["PROGRAMFILES(X86)"] || "C:\\Program Files (x86)", "Google\\Chrome\\Application\\chrome.exe"),
            join(process.env.LOCALAPPDATA || "", "Google\\Chrome\\Application\\chrome.exe")],
    linux: ["/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"],
  }[process.platform] || [];
  const found = candidates.find(existsSync);
  if (!found) throw new Error("Google Chrome not found; set CHROME to its path");
  return found;
}

async function get(path) {
  const r = await fetch(base + path);
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
  return r.json();
}

// ---------- preflight ----------
let config;
try {
  config = await get("/api/config");
} catch (e) {
  console.error(`No VisualNetwork server at ${base}. Start one with: .venv/bin/python run.py --demo --no-browser --port 8790`);
  process.exit(1);
}
// These images are published; never capture a real network by accident.
if (!config.demo) {
  console.error(`${base} is showing live data. Restart it with --demo; the README must not show a real network.`);
  process.exit(1);
}

// ---------- Chrome ----------
const profile = mkdtempSync(join(tmpdir(), "vn-shots-"));
const chrome = spawn(chromePath(), ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${profile}`,
  "--no-first-run", "--hide-scrollbars", "--force-color-profile=srgb", "about:blank"], { stdio: "ignore" });
for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => { chrome.kill(); try { rmSync(profile, { recursive: true, force: true }); } catch {} process.exit(130); });
}
let port;
for (let i = 0; i < 100 && !port; i++) {
  await sleep(100);
  try { port = readFileSync(join(profile, "DevToolsActivePort"), "utf8").split("\n")[0]; } catch {}
}
let page;
for (let i = 0; i < 50 && !page; i++) {
  try { page = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find(t => t.type === "page"); } catch {}
  if (!page) await sleep(100);
}
const ws = new WebSocket(page.webSocketDebuggerUrl);
await new Promise(r => ws.addEventListener("open", r));
let seq = 0;
const pending = new Map();
const listeners = [];
ws.addEventListener("message", ev => {
  const m = JSON.parse(ev.data);
  if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); return; }
  listeners.forEach(fn => fn(m));
});
const send = (method, params = {}) => new Promise(r => { const i = ++seq; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });

async function runSteps(label, steps) {
  for (const step of steps || []) {
    if (step.js) {
      const r = await send("Runtime.evaluate", { expression: step.js, awaitPromise: true });
      const ex = r.result?.exceptionDetails;
      if (ex) console.error(`${label}: step failed: ${ex.exception?.description || ex.text}`);
    }
    await sleep(step.wait || 1000);
  }
}
async function open(item, width, height, scale) {
  await send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: scale, mobile: false });
  await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: item.scheme || "dark" }] });
  await send("Page.navigate", { url: base + item.path });
  await sleep(item.wait || 5000);
}

try {
  await send("Page.enable");
  mkdirSync(out, { recursive: true });

  if (mode === "shots") {
    const shots = CONFIG.shots.filter(s => !names.length || names.includes(s.name));
    if (shots.some(s => s.history)) {
      // Console's chart and Pulse's timeline look empty until the demo has a few minutes of history.
      for (;;) {
        const h = await get("/api/history?since=0");
        const span = h.series.length ? h.series.at(-1).t - h.series[0].t : 0;
        if (span >= 300) break;
        console.log(`waiting for demo history: ${Math.round(span)} of 300 s`);
        await sleep(15000);
      }
    }
    const ai = shots.some(s => s.model) ? await get("/api/ai/status") : null;
    for (const s of shots) {
      if (s.model && !ai?.active) { console.log(`skipped ${s.name}: no local model server (${ai?.error || "none"})`); continue; }
      await open(s, 1440, 900, 2);
      await runSteps(s.name, s.steps);
      const shot = await send("Page.captureScreenshot", { format: "webp", quality: 88 });
      writeFileSync(join(out, s.name + ".webp"), Buffer.from(shot.result.data, "base64"));
      console.log("saved", join(out, s.name + ".webp"));
    }
  } else {
    // The screencast sends a JPEG whenever the page repaints; frames outside a scene (page loads) are dropped.
    const g = CONFIG.gif;
    const frames = mkdtempSync(join(tmpdir(), "vn-gif-"));
    const index = [];
    let scene = null;
    listeners.push(m => {
      if (m.method !== "Page.screencastFrame") return;
      ws.send(JSON.stringify({ id: ++seq, method: "Page.screencastFrameAck", params: { sessionId: m.params.sessionId } }));
      if (!scene) return;
      const file = `f${String(index.length).padStart(5, "0")}.jpg`;
      writeFileSync(join(frames, file), Buffer.from(m.params.data, "base64"));
      index.push({ file, t: Date.now() / 1000, scene });
    });
    await send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await send("Page.startScreencast", { format: "jpeg", quality: 92, maxWidth: 1280, maxHeight: 800, everyNthFrame: 1 });
    for (const sc of g.scenes) {
      scene = null;
      await open(sc, 1280, 800, 1);
      scene = sc.name;
      await runSteps(sc.name, sc.steps);
      scene = null;
      console.log("recorded", sc.name);
    }
    await send("Page.stopScreencast");
    writeFileSync(join(frames, "frames.json"), JSON.stringify(index));
    const py = [join(ROOT, ".venv", "bin", "python"), join(ROOT, ".venv", "Scripts", "python.exe")].find(existsSync) || "python3";
    const target = join(out, g.name + ".gif");
    const r = spawnSync(py, [join(ROOT, "scripts", "make_gif.py"), frames, target, String(g.fps), String(g.width)], { stdio: "inherit" });
    rmSync(frames, { recursive: true, force: true });
    if (r.status !== 0) throw new Error("make_gif.py failed");
  }
} finally {
  ws.close();
  chrome.kill();
  await sleep(300);
  rmSync(profile, { recursive: true, force: true });
}

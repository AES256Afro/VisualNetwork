// Orbit: radial, learning-first view. Rings from the centre: this computer, its apps, the LAN, the internet.
const $ = id => document.getElementById(id), E = VN.esc;
const R = { app: 140, lan: 270, net: 400 };
const NS = "http://www.w3.org/2000/svg";
// Leave a gap at 12 o'clock on every ring for the ring's title.
const GAP = .5;
const slot = (i, n) => -Math.PI / 2 + GAP / 2 + (2 * Math.PI - GAP) * (i + .5) / n;
const polar = (r, a) => [Math.cos(a) * r, Math.sin(a) * r];
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));

let model = null, hoverId = null, focus = null, lessonIdx = 0;
let view = { k: 1, x: 0, y: 0 }, animId = 0;
let tour = null;   // { i, steps }
let spot = null;   // { label, ids: fn(model) -> Set }
let quiz = null;   // { q, picked }
let libState = { tab: "concepts", search: "", seenOnly: false };

const store = {
  get(k, d) { try { const v = JSON.parse(localStorage.getItem(k)); return v ?? d; } catch { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* private mode: score just isn't kept */ } },
};

const hist = VN.history(() => { if (VN.snap && (!focus || focus.t === "home")) show(focus); });

// ---------- layout ----------
function piholeDevice(s) {
  const host = (s.config.pihole_url || "").replace(/^https?:\/\//, "").split(/[:/]/)[0];
  return s.devices.find(d => host && (d.ip === host || d.rdns === host)) ||
    s.devices.find(d => d.rdns === "pi.hole" || (d.names || []).some(n => /pi-?hole/i.test(n)));
}

function layout(s) {
  const nodes = [], edges = [];
  const apps = VN.processes(s).filter(p => p.connections.some(c => c.scope !== "loopback") || p.listening.some(l => l.exposed && l.proto === "tcp"))
    .sort((a, b) => b.connections.length - a.connections.length).slice(0, 36);
  apps.forEach((p, i) => {
    nodes.push({ id: "p:" + p.name, ring: "app", a: slot(i, apps.length), r: 4 + Math.min(7, Math.sqrt(p.connections.length) * 1.6),
      label: p.name, ref: p, t: "process", exposed: p.listening.some(l => l.exposed && l.proto === "tcp") });
  });
  // Group LAN devices by kind so similar devices sit together on the ring.
  const devs = s.devices.filter(d => !d.is_self).sort((a, b) => (a.is_gateway ? -1 : b.is_gateway ? 1 : 0) || a.kind.localeCompare(b.kind));
  devs.forEach((d, i) => {
    const sev = d.findings?.some(f => f.severity === "high") ? "high" : d.findings?.some(f => f.severity === "medium") ? "medium" : null;
    nodes.push({ id: "d:" + d.ip, ring: "lan", a: slot(i, devs.length), r: d.is_gateway ? 13 : 9 + (d.pihole_queries ? Math.min(5, Math.log10(d.pihole_queries)) : 0),
      label: d.display_name, ref: d, t: "device", sev, icon: d.kind, offline: d.online === false, fresh: !!d.is_new });
  });
  const orgs = {};
  s.remotes.filter(r => r.scope !== "private" && r.scope !== "link-local").forEach(r => (orgs[VN.orgOf(r)] ??= []).push(r));
  const orgList = Object.entries(orgs).sort((a, b) => b[1].length - a[1].length).slice(0, 40);
  orgList.forEach(([org, rs], i) => {
    nodes.push({ id: "o:" + org, ring: "net", a: slot(i, orgList.length), r: 5 + Math.min(10, Math.sqrt(rs.reduce((t, r) => t + r.count, 0)) * 2),
      label: org, ref: { org, rs }, t: "org" });
  });
  const byId = Object.fromEntries(nodes.map(n => [n.id, n]));
  const seen = new Set();
  s.connections.forEach(c => {
    if (c.scope === "loopback") return;
    const from = byId["p:" + c.process];
    const to = c.scope === "private" || c.scope === "link-local" ? byId["d:" + c.rip] : byId["o:" + VN.orgOf(s.remotes.find(r => r.ip === c.rip) || c)];
    if (!from || !to || seen.has(from.id + to.id)) return;
    seen.add(from.id + to.id);
    edges.push({ a: from, b: to, kind: to.ring });
  });
  nodes.forEach(n => [n.x, n.y] = polar(R[n.ring], n.a));
  return { nodes, edges, byId, ringEls: {} };
}

function el(tag, attrs, parent) { const e = document.createElementNS(NS, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); parent?.appendChild(e); return e; }

function draw(s) {
  model = layout(s);
  const svg = $("orbit");
  svg.innerHTML = "";
  const vp = el("g", { id: "vp" }, svg);
  applyView();
  Object.entries(R).forEach(([k, r]) => {
    model.ringEls[k] = el("circle", { class: "ring", r, "stroke-dasharray": k === "net" ? "2 5" : "none" }, vp);
  });
  [["apps on this computer", R.app], ["your network", R.lan], ["the internet", R.net]].forEach(([t, r]) => {
    el("text", { class: "ringlabel", x: 0, y: -r + 4, "text-anchor": "middle" }, vp).textContent = t;
  });
  const eg = el("g", {}, vp);
  model.edges.forEach(e => {
    // Curve through a point pulled toward the centre so lines read as passing through this computer.
    const mx = (e.a.x + e.b.x) / 2 * .55, my = (e.a.y + e.b.y) / 2 * .55;
    e.el = el("path", { class: "edge", d: `M${e.a.x},${e.a.y} Q${mx},${my} ${e.b.x},${e.b.y}`, stroke: e.kind === "lan" ? "var(--lan)" : "var(--net)" }, eg);
  });

  const c = el("g", { class: "node", transform: "translate(0,0)" }, vp);
  el("title", {}, c).textContent = `${s.host.hostname}: this computer`;
  el("circle", { class: "b", r: 46, fill: "var(--vn-panel)", stroke: "var(--self)", "stroke-width": 2 }, c);
  c.insertAdjacentHTML("beforeend", `<g transform="translate(-14,-24)" color="var(--self)">${VN.icon("this", 28)}</g>`);
  el("text", { y: 18, "text-anchor": "middle", style: "font: 600 12px var(--serif)" }, c).textContent = s.host.hostname.slice(0, 18);
  el("text", { y: 32, "text-anchor": "middle", style: "font-size:10px; fill: var(--vn-muted)" }, c).textContent = s.host.primary?.ip || "";
  c.addEventListener("click", () => show({ t: "home" }));
  model.centerEl = c;

  // Keep the pulse phase continuous across the 4 s redraw instead of restarting it.
  const phase = `-${(performance.now() % 2000) / 1000}s`;
  const ng = el("g", {}, vp);
  model.nodes.forEach(n => {
    const col = { app: "var(--app)", lan: "var(--lan)", net: "var(--net)" }[n.ring];
    const gg = el("g", { class: "node" + (n.offline ? " offline" : ""), transform: `translate(${n.x},${n.y})` }, ng);
    const status = n.offline ? `offline, last seen ${VN.ago(n.ref.last_seen)}` : n.fresh ? "new device" : "";
    el("title", {}, gg).textContent = n.label + (n.ref?.ip ? ` (${n.ref.ip})` : "") + (status ? `: ${status}` : "");
    if (n.sev && !n.offline) el("circle", { r: n.r + 5, fill: n.sev === "high" ? "var(--vn-high)" : "var(--vn-medium)", opacity: .25 }, gg);
    if (n.fresh) el("circle", { class: "newring", r: n.r + 5, style: `animation-delay:${phase}` }, gg);
    el("circle", { class: "b", r: n.r, fill: n.ring === "lan" ? "var(--vn-panel)" : col, stroke: n.fresh ? "var(--new)" : col, "fill-opacity": n.ring === "lan" ? 1 : .85 }, gg);
    if (n.exposed) el("circle", { r: n.r + 3.5, fill: "none", stroke: "var(--vn-medium)", "stroke-dasharray": "2 2" }, gg);
    if (n.icon && n.r >= 9) gg.insertAdjacentHTML("beforeend", `<g transform="translate(${-n.r * .6},${-n.r * .6}) scale(${n.r * 1.2 / 24})" color="${n.fresh ? "var(--new)" : "var(--lan)"}"><path d="${VN.ICON_PATHS[n.icon] || VN.ICON_PATHS.unknown}" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></g>`);
    // Labels sit outside the ring and rotate with the angle; flip on the left half so text stays upright.
    const deg = n.a * 180 / Math.PI, left = Math.cos(n.a) < 0, off = n.r + 6;
    const lab = n.label.length > 22 ? n.label.slice(0, 21) + "…" : n.label;
    el("text", { transform: `rotate(${left ? deg + 180 : deg})`, x: (left ? -1 : 1) * off, y: 3.5, "text-anchor": left ? "end" : "start" }, gg).textContent = lab;
    n.el = gg;
    gg.addEventListener("mouseenter", () => { hoverId = n.id; paint(); });
    gg.addEventListener("mouseleave", () => { hoverId = null; paint(); });
    gg.addEventListener("click", () => show({ t: n.t, id: n.id }));
  });
  if (hoverId && !model.byId[hoverId]) hoverId = null;
  paint();
}

// ---------- highlight: hover beats spotlight beats tour ----------
function activeHL() {
  if (spot) return spot.hl(model);
  if (tour) return tour.steps[tour.i].hl(model);
  return null;
}

function paint() {
  if (!model) return;
  const hov = hoverId && model.byId[hoverId];
  let set = null, edgeOn = () => false, h = null;
  if (hov) {
    set = new Set([hov.id]);
    edgeOn = e => e.a === hov || e.b === hov;
    model.edges.forEach(e => { if (edgeOn(e)) { set.add(e.a.id); set.add(e.b.id); } });
  } else if ((h = activeHL())) {
    set = h.ids;
    edgeOn = e => h.edges ? (set.has(e.a.id) || set.has(e.b.id)) : (set.has(e.a.id) && set.has(e.b.id));
  }
  const selId = focus && focus.id;
  model.nodes.forEach(n => {
    n.el.classList.toggle("dim", !!set && !set.has(n.id));
    n.el.classList.toggle("hl", !hov && !!set && set.has(n.id));
    n.el.classList.toggle("sel", n.id === selId);
  });
  model.centerEl.classList.toggle("dim", !!set && !set.has("self") && !hov);
  model.centerEl.classList.toggle("hl", !hov && !!set && set.has("self"));
  model.edges.forEach(e => { const on = !!set && edgeOn(e); e.el.classList.toggle("on", on); e.el.classList.toggle("dim", !!set && !on); });
  Object.entries(model.ringEls).forEach(([k, r]) => r.classList.toggle("hl", !hov && !!h?.rings?.includes(k)));
}

function setSpot(label, hl) {
  spot = { label, hl };
  $("spot").hidden = false;
  $("spotLabel").textContent = label;
  paint();
}
function clearSpot() { spot = null; $("spot").hidden = true; paint(); }

// ---------- zoom and pan ----------
const svg = $("orbit");
function applyView() { $("vp")?.setAttribute("transform", `translate(${view.x.toFixed(2)},${view.y.toFixed(2)}) scale(${view.k.toFixed(4)})`); }
function toSvg(cx, cy) { const p = svg.createSVGPoint(); p.x = cx; p.y = cy; return p.matrixTransform(svg.getScreenCTM().inverse()); }
function zoomAt(px, py, k2) {
  k2 = clamp(k2, .6, 5);
  view.x = px - (px - view.x) * k2 / view.k; view.y = py - (py - view.y) * k2 / view.k; view.k = k2;
  applyView();
}
function animateTo(target, ms = 550) {
  const id = ++animId;
  const from = { ...view }, t0 = performance.now();
  let started = false;
  // Background tabs may never deliver animation frames; jump to the target if none arrives.
  setTimeout(() => { if (!started && id === animId) { view = { ...target }; applyView(); } }, 150);
  const step = now => {
    started = true;
    if (id !== animId) return;
    const t = Math.min(1, (now - t0) / ms), e = 1 - (1 - t) ** 3;
    view = { k: from.k + (target.k - from.k) * e, x: from.x + (target.x - from.x) * e, y: from.y + (target.y - from.y) * e };
    applyView();
    if (t < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}
function focusOn(id, k = 1.9) {
  const n = id === "self" ? { x: 0, y: 0 } : model?.byId[id];
  if (n) animateTo({ k, x: -n.x * k, y: -n.y * k });
}
const resetView = () => animateTo({ k: 1, x: 0, y: 0 });

svg.addEventListener("wheel", e => {
  // In the stacked phone/narrow layout the page itself scrolls, so only pinch (ctrl+wheel) zooms there.
  if (innerWidth <= 1000 && !e.ctrlKey && !e.metaKey) return;
  e.preventDefault(); animId++;
  const p = toSvg(e.clientX, e.clientY);
  zoomAt(p.x, p.y, view.k * Math.exp(-e.deltaY * (e.ctrlKey ? .01 : .0015)));
}, { passive: false });
let drag = null;
svg.addEventListener("pointerdown", e => { if (e.button === 0) drag = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y, moved: false, id: e.pointerId }; });
svg.addEventListener("pointermove", e => {
  if (!drag) return;
  const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
  if (!drag.moved && Math.hypot(dx, dy) < 4) return;
  // Capture only once it is a real drag: capturing on pointerdown would retarget plain clicks away from the nodes.
  if (!drag.moved) { drag.moved = true; svg.setPointerCapture(drag.id); svg.classList.add("panning"); animId++; }
  const upp = svg.viewBox.baseVal.width / svg.getBoundingClientRect().width;
  view.x = drag.vx + dx * upp; view.y = drag.vy + dy * upp;
  applyView();
});
const endDrag = () => { drag = null; svg.classList.remove("panning"); };
svg.addEventListener("pointerup", endDrag);
svg.addEventListener("pointercancel", endDrag);
svg.addEventListener("dblclick", e => { e.preventDefault(); resetView(); });
$("zIn").onclick = () => { animId++; zoomAt(0, 0, view.k * 1.35); };
$("zOut").onclick = () => { animId++; zoomAt(0, 0, view.k / 1.35); };
$("zReset").onclick = resetView;
$("spotX").onclick = clearSpot;

// ---------- tour ----------
const ids = (m, pred) => new Set(m.nodes.filter(pred).map(n => n.id));
const gloss = k => `<p class="gl">${E(VN.learn.glossary[k] || "")}</p>`;
const plural = (n, a, b = a + "s") => `${n} ${n === 1 ? a : b}`;

function tourSteps(s) {
  const host = s.host, prim = host.primary || {};
  const apps = model.nodes.filter(n => n.ring === "app").map(n => n.ref);
  const busiest = apps.slice().sort((a, b) => b.connections.length - a.connections.length)[0];
  const listenPorts = new Set(s.listening.map(l => l.proto + l.port));
  const exposed = s.listening.filter(l => l.exposed && l.proto === "tcp");
  const exposedProcs = [...new Set(exposed.map(l => l.process))];
  const ex = exposed.slice().sort((a, b) => b.info.risk - a.info.risk)[0];
  const others = s.devices.filter(d => !d.is_self);
  const kinds = {};
  others.forEach(d => kinds[d.kind_label] = (kinds[d.kind_label] || 0) + 1);
  const kindTxt = Object.entries(kinds).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([k, n]) => `${E(k.toLowerCase())} (${n})`).join(", ");
  const randomN = others.filter(d => d.mac_random).length, newN = others.filter(d => d.is_new).length, offN = others.filter(d => d.online === false).length;
  const gw = s.devices.find(d => d.is_gateway);
  const orgNodes = model.nodes.filter(n => n.ring === "net").sort((a, b) => b.ref.rs.length - a.ref.rs.length);
  const pub = s.remotes.filter(r => r.scope === "public").length;
  const named = orgNodes.filter(n => n.label !== "Unknown");
  const pi = piholeDevice(s), st = VN.stats(s);
  const topF = s.findings.find(f => f.severity === "high" || f.severity === "medium");

  return [
    { title: "This computer", focus: "self", hl: () => ({ ids: new Set(["self"]) }),
      text: `<p>This is <b>${E(host.hostname)}</b>, running ${E(host.os_pretty || host.os)}, at ${E(prim.ip || "no LAN address")}${prim.cidr ? ` on the network ${E(prim.cidr)}` : ""}.</p>
        <p>The map is drawn from its point of view. The closer a ring is to the centre, the closer that thing is to this machine.</p>` },
    { title: "Its apps", rings: ["app"], hl: m => ({ ids: ids(m, n => n.ring === "app"), rings: ["app"], edges: true }),
      text: apps.length ? `<p>${plural(apps.length, "app")} on this computer ${apps.length === 1 ? "is" : "are"} using the network right now. The busiest is <b>${E(busiest.name)}</b> with ${plural(busiest.connections.length, "connection")} to ${plural(busiest.remotes.length, "host")}.</p>
        <p>Each purple dot is a program. The lines leaving it show who it talks to: teal lines go to devices in your home, orange lines go out to the internet.</p>`
        : `<p>No apps with network activity are visible.${s.visibility.complete ? "" : " System processes are hidden; run the app with sudo to include them."}</p>` },
    { title: "Listening ports", rings: ["app"], hl: m => ({ ids: ids(m, n => n.ring === "app" && n.exposed), rings: ["app"] }),
      text: `<p>${plural(listenPorts.size, "port")} on this computer ${listenPorts.size === 1 ? "is" : "are"} open for incoming connections.
        ${exposed.length ? `${plural(exposedProcs.length, "program")} accept${exposedProcs.length === 1 ? "s" : ""} connections from other devices, for example <b>${E(ex.process)}</b> on port ${ex.port} (${E(ex.info.name)}). Dashed amber rings mark these apps.` : "All of them only accept connections from this computer itself, which is the safe default."}</p>${gloss("LISTEN")}` },
    { title: "Your network", rings: ["lan"], hl: m => ({ ids: ids(m, n => n.ring === "lan"), rings: ["lan"] }),
      text: `<p>${plural(others.length, "other device")} share${others.length === 1 ? "s" : ""} ${E(prim.cidr || "your network")}${kindTxt ? `: ${kindTxt}` : ""}.
        ${randomN ? `${plural(randomN, "device uses a private MAC address", "devices use private MAC addresses")}, so the maker cannot be looked up.` : ""}
        ${newN ? `${plural(newN, "device")} joined recently and pulse${newN === 1 ? "s" : ""} in orange.` : ""}
        ${offN ? `${plural(offN, "device was", "devices were")} seen before but ${offN === 1 ? "is" : "are"} offline now (dashed and faded).` : ""}</p>${gloss("ARP")}` },
    { title: "The router", focus: gw ? "d:" + gw.ip : null, hl: m => ({ ids: gw ? new Set(["d:" + gw.ip]) : new Set() }),
      text: gw ? `<p>Your router is <b>${E(gw.display_name)}</b> at ${E(gw.ip)}${gw.vendor && gw.vendor !== gw.display_name ? `, made by ${E(gw.vendor)}` : ""}. Every connection that leaves your network passes through it.
        ${gw.findings?.some(f => f.severity !== "info") ? `It has ${plural(gw.findings.filter(f => f.severity !== "info").length, "finding")}; click it to read them.` : gw.scanned ? "Its port scan found nothing alarming." : "Scan its ports to see what it exposes."}</p>${gloss("GATEWAY")}`
        : `<p>No router was found yet. Press Discover to sweep the network.</p>${gloss("GATEWAY")}` },
    { title: "The internet", rings: ["net"], hl: m => ({ ids: ids(m, n => n.ring === "net"), rings: ["net"], edges: true }),
      text: orgNodes.length ? `<p>Apps here are talking to ${plural(pub, "internet host")} run by ${plural(orgNodes.length, "organisation")}${named.length ? `, mostly ${named.slice(0, 3).map(n => `<b>${E(n.label)}</b>`).join(", ")}` : ""}.</p>
        <p>The names come from reverse DNS and known address ranges, so treat them as a good guess rather than proof. Click one to see which servers and apps are involved.</p>`
        : `<p>No connections to the internet are visible right now.</p>` },
    { title: "DNS and Pi-hole", focus: pi ? "d:" + pi.ip : null, hl: m => ({ ids: pi ? new Set(["d:" + pi.ip]) : new Set() }),
      text: s.pihole ? `<p>Pi-hole answered ${s.pihole.summary.total.toLocaleString()} lookups today and blocked ${s.pihole.summary.percent_blocked}% of them.
        ${s.pihole.clients[0] ? `The busiest device is <b>${E(s.byIp[s.pihole.clients[0].ip]?.display_name || s.pihole.clients[0].name || s.pihole.clients[0].ip)}</b>.` : ""}
        ${pi ? `It runs on ${E(pi.display_name)} (${E(pi.ip)}).` : ""}</p>${gloss("PIHOLE")}`
        : `<p>No Pi-hole is connected. Before any app connects anywhere, it asks a DNS server to turn a name like example.com into an address. A Pi-hole answers those questions for the whole network, so it sees, and can block, every lookup.</p><p class="gl">Use the Pi-hole button to connect one.</p>` },
    { title: "What to look at first", hl: m => ({ ids: ids(m, n => (n.sev && !n.offline) || (n.exposed && n.ref.listening?.some(l => l.exposed && l.info.risk >= 2))) }),
      text: st.high + st.medium ? `<p>${st.high} high and ${st.medium} medium finding${st.high + st.medium === 1 ? "" : "s"}. ${topF ? `The first one: <b>${E(topF.title)}</b>. ${E(topF.detail)}` : ""}</p><p class="gl">Red and amber halos mark the devices involved. Click one to read its findings.</p>`
        : `<p>No high or medium findings. Run a port scan to check your devices; this map updates as results come in.</p>` },
  ];
}

function startTour() {
  if (!VN.snap || !model) return;
  clearSpot();
  tour = { i: 0, steps: tourSteps(VN.snap) };
  $("stage").classList.add("touring");
  renderTour();
}
function endTour() {
  tour = null;
  $("tour").hidden = true;
  $("stage").classList.remove("touring");
  resetView();
  paint();
}
function renderTour() {
  const st = tour.steps[tour.i], n = tour.steps.length;
  const card = $("tour");
  card.hidden = false;
  card.innerHTML = `<div class="tstep">Step ${tour.i + 1} of ${n}<span class="dots">${tour.steps.map((_, j) => `<i class="${j === tour.i ? "on" : ""}"></i>`).join("")}</span></div>
    <h3>${E(st.title)}</h3><div class="ttext">${st.text}</div>
    <div class="tnav"><button class="pill end" id="tEnd">End tour</button>${tour.i ? `<button class="pill" id="tBack">Back</button>` : ""}<button class="pill primary" id="tNext">${tour.i === n - 1 ? "Finish" : "Next"}</button></div>`;
  $("tEnd").onclick = endTour;
  $("tBack")?.addEventListener("click", () => { tour.i--; renderTour(); });
  $("tNext").onclick = () => { if (tour.i === n - 1) endTour(); else { tour.i++; renderTour(); } };
  if (st.focus) focusOn(st.focus); else resetView();
  paint();
  if (innerWidth <= 1000) card.scrollIntoView({ block: "nearest", behavior: "smooth" });
}

// ---------- what changed (from the event history) ----------
function changes() {
  const now = Date.now() / 1000, cut = now - 600;
  const ev = hist.events.filter(e => e.t >= cut);
  const out = [];
  ev.filter(e => /^device_|^discovery$|^scan$/.test(e.type)).forEach(e => out.push({ t: e.t, html: E(e.text) + "." }));
  ev.filter(e => e.type === "listen_open").forEach(e => {
    const name = VN.learn.ports[e.port]?.name;
    out.push({ t: e.t, html: `<b>${E(e.process)}</b> started listening on port ${e.port}${name ? ` (${E(name)})` : ""}, ${e.exposed ? "reachable from your network" : "this computer only"}.` });
  });
  ev.filter(e => e.type === "listen_close").forEach(e => out.push({ t: e.t, html: `<b>${E(e.process)}</b> stopped listening on port ${e.port}.` }));
  const bursts = {};
  ev.filter(e => e.type === "conn_open").forEach(e => {
    const b = bursts[e.process] ??= { n: 0, hosts: new Set(), orgs: {}, t: 0 };
    b.n++; b.hosts.add(e.host || e.ip); b.t = Math.max(b.t, e.t);
    const o = VN.orgOf({ ip: e.ip, host: e.host, scope: e.scope });
    if (o !== "Unknown") b.orgs[o] = (b.orgs[o] || 0) + 1;
  });
  Object.entries(bursts).filter(([, b]) => b.n >= 5).sort((a, b) => b[1].n - a[1].n).slice(0, 4).forEach(([p, b]) => {
    const orgs = Object.entries(b.orgs).sort((x, y) => y[1] - x[1]).slice(0, 3).map(x => E(x[0]));
    out.push({ t: b.t, html: `<b>${E(p)}</b> opened ${b.n} new connections to ${plural(b.hosts.size, "host")}${orgs.length ? ` (${orgs.join(", ")})` : ""}.` });
  });
  const ser = hist.series.filter(x => x.t >= cut);
  if (ser.length > 3) {
    const peak = ser.reduce((m, x) => x.recv_bps > m.recv_bps ? x : m, ser[0]);
    const avg = ser.reduce((t, x) => t + x.recv_bps, 0) / ser.length;
    out.push({ t: peak.t, html: `Downloads peaked at ${VN.fmtRate(peak.recv_bps)}; the average over the last ${Math.max(1, Math.round((now - ser[0].t) / 60))} min was ${VN.fmtRate(avg)}.` });
  }
  return out.sort((a, b) => b.t - a.t).slice(0, 10);
}

// ---------- side column ----------
function lessons(s) {
  const L = VN.learn, out = [];
  const exp = s.listening.find(l => l.exposed && l.proto === "tcp");
  if (exp) out.push(["Listening on every interface", `${exp.process} listens on ${exp.ip}:${exp.port}. ${L.glossary.LISTEN}`]);
  if (s.devices.some(d => d.mac_random)) out.push(["Why some devices have no vendor", L.glossary.RANDOM_MAC]);
  if (s.devices.some(d => (d.services || []).length)) out.push(["How devices introduce themselves", L.glossary.mDNS]);
  const risky = s.devices.flatMap(d => (d.open_ports || []).filter(p => p.info.risk >= 2).map(p => [d, p]))[0];
  if (risky) out.push([`Port ${risky[1].port} on ${risky[0].display_name}`, `${risky[1].info.about} ${risky[1].info.risk_note}`]);
  out.push(["The router", L.glossary.GATEWAY], ["ARP: your neighbour list", L.glossary.ARP], ["Pi-hole and DNS", L.glossary.PIHOLE], ["Connections that linger", L.glossary.TIME_WAIT]);
  return out;
}

function devRow(d) {
  const st = d.online === false ? `offline, last seen ${VN.ago(d.last_seen)}` : `joined ${VN.ago(d.first_seen)}`;
  return `<div class="devrow"><span class="ic ${d.online === false ? "off" : "new"}">${VN.icon(d.kind, 20)}</span>
    <div class="who" data-show="${E(d.ip)}"><b>${E(d.display_name)}</b><span>${E(d.ip)} · ${E(st)}</span></div>
    ${d.is_new ? `<button data-act="ack" data-ip="${E(d.ip)}">Mark as known</button>` : ""}</div>`;
}

function home(s) {
  const st = VN.stats(s), ls = lessons(s), l = ls[lessonIdx % ls.length];
  const q = (s.pihole?.queries || []).slice(0, 14);
  const ch = changes();
  const fresh = s.devices.filter(d => d.is_new), gone = s.devices.filter(d => d.online === false && !d.is_self);
  return `<h2>Field notes</h2><div class="notes">${VN.narrate(s).map(x => `<p>${x}</p>`).join("")}</div>
    <h2>What changed <small>last 10 minutes</small></h2>
    <div class="changes">${ch.length ? ch.map(c => `<p>${c.html}<time>${VN.ago(c.t)}</time></p>`).join("") : `<p class="vn-muted">Quiet: nothing new in the last 10 minutes.</p>`}</div>
    ${fresh.length || gone.length ? `<h2>New and offline devices</h2>${fresh.concat(gone).map(devRow).join("")}
      ${fresh.length > 1 ? `<p style="margin-top:10px"><button class="smallbtn" id="ackAll">Mark all ${fresh.length} new devices as known</button></p>` : ""}` : ""}
    <div class="lesson"><b>${E(l[0])}</b>${E(l[1])}<div class="row"><button class="linkbtn" id="nextLesson">Next lesson →</button><button class="linkbtn" id="openLib">Lesson library and quiz</button></div></div>
    <h2>Health</h2><div class="sevrow"><span class="h"><b>${st.high}</b>high</span><span class="m"><b>${st.medium}</b>medium</span><span><b>${st.low}</b>low</span><span><b>${st.exposed}</b>exposed ports</span></div>
    ${VN.findingList(s.findings.filter(f => f.severity === "high" || f.severity === "medium").slice(0, 5))}
    <h2>DNS, live</h2>${q.length ? `<div class="ticker">${q.map(x => `<div><span class="who">${E(s.byIp[x.client]?.display_name || x.client)}</span><span class="${x.blocked ? "blk" : ""}">${E(x.domain)}</span></div>`).join("")}</div>` : `<p class="vn-muted">No Pi-hole connected. <a href="#" id="piLink">Connect one</a> to watch every device's DNS lookups.</p>`}
    ${!s.visibility.complete ? `<p class="vn-muted" style="margin-top:16px">${s.visibility.hidden_processes} system processes are hidden from this view. Run with sudo to include them.</p>` : ""}`;
}

// ---------- lesson library ----------
const CONCEPT_TITLES = { LISTEN: "Listening", ESTABLISHED: "Established connection", TIME_WAIT: "TIME_WAIT", CLOSE_WAIT: "CLOSE_WAIT", SYN_SENT: "SYN_SENT",
  ARP: "ARP: the neighbour list", MAC: "MAC address", RANDOM_MAC: "Private MAC address", mDNS: "mDNS and Bonjour", SSDP: "SSDP and UPnP", GATEWAY: "The router (gateway)", PIHOLE: "Pi-hole" };
// Which nodes on the map illustrate each concept.
const CONCEPT_SPOT = {
  LISTEN: m => ids(m, n => n.ring === "app" && n.ref.listening.length),
  ESTABLISHED: m => ids(m, n => n.ring === "app" && n.ref.connections.some(c => c.status === "ESTABLISHED")),
  ARP: m => ids(m, n => n.ring === "lan"),
  MAC: m => ids(m, n => n.ring === "lan" && n.ref.vendor),
  RANDOM_MAC: m => ids(m, n => n.ring === "lan" && n.ref.mac_random),
  mDNS: m => ids(m, n => n.ring === "lan" && (n.ref.services || []).length),
  SSDP: m => ids(m, n => n.ring === "lan" && n.ref.upnp),
  GATEWAY: m => ids(m, n => n.ring === "lan" && n.ref.is_gateway),
  PIHOLE: m => { const p = piholeDevice(VN.snap); return new Set(p ? ["d:" + p.ip] : []); },
};

function seenPorts(s) {
  const seen = new Map();
  const add = (port, where, id) => { const e = seen.get(port) || { where: [], ids: new Set() }; if (!e.where.includes(where)) e.where.push(where); if (id) e.ids.add(id); seen.set(port, e); };
  s.listening.forEach(l => add(l.port, `${l.process} listens on it here`, "p:" + l.process));
  s.devices.forEach(d => (d.open_ports || []).forEach(p => add(p.port, `open on ${d.display_name}`, "d:" + d.ip)));
  s.connections.forEach(c => { if (c.scope !== "loopback" && c.rport < 49152) add(c.rport, `${c.process} connects out to it`, "p:" + c.process); });
  return seen;
}

function library(s) {
  const tab = libState.tab;
  const tabs = [["concepts", "Concepts"], ["ports", "Ports"], ["quiz", "Quiz"]].map(([k, n]) => `<button data-tab="${k}" class="${tab === k ? "on" : ""}">${n}</button>`).join("");
  let body = "";
  if (tab === "concepts") {
    body = `<div class="cardlist">${Object.entries(VN.learn.glossary).map(([k, v]) => {
      const n = CONCEPT_SPOT[k] && model ? CONCEPT_SPOT[k](model).size : 0;
      return `<div class="lcard"><h4>${E(CONCEPT_TITLES[k] || k)}</h4><p>${E(v)}</p>${n ? `<button class="linkbtn" data-concept="${k}">Show ${n} on the map</button>` : ""}</div>`;
    }).join("")}</div>`;
  } else if (tab === "ports") {
    body = `<div class="lfilter"><input type="search" id="portSearch" placeholder="Search port, name or text" value="${E(libState.search)}">
      <label><input type="checkbox" id="seenOnly" ${libState.seenOnly ? "checked" : ""}> seen on your network</label></div><div class="cardlist" id="portList">${portCards(s)}</div>`;
  } else body = quizHtml(s);
  return `<button class="back" id="back">← Field notes</button><h2>Lesson library</h2><div class="tabs">${tabs}</div>${body}`;
}

function portCards(s) {
  const seen = seenPorts(s), q = libState.search.trim().toLowerCase();
  const list = Object.entries(VN.learn.ports).map(([p, v]) => ({ port: +p, ...v, seen: seen.get(+p) }))
    .filter(p => (!libState.seenOnly || p.seen) && (!q || `${p.port} ${p.name} ${p.about} ${p.risk_note}`.toLowerCase().includes(q)))
    .sort((a, b) => (!!b.seen - !!a.seen) || b.risk - a.risk || a.port - b.port);
  if (!list.length) return `<p class="vn-muted">No ports match.</p>`;
  return list.map(p => `<div class="lcard">${VN.portChip({ port: p.port, info: p })}<p>${E(p.about)}</p>${p.risk_note ? `<p class="risk">${E(p.risk_note)}</p>` : ""}
    ${p.seen ? `<p class="seen">Seen here: ${E(p.seen.where.slice(0, 3).join("; "))}${p.seen.where.length > 3 ? ` and ${p.seen.where.length - 3} more` : ""}</p>${p.seen.ids.size ? `<button class="linkbtn" data-port="${p.port}">Show on the map</button>` : ""}` : ""}</div>`).join("");
}

// ---------- quiz ----------
const shuffle = a => { for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
const pick = a => a[Math.floor(Math.random() * a.length)];

function makeQuestion(s) {
  const P = Object.entries(VN.learn.ports).map(([p, v]) => ({ port: +p, ...v }));
  const nameCount = {};
  P.forEach(p => nameCount[p.name] = (nameCount[p.name] || 0) + 1);
  const seen = seenPorts(s);
  const seenP = P.filter(p => seen.has(p.port));
  // Prefer ports this network actually uses, so the answers mean something here.
  const pool = seenP.length >= 3 && Math.random() < .75 ? seenP : P;
  const ans = pick(pool);
  const byPort = Math.random() < .6 || nameCount[ans.name] > 1;
  const others = shuffle(P.filter(p => p.name !== ans.name));
  const distract = [], names = new Set([ans.name]);
  for (const o of others) { if (!names.has(o.name)) { names.add(o.name); distract.push(o); } if (distract.length === 3) break; }
  const opts = shuffle([ans, ...distract]);
  return byPort
    ? { text: `Which service usually runs on port ${ans.port}?`, opts: opts.map(o => o.name), right: opts.indexOf(ans), ans }
    : { text: `Which port does ${ans.name} usually use?`, opts: opts.map(o => String(o.port)), right: opts.indexOf(ans), ans };
}

function quizHtml(s) {
  quiz ??= { q: makeQuestion(s), picked: null };
  const sc = store.get("vn-orbit-quiz", { right: 0, total: 0, streak: 0, best: 0 });
  const { q, picked } = quiz;
  const seen = seenPorts(s).get(q.ans.port);
  const verdict = picked === null ? "" : `<div class="verdict">${picked === q.right ? `<b class="ok">Right.</b>` : `<b class="no">Not quite.</b>`}
    Port ${q.ans.port} is <b>${E(q.ans.name)}</b>. ${E(q.ans.about)} ${q.ans.risk_note ? `<br><span style="color:var(--vn-high)">${E(q.ans.risk_note)}</span>` : ""}
    ${seen ? `<br><span class="vn-muted">On your network: ${E(seen.where.slice(0, 2).join("; "))}.</span>` : ""}</div>`;
  return `<div class="quiz">
    <div class="score"><span><b>${sc.right}/${sc.total}</b>correct</span><span><b>${sc.streak}</b>streak</span><span><b>${sc.best}</b>best streak</span></div>
    <div class="q">${E(q.text)}</div>
    <div class="opts">${q.opts.map((o, i) => `<button data-opt="${i}" ${picked !== null ? "disabled" : ""} class="${picked === null ? "" : i === q.right ? "right" : i === picked ? "wrong" : ""}">${E(o)}</button>`).join("")}</div>
    ${verdict}
    <p style="display:flex;gap:16px;margin-top:12px">${picked !== null ? `<button class="pill primary" id="qNext">Next question</button>` : `<button class="linkbtn" id="qSkip">Skip</button>`}<button class="linkbtn" id="qReset">Reset score</button></p></div>`;
}

function answer(i) {
  if (quiz.picked !== null) return;
  quiz.picked = i;
  const sc = store.get("vn-orbit-quiz", { right: 0, total: 0, streak: 0, best: 0 });
  sc.total++;
  if (i === quiz.q.right) { sc.right++; sc.streak++; sc.best = Math.max(sc.best, sc.streak); } else sc.streak = 0;
  store.set("vn-orbit-quiz", sc);
  show(focus);
}

// ---------- side rendering ----------
function show(ref) {
  focus = ref;
  const s = VN.snap, side = $("side"), keep = side.scrollTop;
  let html;
  if (!ref || ref.t === "home") html = home(s);
  else if (ref.t === "library") html = library(s);
  else if (ref.t === "pihole") html = `<button class="back" id="back">← Field notes</button>` + VN.piholeDetail(s);
  else {
    const n = model.byId[ref.id];
    if (!n) { focus = null; return show(null); }
    const back = `<button class="back" id="back">← Field notes</button>`;
    if (ref.t === "device") html = back + VN.deviceDetail(s.byIp[n.ref.ip], s);
    else if (ref.t === "process") html = back + VN.processDetail(n.ref, s);
    else html = back + `<div class="vn-detail"><div class="vn-detail-head">${VN.icon("globe", 28)}<div><h2>${E(n.label)}</h2><p>${plural(n.ref.rs.length, "server")}</p></div></div>
      ${n.ref.rs.map(r => `<section><div class="vn-kv"><span>${E(VN.remoteLabel(r))}</span><b>${r.ports.join(", ")}</b></div><p class="vn-muted">${E(r.ip)} · ${r.processes.map(E).join(", ")}</p></section>`).join("")}</div>`;
  }
  side.innerHTML = html;
  side.scrollTop = keep;
  VN.bindActions(side);
  wireSide(side);
  paint();
  if (ref && ref.t !== "home" && innerWidth <= 1000 && !ref.seen) { ref.seen = true; side.scrollIntoView({ behavior: "smooth" }); }
}

function wireSide(side) {
  $("back")?.addEventListener("click", () => show(null));
  $("nextLesson")?.addEventListener("click", () => { lessonIdx++; show(null); });
  $("openLib")?.addEventListener("click", () => show({ t: "library" }));
  $("piLink")?.addEventListener("click", e => { e.preventDefault(); VN.piholeDialog(); });
  $("ackAll")?.addEventListener("click", e => { e.target.disabled = true; VN.ack(); });
  side.querySelectorAll("[data-show]").forEach(x => x.onclick = () => { show({ t: "device", id: "d:" + x.dataset.show }); focusOn("d:" + x.dataset.show, 1.6); });
  side.querySelectorAll("[data-tab]").forEach(b => b.onclick = () => { libState.tab = b.dataset.tab; side.scrollTop = 0; show({ t: "library" }); });
  side.querySelectorAll("[data-concept]").forEach(b => b.onclick = () => { const k = b.dataset.concept; setSpot(CONCEPT_TITLES[k] || k, m => ({ ids: CONCEPT_SPOT[k](m) })); });
  side.querySelectorAll("[data-port]").forEach(b => b.onclick = () => {
    const port = +b.dataset.port;
    setSpot(`Port ${port} (${VN.learn.ports[port]?.name || "unknown"})`, m => ({ ids: new Set([...(seenPorts(VN.snap).get(port)?.ids || [])].filter(id => m.byId[id])), edges: true }));
  });
  side.querySelectorAll("[data-opt]").forEach(b => b.onclick = () => answer(+b.dataset.opt));
  $("qNext")?.addEventListener("click", () => { quiz = null; show(focus); });
  $("qSkip")?.addEventListener("click", () => { quiz = null; show(focus); });
  $("qReset")?.addEventListener("click", () => { store.set("vn-orbit-quiz", { right: 0, total: 0, streak: 0, best: 0 }); show(focus); });
  const ps = $("portSearch");
  if (ps) {
    // Re-render only the list so the search box keeps focus while typing.
    ps.oninput = () => { libState.search = ps.value; $("portList").innerHTML = portCards(VN.snap); wireSide($("portList")); };
    $("seenOnly").onchange = e => { libState.seenOnly = e.target.checked; $("portList").innerHTML = portCards(VN.snap); wireSide($("portList")); };
  }
}

// ---------- header ----------
$("views").innerHTML = VN.viewLinks("orbit.html");
$("bTour").onclick = () => tour ? endTour() : startTour();
$("bLib").onclick = () => show({ t: "library" });
$("bDisc").onclick = () => VN.discover();
$("bScan").onclick = () => VN.scan();
$("bPi").onclick = () => show({ t: "pihole" });
const theme = store.get("vn-orbit-theme", null);
if (theme) document.documentElement.dataset.theme = theme;
$("bTheme").onclick = () => {
  const r = document.documentElement;
  const dark = r.dataset.theme ? r.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  r.dataset.theme = dark ? "light" : "dark";
  store.set("vn-orbit-theme", r.dataset.theme);
};
addEventListener("keydown", e => {
  if (e.target.closest?.("input, textarea, select")) return;
  if (e.key === "Escape") { if (tour) endTour(); else if (spot) clearSpot(); }
  if (tour && e.key === "ArrowRight") $("tNext")?.click();
  if (tour && e.key === "ArrowLeft") $("tBack")?.click();
});

VN.start(s => {
  draw(s);
  $("meta").textContent = `${s.host.hostname} · ${s.host.primary?.cidr || "no LAN"} · ${s.devices.length} devices · ${s.remotes.length} remote hosts${s.config.demo ? " · demo data" : ""}`;
  $("job").textContent = VN.jobText(s);
  // The library and quiz keep their own state; redrawing them every poll would wipe a half-read card or answer.
  if (!focus || !["library", "pihole"].includes(focus.t)) show(focus);
});

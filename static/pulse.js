// Pulse: live timeline of throughput, connection lifetimes per app, port/device/scan events and DNS.
"use strict";
(() => {
  const $ = id => document.getElementById(id), E = VN.esc;
  const tok = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
  const C = {
    panel: tok("--vn-panel"), fg: tok("--vn-fg"), muted: tok("--vn-muted"), line: tok("--vn-line"), grid: tok("--grid"),
    recv: tok("--recv"), sent: tok("--sent"), conn: tok("--conn"), lan: tok("--lan"), pub: tok("--pub"), vpn: tok("--vpn"),
    dns: tok("--dns"), high: tok("--vn-high"), medium: tok("--vn-medium"), accent: tok("--vn-accent"),
  };
  const MONO = 'ui-monospace, "SF Mono", Menlo, Consolas, monospace';
  const SANS = 'system-ui, -apple-system, "Segoe UI", sans-serif';
  const now = () => Date.now() / 1000;
  const pad = n => String(n).padStart(2, "0");
  const clock = (t, secs = true) => { const d = new Date(t * 1000); return pad(d.getHours()) + ":" + pad(d.getMinutes()) + (secs ? ":" + pad(d.getSeconds()) : ""); };
  const dur = s => { s = Math.max(0, Math.round(s)); if (s < 60) return s + "s"; if (s < 3600) return Math.floor(s / 60) + "m " + pad(s % 60) + "s"; return Math.floor(s / 3600) + "h " + pad(Math.floor(s % 3600 / 60)) + "m"; };
  const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
  const rgba = (hex, a) => { let h = hex.replace("#", ""); if (h.length === 3) h = [...h].map(c => c + c).join(""); const n = parseInt(h, 16); return `rgba(${n >> 16 & 255},${n >> 8 & 255},${n & 255},${a})`; };
  const niceCeil = v => { const p = 10 ** Math.floor(Math.log10(v)); const m = v / p; return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p; };
  const lowerBound = (arr, t) => { let lo = 0, hi = arr.length; while (lo < hi) { const m = (lo + hi) >> 1; if (arr[m].t < t) lo = m + 1; else hi = m; } return lo; };

  const CAT = { conn_open: "conn", conn_close: "conn", listen_open: "port", listen_close: "port", device_new: "device", device_online: "device",
    device_offline: "device", device_moved: "device", scan: "scan", discovery: "scan", dns: "dns" };
  const TAG = { conn_open: "open", conn_close: "close", listen_open: "listen", listen_close: "stopped", device_new: "new", device_online: "online",
    device_offline: "offline", device_moved: "moved", scan: "scan", discovery: "sweep", dns: "dns" };
  const CHIPS = [["conn", "Connections", C.pub], ["port", "Ports", C.medium], ["device", "Devices", C.high], ["scan", "Scans", C.lan], ["dns", "DNS", C.dns]];

  // ---------- state ----------
  let snap = null, hist = { events: [], series: [] }, histReady = false;
  let live = true, winSec = 900, viewEnd = now();
  let range = null, sel = null, hover = null, logHoverT = null;
  const filters = { conn: true, port: true, device: true, scan: true, dns: true };
  let query = "", logShown = [], logPending = false;
  let bars = [], preBars = [];
  const openByKey = new Map(), excess = new Map(), dnsMap = new Map();
  let lanes = [], hits = [];
  let dirty = true, lanesDue = true, lastDraw = 0, lastLanes = 0;
  let W = 800, H = 400, DPR = 1, G = 150, R = 52, T = 26, CH = 160;
  const cv = $("cv"), ctx = cv.getContext("2d"), ov = $("ov"), octx = ov.getContext("2d");
  let hatch = null;

  // ---------- connections: events -> bars ----------
  const keyOf = (p, ip, port, lport) => p + "|" + ip + "|" + port + "|" + (lport ?? "");
  const histStart = () => hist.series.length ? hist.series[0].t : now();

  function ingest(events) {
    for (const e of events) {
      if (e.type === "conn_open") {
        const b = { key: keyOf(e.process, e.ip, e.port, e.lport), process: e.process, ip: e.ip, port: e.port, host: e.host || "", scope: e.scope || "public", start: e.t, end: null };
        bars.push(b);
        if (!openByKey.has(b.key)) openByKey.set(b.key, []);
        openByKey.get(b.key).push(b);
      } else if (e.type === "conn_close") {
        // The local port makes each socket unique; if several still share a key, the oldest open one is closed.
        const k = keyOf(e.process, e.ip, e.port, e.lport);
        const pi = preBars.findIndex(b => b.key === k);
        const list = openByKey.get(k);
        if (pi >= 0) { const b = preBars.splice(pi, 1)[0]; b.end = e.t; b.synthetic = false; bars.push(b); }
        else if (list?.length) { list.shift().end = e.t; if (!list.length) openByKey.delete(k); }
        else bars.push({ key: k, process: e.process, ip: e.ip, port: e.port, host: e.host || "", scope: e.scope || "public", start: null, end: e.t, pre: true });
      }
    }
    const cut = now() - 3900;
    bars = bars.filter(b => b.end === null || b.end > cut);
  }

  // Connections already open before history began have no open event: add them from the snapshot.
  function reconcile(s) {
    const cnt = new Map(), info = new Map();
    for (const c of s.connections) {
      if (c.scope === "loopback" || c.status !== "ESTABLISHED") continue;
      const k = keyOf(c.process, c.rip, c.rport, c.lport);
      cnt.set(k, (cnt.get(k) || 0) + 1); info.set(k, c);
    }
    for (const [k, list] of openByKey) {
      const ex = list.length - (cnt.get(k) || 0);
      if (ex > 0) {
        // Close bars the snapshot no longer shows, but only after two snapshots so a late close event can win.
        const n = (excess.get(k) || 0) + 1;
        if (n >= 2) { list.splice(0, ex).forEach(b => { b.end = s.time; b.inferred = true; }); excess.delete(k); }
        else excess.set(k, n);
      } else excess.delete(k);
      if (!list.length) openByKey.delete(k);
    }
    preBars = [];
    for (const [k, n] of cnt) {
      const c = info.get(k), open = openByKey.get(k)?.length || 0;
      for (let i = open; i < n; i++) preBars.push({ key: k, process: c.process, ip: c.rip, port: c.rport, host: c.rhost || "", scope: c.scope, start: null, end: null, pre: true, synthetic: true });
    }
  }

  function ingestDns(s) {
    for (const q of s.pihole?.queries || []) {
      const k = q.time + "|" + q.client + "|" + q.domain;
      if (dnsMap.has(k)) continue;
      const name = s.byIp?.[q.client]?.display_name || q.client_name || q.client;
      dnsMap.set(k, { t: q.time, type: "dns", text: `${name} looked up ${q.domain}${q.blocked ? " (blocked)" : ""}`, ip: q.client, domain: q.domain, blocked: q.blocked });
    }
    if (dnsMap.size > 3000) { const cut = now() - 3700; for (const [k, q] of dnsMap) if (q.t < cut) dnsMap.delete(k); }
  }

  // ---------- lanes ----------
  const visible = (b, t0, t1) => (b.end ?? Infinity) >= t0 && (b.start ?? -Infinity) <= t1;

  function packLane(lane, t0, t1) {
    const bs = lane.bars.slice().sort((a, b) => (a.start ?? -Infinity) - (b.start ?? -Infinity));
    const rowsEnd = [];
    for (const b of bs) {
      const s = b.start ?? -Infinity;
      let r = rowsEnd.findIndex(e => e <= s);
      if (r < 0) { r = rowsEnd.length; rowsEnd.push(0); }
      rowsEnd[r] = b.end ?? Infinity; b.row = r;
    }
    // Packing is done over all time so rows stay put; only the rows in view are drawn, densely.
    const used = [...new Set(bs.filter(b => visible(b, t0, t1)).map(b => b.row))].sort((a, b) => a - b);
    lane.rowMap = new Map(used.map((r, i) => [r, i]));
    lane.rows = Math.max(1, used.length);
    lane.h = clamp(lane.rows * 6 + 14, 32, 92);
    lane.rowH = Math.min(6, (lane.h - 12) / lane.rows);
    lane.open = lane.bars.filter(b => b.end === null).length;
    lane.closed = lane.bars.filter(b => b.end !== null && b.end >= t0 && b.end <= t1).length;
    return lane;
  }

  function computeLanes() {
    const t1 = viewEnd, t0 = t1 - winSec;
    const all = bars.concat(preBars);
    const score = new Map();
    for (const b of all) if (visible(b, t0, t1)) score.set(b.process, (score.get(b.process) || 0) + 1);
    const N = W < 900 ? 6 : 9;
    const ranked = [...score.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    const top = ranked.slice(0, N).map(x => x[0]), topSet = new Set(top);
    const groups = new Map(top.map(p => [p, []])), other = [];
    for (const b of all) (topSet.has(b.process) ? groups.get(b.process) : other).push(b);
    lanes = top.map(p => packLane({ id: "p:" + p, label: p, kind: "app", process: p, bars: groups.get(p) }, t0, t1));
    if (ranked.length > N) lanes.push(packLane({ id: "other", label: `${W < 900 ? "Other" : "Other apps"} (${ranked.length - N})`, kind: "app", bars: other.filter(b => visible(b, t0, t1)) }, t0, t1));
    if (!top.length) lanes.push({ id: "noconn", label: "Connections", kind: "empty", h: 32 });
    lanes.push({ id: "ports", label: "Listening ports", kind: "ports", h: 30 });
    lanes.push({ id: "devices", label: "Devices", kind: "devices", h: 30 });
    lanes.push({ id: "scans", label: "Scans, sweeps", kind: "scans", h: 30 });
    if (snap?.pihole) lanes.push({ id: "dns", label: "DNS lookups", kind: "dns", h: 30 });
    layout();
  }

  function layout() {
    W = $("scope").clientWidth || 800;
    const narrow = W < 900;
    G = narrow ? 108 : 156; R = narrow ? 40 : 52; CH = narrow ? 120 : 160;
    let y = T + CH + 16;
    for (const l of lanes) { l.y = y; y += l.h; }
    H = y + 10;
    DPR = window.devicePixelRatio || 1;
    if (cv.width !== Math.round(W * DPR) || cv.height !== Math.round(H * DPR)) {
      cv.width = Math.round(W * DPR); cv.height = Math.round(H * DPR); cv.style.height = H + "px";
    }
    const ow = ov.parentElement.clientWidth || W;
    if (ov.width !== Math.round(ow * DPR)) { ov.width = Math.round(ow * DPR); ov.height = Math.round(48 * DPR); ov.style.height = "48px"; }
    dirty = true;
  }

  // ---------- drawing helpers ----------
  const t0v = () => viewEnd - winSec;
  const X = t => G + (t - t0v()) / winSec * (W - G - R);
  const invX = px => t0v() + (px - G) / (W - G - R) * winSec;

  function tickStep(span, px) {
    const steps = [5, 10, 15, 30, 60, 120, 300, 600, 900, 1800];
    return steps.find(s => span / s <= px / 86) || 3600;
  }

  function fit(c, text, max) {
    if (c.measureText(text).width <= max) return text;
    let s = text;
    while (s.length > 1 && c.measureText(s + "…").width > max) s = s.slice(0, -1);
    return s + "…";
  }

  function scopeColor(scope) {
    if (scope === "private" || scope === "link-local") return C.lan;
    if (scope === "cgnat") return C.vpn;
    if (scope === "public") return C.pub;
    return C.muted;
  }

  function mark(c, shape, x, y, col, filled = true, r = 4.5) {
    c.beginPath();
    if (shape === "up") { c.moveTo(x, y - r); c.lineTo(x + r, y + r * .8); c.lineTo(x - r, y + r * .8); }
    else if (shape === "down") { c.moveTo(x, y + r); c.lineTo(x + r, y - r * .8); c.lineTo(x - r, y - r * .8); }
    else if (shape === "diamond") { c.moveTo(x, y - r - 1); c.lineTo(x + r + 1, y); c.lineTo(x, y + r + 1); c.lineTo(x - r - 1, y); }
    else { c.rect(x - r + .5, y - r + .5, 2 * r - 1, 2 * r - 1); }
    c.closePath();
    if (filled) { c.fillStyle = col; c.fill(); } else { c.strokeStyle = col; c.lineWidth = 1.3; c.stroke(); }
  }

  function getHatch() {
    if (hatch) return hatch;
    const p = document.createElement("canvas"); p.width = p.height = 8;
    const g = p.getContext("2d"); g.strokeStyle = "rgba(255,255,255,.05)"; g.lineWidth = 1;
    g.beginPath(); g.moveTo(0, 8); g.lineTo(8, 0); g.stroke();
    return hatch = ctx.createPattern(p, "repeat");
  }

  function seriesPath(c, pts, x, y, f) {
    let started = false, prev = null;
    for (const p of pts) {
      // A gap longer than a few samples means the server was not running: break the line.
      if (!started || (prev && p.t - prev.t > 12)) { c.moveTo(x(p.t), y(f(p))); started = true; }
      else c.lineTo(x(p.t), y(f(p)));
      prev = p;
    }
  }

  function area(c, pts, f, col, x, y, base) {
    if (pts.length < 2) return;
    let seg = [pts[0]];
    const flush = () => {
      if (seg.length < 2) return;
      c.beginPath(); c.moveTo(x(seg[0].t), base);
      for (const p of seg) c.lineTo(x(p.t), y(f(p)));
      c.lineTo(x(seg[seg.length - 1].t), base); c.closePath();
      const g = c.createLinearGradient(0, base - CH, 0, base);
      g.addColorStop(0, rgba(col, .32)); g.addColorStop(1, rgba(col, .03));
      c.fillStyle = g; c.fill();
    };
    for (let i = 1; i < pts.length; i++) {
      if (pts[i].t - pts[i - 1].t > 12) { flush(); seg = []; }
      seg.push(pts[i]);
    }
    flush();
    c.beginPath(); seriesPath(c, pts, x, y, f);
    c.strokeStyle = col; c.lineWidth = 1.4; c.stroke();
  }

  // ---------- main draw ----------
  function draw() {
    const nowT = now(), t1 = viewEnd, t0 = t1 - winSec, x = X, hs = histStart();
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    ctx.clearRect(0, 0, W, H);
    hits = [];
    const plotR = W - R, bottom = H - 8;

    lanes.forEach((l, i) => { if (i % 2 === 0) { ctx.fillStyle = "rgba(255,255,255,.016)"; ctx.fillRect(0, l.y, W, l.h); } });

    // time grid
    const step = tickStep(winSec, plotR - G);
    ctx.font = `10px ${MONO}`; ctx.textAlign = "center"; ctx.textBaseline = "alphabetic";
    for (let t = Math.ceil(t0 / step) * step; t <= t1; t += step) {
      const xx = Math.round(x(t)) + .5;
      ctx.strokeStyle = C.grid; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(xx, T - 6); ctx.lineTo(xx, bottom); ctx.stroke();
      ctx.fillStyle = C.muted; ctx.fillText(clock(t, step < 60), xx, 15);
    }

    // before sampling began
    if (hs > t0) {
      const xe = Math.min(x(hs), plotR);
      ctx.fillStyle = getHatch(); ctx.fillRect(G, T, xe - G, bottom - T);
      if (xe - G > 110) { ctx.fillStyle = C.muted; ctx.font = `10px ${MONO}`; ctx.textAlign = "center"; ctx.fillText("before sampling began", G + (xe - G) / 2, T + CH / 2); }
    }

    drawChart(t0, t1, x);
    drawLanes(t0, t1, x, nowT, hs);

    // frame lines
    ctx.strokeStyle = C.line; ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(G + .5, T - 6); ctx.lineTo(G + .5, bottom); ctx.stroke();
    ctx.beginPath(); ctx.moveTo(0, T + CH + 8.5); ctx.lineTo(W, T + CH + 8.5); ctx.stroke();

    // range selection
    const rr = sel ? [Math.min(sel.x0, sel.x1), Math.max(sel.x0, sel.x1)] : range ? [x(range.t0), x(range.t1)] : null;
    if (rr && rr[1] > G && rr[0] < plotR) {
      const a = Math.max(G, rr[0]), b = Math.min(plotR, rr[1]);
      ctx.fillStyle = rgba(C.accent, .09); ctx.fillRect(a, T - 6, b - a, bottom - T + 6);
      ctx.strokeStyle = rgba(C.accent, .6); ctx.beginPath(); ctx.moveTo(a + .5, T - 6); ctx.lineTo(a + .5, bottom); ctx.moveTo(b - .5, T - 6); ctx.lineTo(b - .5, bottom); ctx.stroke();
      const ta = sel ? invX(a) : range.t0, tb = sel ? invX(b) : range.t1;
      ctx.font = `10px ${MONO}`; ctx.textAlign = "center"; ctx.fillStyle = C.accent;
      if (b - a > 60) ctx.fillText(dur(tb - ta), (a + b) / 2, T + 10);
    }

    // log row hover marker
    if (logHoverT && logHoverT >= t0 && logHoverT <= t1) {
      const xx = Math.round(x(logHoverT)) + .5;
      ctx.strokeStyle = C.accent; ctx.lineWidth = 1.5; ctx.beginPath(); ctx.moveTo(xx, T - 6); ctx.lineTo(xx, bottom); ctx.stroke();
    }

    // now edge
    if (live) {
      ctx.fillStyle = C.recv; ctx.font = `600 9px ${MONO}`; ctx.textAlign = "left";
      ctx.fillText("NOW", plotR + 4, 15);
    } else {
      ctx.fillStyle = C.medium; ctx.font = `600 9px ${MONO}`; ctx.textAlign = "left";
      ctx.fillText(nowT - t1 < 2 ? "HOLD" : "-" + dur(nowT - t1), plotR + 3, 15);
    }

    // crosshair
    if (hover && hover.x >= G && hover.x <= plotR && !sel) {
      const xx = Math.round(hover.x) + .5;
      ctx.setLineDash([3, 3]); ctx.strokeStyle = "rgba(255,255,255,.35)"; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(xx, T - 6); ctx.lineTo(xx, bottom); ctx.stroke(); ctx.setLineDash([]);
      const p = nearestPoint(invX(hover.x));
      if (p) {
        const y = chartY(p);
        [[p.recv_bps, C.recv, y.r], [p.sent_bps, C.sent, y.r], [p.conns, C.conn, y.c]].forEach(([v, col, f]) => {
          ctx.fillStyle = col; ctx.beginPath(); ctx.arc(x(p.t), f(v), 3, 0, 7); ctx.fill();
        });
      }
    }
    updateReadout();
  }

  let chartScale = { mx: 1024, mc: 1 };
  function chartY() {
    const bot = T + CH;
    return { r: v => bot - v / chartScale.mx * (CH - 10), c: v => bot - v / chartScale.mc * (CH - 10) };
  }

  function nearestPoint(t) {
    const S = hist.series; if (!S.length) return null;
    const i = lowerBound(S, t);
    const a = S[Math.max(0, i - 1)], b = S[Math.min(S.length - 1, i)];
    const p = Math.abs(a.t - t) < Math.abs(b.t - t) ? a : b;
    return Math.abs(p.t - t) < 10 ? p : null;
  }

  function drawChart(t0, t1, x) {
    const bot = T + CH, S = hist.series;
    const vis = S.slice(Math.max(0, lowerBound(S, t0) - 1), Math.min(S.length, lowerBound(S, t1) + 1));
    let mx = 1024, mc = 1;
    for (const p of vis) { mx = Math.max(mx, p.recv_bps, p.sent_bps); mc = Math.max(mc, p.conns); }
    chartScale = { mx: niceCeil(mx * 1.08), mc: niceCeil(mc * 1.1) };
    const y = chartY();

    ctx.font = `10px ${MONO}`; ctx.textBaseline = "middle";
    for (const f of [0, .5, 1]) {
      const yy = Math.round(bot - f * (CH - 10)) + .5;
      ctx.strokeStyle = f ? C.grid : C.line; ctx.beginPath(); ctx.moveTo(G, yy); ctx.lineTo(W - R, yy); ctx.stroke();
      // Rate labels sit inside the plot so the gutter keeps the legend.
      if (f) { ctx.fillStyle = C.muted; ctx.textAlign = "left"; ctx.fillText(VN.bytes(chartScale.mx * f) + "/s", G + 6, yy + 8); }
      ctx.fillStyle = rgba(C.conn, .8); ctx.textAlign = "left"; ctx.fillText(String(Math.round(chartScale.mc * f)), W - R + 6, yy);
    }
    ctx.textBaseline = "alphabetic";

    ctx.save(); ctx.beginPath(); ctx.rect(G, T - 2, W - G - R, CH + 4); ctx.clip();
    area(ctx, vis, p => p.recv_bps, C.recv, x, y.r, bot);
    area(ctx, vis, p => p.sent_bps, C.sent, x, y.r, bot);
    if (vis.length > 1) {
      ctx.beginPath(); seriesPath(ctx, vis, x, y.c, p => p.conns);
      ctx.strokeStyle = C.conn; ctx.lineWidth = 1.2; ctx.setLineDash([4, 3]); ctx.stroke(); ctx.setLineDash([]);
    }
    ctx.restore();

    // legend inside the gutter
    ctx.font = `600 10px ${MONO}`; ctx.textAlign = "left";
    ctx.fillStyle = C.fg; ctx.fillText("THROUGHPUT", 12, T + 6);
    const lg = [[C.recv, "received"], [C.sent, "sent"], [C.conn, "connections"]];
    ctx.font = `10px ${MONO}`;
    lg.forEach(([col, label], i) => {
      const yy = T + 26 + i * 15;
      ctx.fillStyle = col; ctx.fillRect(12, yy - 7, 10, i === 2 ? 2 : 6);
      ctx.fillStyle = C.muted; ctx.fillText(label, 28, yy);
    });
  }

  function drawLanes(t0, t1, x, nowT, hs) {
    const plotR = W - R;
    const evs = hist.events, i0 = lowerBound(evs, t0 - 2);
    for (const l of lanes) {
      // gutter label
      ctx.textAlign = "left"; ctx.fillStyle = l.kind === "app" ? C.fg : C.muted;
      ctx.font = `${l.kind === "app" ? 500 : 600} ${l.kind === "app" ? 12 : 10}px ${l.kind === "app" ? SANS : MONO}`;
      const label = l.kind === "app" ? l.label : l.label.toUpperCase();
      ctx.fillText(fit(ctx, label, G - 22), 12, l.y + (l.kind === "app" && l.h >= 34 ? 15 : l.h / 2 + 4));
      if (l.kind === "app" && l.h >= 34) {
        ctx.font = `10px ${MONO}`; ctx.fillStyle = C.muted;
        ctx.fillText(fit(ctx, W < 900 ? `${l.open} open` : `${l.open} open · ${l.closed} closed`, G - 22), 12, l.y + 28);
      }
      ctx.strokeStyle = C.grid; ctx.beginPath(); ctx.moveTo(0, l.y + l.h + .5); ctx.lineTo(W, l.y + l.h + .5); ctx.stroke();

      ctx.save(); ctx.beginPath(); ctx.rect(G, l.y, plotR - G, l.h); ctx.clip();
      const cy = l.y + l.h / 2;
      if (l.kind === "app") drawBars(l, t0, t1, x, nowT, hs);
      else if (l.kind === "empty") { ctx.fillStyle = C.muted; ctx.font = `11px ${MONO}`; ctx.textAlign = "left"; ctx.fillText("No connections in this window", G + 10, cy + 4); }
      else if (l.kind === "dns") {
        for (const q of dnsMap.values()) {
          if (q.t < t0 || q.t > t1) continue;
          const xx = Math.round(x(q.t)) + .5, hgt = q.blocked ? 18 : 10;
          ctx.strokeStyle = q.blocked ? C.high : rgba(C.dns, .65); ctx.lineWidth = q.blocked ? 1.5 : 1;
          ctx.beginPath(); ctx.moveTo(xx, cy - hgt / 2); ctx.lineTo(xx, cy + hgt / 2); ctx.stroke();
          hits.push({ x0: xx - 2.5, x1: xx + 2.5, y0: l.y, y1: l.y + l.h, kind: "event", ref: q });
        }
      } else {
        const before = hits.length;
        for (let i = i0; i < evs.length; i++) {
          const e = evs[i];
          if (e.t > t1 + 2) break;
          const xx = x(e.t);
          let shape, col, filled = true;
          if (l.kind === "ports") {
            if (e.type === "listen_open") { shape = "up"; col = e.exposed ? C.medium : C.muted; }
            else if (e.type === "listen_close") { shape = "down"; col = C.muted; filled = false; }
          } else if (l.kind === "devices") {
            if (e.type === "device_new") { shape = "diamond"; col = C.high; }
            else if (e.type === "device_online") { shape = "up"; col = C.lan; }
            else if (e.type === "device_offline") { shape = "down"; col = C.muted; filled = false; }
            else if (e.type === "device_moved") { shape = "diamond"; col = C.pub; }
          } else if (l.kind === "scans") {
            if (e.type === "scan") { shape = "square"; col = C.pub; }
            else if (e.type === "discovery") {
              ctx.fillStyle = rgba(C.lan, .8); ctx.fillRect(Math.round(xx) - 1, l.y + 6, 2, l.h - 12);
              if (e.count != null) { ctx.fillStyle = C.lan; ctx.font = `10px ${MONO}`; ctx.textAlign = "left"; ctx.fillText(e.count + " up", xx + 4, cy + 4); }
              hits.push({ x0: xx - 4, x1: xx + 4, y0: l.y, y1: l.y + l.h, kind: "event", ref: e });
              continue;
            }
          }
          if (!shape) continue;
          if (e.type === "device_new") { ctx.strokeStyle = rgba(C.high, .4); ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(xx, cy, 9, 0, 7); ctx.stroke(); }
          mark(ctx, shape, xx, cy, col, filled);
          hits.push({ x0: xx - 6, x1: xx + 6, y0: l.y, y1: l.y + l.h, kind: "event", ref: e });
        }
        if (hits.length === before) { ctx.fillStyle = rgba(C.muted, .6); ctx.font = `10px ${MONO}`; ctx.textAlign = "left"; ctx.fillText("nothing in this window", G + 10, cy + 3); }
      }
      ctx.restore();
    }
  }

  function drawBars(l, t0, t1, x, nowT, hs) {
    const plotR = W - R, rowH = l.rowH, bh = Math.max(1.2, rowH - 1.6), y0 = l.y + 6;
    for (const b of l.bars) {
      if (!visible(b, t0, t1)) continue;
      const startT = b.start ?? Math.max(t0, hs);
      const xs = Math.max(G, x(startT)), xe = Math.min(plotR, x(b.end ?? nowT));
      if (xe < G || xs > plotR) continue;
      const w = Math.max(2, xe - xs);
      const r = l.rowMap.get(b.row) ?? l.rows - 1;
      const yy = y0 + r * rowH;
      const col = scopeColor(b.scope);
      if (b.start == null) {
        // Unknown start: fade in from the left so it reads as "already open".
        const g = ctx.createLinearGradient(xs, 0, xs + Math.min(48, w), 0);
        g.addColorStop(0, rgba(col, .08)); g.addColorStop(1, rgba(col, .85));
        ctx.fillStyle = g;
      } else ctx.fillStyle = rgba(col, b.end == null ? .9 : .6);
      ctx.fillRect(xs, yy, w, bh);
      if (b.end == null && xe >= plotR - 1) { ctx.fillStyle = "rgba(255,255,255,.85)"; ctx.fillRect(xe - 1.5, yy, 1.5, bh); }
      hits.push({ x0: xs, x1: xs + w, y0: yy - 1, y1: yy + Math.max(bh, 4) + 1, kind: "bar", ref: b });
    }
  }

  function hitAt(px, py) {
    for (let i = hits.length - 1; i >= 0; i--) {
      const h = hits[i];
      if (px >= h.x0 - 1 && px <= h.x1 + 1 && py >= h.y0 && py <= h.y1) return h;
    }
    return null;
  }
  const laneAt = py => lanes.find(l => py >= l.y && py < l.y + l.h);

  // ---------- readout ----------
  let lastReadout = "";
  function describe(h) {
    if (!h) return "";
    if (h.kind === "bar") {
      const b = h.ref, r = VN.snap?.remotes.find(x => x.ip === b.ip);
      const host = r?.host || b.host || b.ip;
      const opened = b.start == null ? "open before sampling began" : "opened " + clock(b.start);
      const closed = b.end == null ? "still open" : "closed " + clock(b.end) + (b.inferred ? " (inferred)" : "");
      const len = b.start != null ? ", " + dur((b.end ?? now()) - b.start) : "";
      return `${E(b.process)} → ${E(host)}:${b.port}<br>${opened}, ${closed}${len}`;
    }
    return `${E(clock(h.ref.t))} ${E(h.ref.text)}`;
  }

  function updateReadout() {
    const el = $("readout");
    if (!hover || hover.x < G || hover.x > W - R || sel) { if (!el.hidden) el.hidden = true; lastReadout = ""; return; }
    const t = invX(hover.x), p = nearestPoint(t);
    let html = `<b>${clock(t)}</b>`;
    if (p) html += `<br><span class="r">↓ ${VN.fmtRate(p.recv_bps)}</span>  <span class="s">↑ ${VN.fmtRate(p.sent_bps)}</span>  <span class="c">${p.conns} conns</span>`;
    const d = describe(hover.hit);
    if (d) html += `<div class="h">${d}</div>`;
    if (html !== lastReadout) { el.innerHTML = html; lastReadout = html; }
    el.hidden = false;
    const box = el.getBoundingClientRect(), sw = $("scope").clientWidth;
    let left = hover.x + 14; if (left + box.width > sw - 6) left = hover.x - box.width - 14;
    el.style.left = Math.max(4, left) + "px";
    el.style.top = Math.min(hover.y + 14, H - box.height - 6) + "px";
  }

  // ---------- overview / scrubber ----------
  let ovDom = { o0: 0, o1: 1 }, ovDrag = null;
  function drawOverview() {
    const w = ov.width / DPR, h = 48, S = hist.series, nowT = now();
    octx.setTransform(DPR, 0, 0, DPR, 0, 0); octx.clearRect(0, 0, w, h);
    const o1 = nowT, o0 = Math.min(o1 - winSec, Math.max(o1 - 3600, S.length ? S[0].t : o1 - winSec));
    ovDom = { o0, o1, w };
    const ox = t => G + (t - o0) / (o1 - o0) * (w - G - R);
    octx.font = `600 10px ${MONO}`; octx.fillStyle = C.muted; octx.textAlign = "left";
    octx.fillText("HISTORY", 12, 20);
    octx.font = `10px ${MONO}`; octx.fillText(S.length ? "last " + dur(o1 - Math.max(o0, S[0].t)) : "empty", 12, 34);
    octx.fillStyle = "rgba(255,255,255,.02)"; octx.fillRect(G, 6, w - G - R, h - 12);
    if (S.length > 1) {
      let mx = 1024; for (const p of S) mx = Math.max(mx, p.recv_bps);
      const y = v => h - 8 - v / mx * (h - 16);
      octx.beginPath(); octx.moveTo(ox(S[0].t), h - 8);
      for (const p of S) if (p.t >= o0) octx.lineTo(ox(p.t), y(p.recv_bps));
      octx.lineTo(ox(S[S.length - 1].t), h - 8); octx.closePath();
      octx.fillStyle = rgba(C.recv, .25); octx.fill();
    }
    for (const e of hist.events) {
      if (e.t < o0 || !CAT[e.type] || CAT[e.type] !== "device") continue;
      octx.fillStyle = e.type === "device_new" ? C.high : C.muted; octx.fillRect(ox(e.t) - 1, h - 9, 2, 4);
    }
    const a = ox(viewEnd - winSec), b = ox(viewEnd);
    octx.fillStyle = rgba(C.accent, .1); octx.fillRect(a, 4, b - a, h - 8);
    octx.strokeStyle = live ? C.accent : C.medium; octx.lineWidth = 1.5; octx.strokeRect(a + .5, 4.5, Math.max(2, b - a - 1), h - 9);
  }
  const ovT = px => ovDom.o0 + (px - G) / (ovDom.w - G - R) * (ovDom.o1 - ovDom.o0);
  function setViewEnd(t) {
    const nowT = now();
    const lo = Math.min(nowT, Math.max(ovDom.o0 + winSec, (hist.series[0]?.t ?? nowT) + winSec * .1));
    viewEnd = clamp(t, Math.min(lo, nowT), nowT);
    dirty = true; lanesDue = true;
  }
  ov.addEventListener("pointerdown", e => {
    const px = e.offsetX; if (px < G) return;
    const t = ovT(px);
    if (t >= viewEnd - winSec && t <= viewEnd) ovDrag = { off: viewEnd - t };
    else { ovDrag = { off: winSec / 2 }; }
    setLive(false); setViewEnd(t + ovDrag.off);
    ov.setPointerCapture(e.pointerId); ov.style.cursor = "grabbing";
  });
  ov.addEventListener("pointermove", e => { if (!ovDrag) return; setViewEnd(ovT(e.offsetX) + ovDrag.off); });
  ov.addEventListener("pointerup", () => {
    ovDrag = null; ov.style.cursor = "";
    if (now() - viewEnd < 1.5) setLive(true);
  });

  // ---------- main canvas interaction ----------
  const pos = e => { const r = cv.getBoundingClientRect(); return { x: e.clientX - r.left, y: e.clientY - r.top }; };
  cv.addEventListener("pointerdown", e => {
    const p = pos(e);
    if (p.x < G) { const l = laneAt(p.y); if (l?.process) showProcess(l.process); return; }
    sel = { x0: clamp(p.x, G, W - R), x1: clamp(p.x, G, W - R), y: p.y };
    cv.setPointerCapture(e.pointerId); dirty = true;
  });
  cv.addEventListener("pointermove", e => {
    const p = pos(e);
    hover = { x: p.x, y: p.y, hit: p.x >= G ? hitAt(p.x, p.y) : null };
    if (sel) sel.x1 = clamp(p.x, G, W - R);
    cv.style.cursor = sel ? "col-resize" : hover.hit ? "pointer" : p.x < G ? (laneAt(p.y)?.process ? "pointer" : "default") : "crosshair";
    dirty = true;
  });
  cv.addEventListener("pointerleave", () => { if (!sel) { hover = null; dirty = true; } });
  cv.addEventListener("pointerup", e => {
    if (!sel) return;
    const a = Math.min(sel.x0, sel.x1), b = Math.max(sel.x0, sel.x1);
    if (b - a > 4) { range = { t0: invX(a), t1: invX(b) }; renderLog(true); }
    else { const h = hitAt(sel.x0, pos(e).y); if (h) openHit(h); }
    sel = null; dirty = true;
  });
  cv.addEventListener("wheel", e => {
    const dx = Math.abs(e.deltaX) > Math.abs(e.deltaY) ? e.deltaX : e.shiftKey ? e.deltaY : 0;
    if (!dx) return;
    e.preventDefault();
    setLive(false);
    setViewEnd(viewEnd + dx * winSec / (W - G - R));
  }, { passive: false });

  // ---------- details ----------
  function openDetail(html) {
    const d = $("detail");
    d.innerHTML = html;
    VN.bindActions(d);
    d.querySelectorAll("[data-proc]").forEach(b => b.onclick = () => showProcess(b.dataset.proc));
    $("panel").classList.add("open");
    $("panel").scrollTop = 0;
  }
  function closeDetail() { $("panel").classList.remove("open"); }
  $("close").onclick = closeDetail;

  const head = (type, t, text, extra = "") =>
    `<div class="evhead"><div class="top"><span class="tag t-${type}">${TAG[type] || type}</span><time>${t ? clock(t) : ""}</time></div><b>${E(text)}</b>${extra}</div>`;

  function barDetail(b) {
    const s = VN.snap;
    const r = s.remotes.find(x => x.ip === b.ip) || { ip: b.ip, host: b.host, scope: b.scope, ports: [b.port], processes: [b.process], count: 0, states: [] };
    const opened = b.start == null ? "before sampling began" : clock(b.start);
    const closed = b.end == null ? "still open" : clock(b.end) + (b.inferred ? " (inferred from snapshot)" : "");
    const len = b.start != null ? dur((b.end ?? now()) - b.start) : b.end != null ? "at least " + dur(b.end - histStart()) : "unknown, opened before sampling";
    const hasProc = VN.processes(s).some(p => p.name === b.process);
    const extra = `<div class="vn-kv"><span>Opened</span><b>${E(opened)}</b></div><div class="vn-kv"><span>Closed</span><b>${E(closed)}</b></div>
      <div class="vn-kv"><span>Lifetime</span><b>${E(len)}</b></div>${hasProc ? `<button class="linkbtn" data-proc="${E(b.process)}">Show ${E(b.process)}</button>` : ""}`;
    return head(b.end == null ? "conn_open" : "conn_close", b.start ?? b.end, `${b.process} → ${VN.remoteLabel(r)}:${b.port}`, extra) + VN.remoteDetail(r, s);
  }

  function showProcess(name) {
    const s = VN.snap, p = VN.processes(s).find(x => x.name === name);
    const mine = bars.concat(preBars).filter(b => b.process === name).sort((a, b) => (b.start ?? 0) - (a.start ?? 0));
    const rows = mine.slice(0, 30).map(b => {
      const r = s.remotes.find(x => x.ip === b.ip);
      const when = b.start == null ? "earlier" : clock(b.start);
      const state = b.end == null ? "open" : dur(b.end - (b.start ?? histStart()));
      return `<div class="vn-kv"><span>${E(when)} ${E(r?.host || b.host || b.ip)}:${b.port}</span><b>${E(state)}</b></div>`;
    }).join("");
    const top = p ? VN.processDetail(p, s) : `<div class="vn-detail"><div class="vn-detail-head">${VN.icon("process", 28)}<div><h2>${E(name)}</h2><p>No connections right now</p></div></div></div>`;
    openDetail(top + `<div class="vn-detail"><section><h3>Connection history (${mine.length})</h3>${rows || `<p class="vn-muted">Nothing recorded yet.</p>`}</section></div>`);
  }

  function eventDetail(e) {
    const s = VN.snap;
    if (e.type === "conn_open" || e.type === "conn_close") {
      const k = keyOf(e.process, e.ip, e.port, e.lport);
      const b = bars.concat(preBars).find(b => b.key === k && (b.start === e.t || b.end === e.t));
      return barDetail(b || { key: k, process: e.process, ip: e.ip, port: e.port, host: e.host, scope: e.scope, start: e.type === "conn_open" ? e.t : null, end: e.type === "conn_close" ? e.t : null });
    }
    if (e.type === "listen_open" || e.type === "listen_close") return head(e.type, e.t, e.text) + VN.portDetail(e.port, s);
    if (e.type === "discovery") {
      const on = s.devices.filter(d => d.online !== false).length, off = s.devices.length - on, nw = s.devices.filter(d => d.is_new).length;
      return head(e.type, e.t, e.text, `<div class="vn-kv"><span>Online now</span><b>${on}</b></div><div class="vn-kv"><span>Offline</span><b>${off}</b></div><div class="vn-kv"><span>New since baseline</span><b>${nw}</b></div>`) +
        `<div class="vn-detail">${VN.learnBlock("ARP")}</div>`;
    }
    if (e.type === "dns") {
      const d = s.byIp[e.ip];
      return head("dns", e.t, e.text) + (d ? VN.deviceDetail(d, s) : VN.piholeDetail(s));
    }
    const d = s.byIp[e.ip];
    return head(e.type, e.t, e.text) + (d ? VN.deviceDetail(d, s) : `<p class="vn-muted">This device is no longer listed.</p>`);
  }

  function openHit(h) { if (!VN.snap) return; openDetail(h.kind === "bar" ? barDetail(h.ref) : eventDetail(h.ref)); }

  // ---------- event log ----------
  function logItems() {
    const items = [];
    for (const e of hist.events) if (CAT[e.type]) items.push(e);
    for (const q of dnsMap.values()) items.push(q);
    return items;
  }

  function renderLog(force) {
    const rowsEl = $("rows");
    if (!force && rowsEl.scrollTop > 4) { logPending = true; $("pill").classList.add("show"); return; }
    logPending = false; $("pill").classList.remove("show");
    let items = logItems();
    if (range) items = items.filter(e => e.t >= range.t0 && e.t <= range.t1);
    const counts = {};
    for (const e of items) counts[CAT[e.type]] = (counts[CAT[e.type]] || 0) + 1;
    $("chips").innerHTML = CHIPS.map(([k, label, col]) =>
      `<button class="chip ${filters[k] ? "on" : ""}" data-c="${k}" aria-pressed="${filters[k]}"><i style="background:${col}"></i>${label}<b>${(counts[k] || 0).toLocaleString()}</b></button>`).join("");
    items = items.filter(e => filters[CAT[e.type]]);
    if (query) items = items.filter(e => [e.text, e.process, e.ip, e.host, e.domain].join(" ").toLowerCase().includes(query));
    items.sort((a, b) => b.t - a.t);
    logShown = items.slice(0, 400);
    $("list").innerHTML = logShown.length ? logShown.map((e, i) =>
      `<div class="row" data-i="${i}"><time>${clock(e.t)}</time><span class="tag t-${e.type}${e.blocked ? " blocked" : ""}">${e.type === "dns" && e.blocked ? "blocked" : TAG[e.type]}</span><span class="txt" title="${E(e.text)}">${E(e.text)}</span></div>`).join("")
      : `<div class="nolog">${hist.events.length || dnsMap.size ? "No events match." : "No events yet. Connections, ports and devices are sampled every 3 seconds; changes appear here as they happen."}</div>`;
    $("range").className = "rangeinfo" + (range ? " set" : "");
    $("range").innerHTML = range
      ? `Range ${clock(range.t0)} to ${clock(range.t1)} (${dur(range.t1 - range.t0)}) <button id="clr">Clear</button>`
      : "Drag across the timeline to filter by time";
    const clr = $("clr"); if (clr) clr.onclick = () => { range = null; renderLog(true); dirty = true; };
    $("logfoot").innerHTML = `<span>Showing ${logShown.length.toLocaleString()} of ${items.length.toLocaleString()}</span><span>${hist.series.length ? "sampling since " + clock(hist.series[0].t) : ""}</span>`;
  }

  $("chips").addEventListener("click", e => { const b = e.target.closest("[data-c]"); if (!b) return; filters[b.dataset.c] = !filters[b.dataset.c]; renderLog(true); });
  $("q").addEventListener("input", e => { query = e.target.value.trim().toLowerCase(); renderLog(true); });
  $("pill").onclick = () => { $("rows").scrollTop = 0; renderLog(true); };
  $("rows").addEventListener("scroll", () => { if ($("rows").scrollTop <= 4 && logPending) renderLog(true); });
  $("list").addEventListener("click", e => {
    const r = e.target.closest(".row"); if (!r) return;
    const it = logShown[+r.dataset.i]; if (!it) return;
    // Bring the event into view on the timeline if it is outside the window.
    if (it.t < viewEnd - winSec || it.t > viewEnd) { setLive(false); setViewEnd(it.t + winSec / 2); }
    logHoverT = it.t; dirty = true;
    if (VN.snap) openDetail(eventDetail(it));
  });
  $("list").addEventListener("mouseover", e => { const r = e.target.closest(".row"); const it = r && logShown[+r.dataset.i]; logHoverT = it ? it.t : null; dirty = true; });
  $("list").addEventListener("mouseleave", () => { logHoverT = null; dirty = true; });

  // ---------- header ----------
  function setLive(on) {
    live = on;
    if (on) viewEnd = now();
    $("bLive").textContent = on ? "Live" : "Paused";
    $("bLive").classList.toggle("live", on);
    $("led").classList.toggle("on", on);
    dirty = true; lanesDue = true;
  }
  $("bLive").onclick = () => setLive(!live);
  $("win").addEventListener("click", e => {
    const b = e.target.closest("[data-w]"); if (!b) return;
    winSec = +b.dataset.w;
    $("win").querySelectorAll("button").forEach(x => x.classList.toggle("on", x === b));
    if (!live) setViewEnd(viewEnd);
    lanesDue = true; dirty = true;
  });
  $("bDisc").onclick = () => VN.discover();
  $("views").innerHTML = VN.viewLinks("pulse.html");

  function meters() {
    const S = hist.series, p = S[S.length - 1];
    const recent = hist.events.filter(e => e.t > now() - 300 && CAT[e.type]).length;
    const m = (cls, label, val) => `<div class="meter ${cls}"><span>${label}</span><b>${val}</b></div>`;
    $("meters").innerHTML = p
      ? m("recv", "↓ received", VN.fmtRate(p.recv_bps)) + m("sent", "↑ sent", VN.fmtRate(p.sent_bps)) + m("conn", "connections", p.conns) +
        m("", "internet hosts", p.remotes) + m("", "events, 5 min", recent)
      : m("", "status", "waiting");
  }

  function emptyState() {
    const el = $("empty");
    if (!snap) { el.hidden = false; el.textContent = "Connecting to the VisualNetwork server…"; return; }
    if (hist.series.length < 2) { el.hidden = false; el.textContent = "Collecting history. The server samples every 3 seconds, so the chart and lanes fill in as you watch."; return; }
    el.hidden = true;
  }

  addEventListener("keydown", e => {
    if (e.target.closest("input, textarea")) { if (e.key === "Escape") e.target.blur(); return; }
    if (e.key === " " && !e.target.closest("button, a")) { e.preventDefault(); setLive(!live); }
    else if (e.key === "Escape") { if ($("panel").classList.contains("open")) closeDetail(); else if (range) { range = null; renderLog(true); dirty = true; } }
    else if ((e.key === "ArrowLeft" || e.key === "ArrowRight") && !e.target.closest("button, a")) {
      setLive(false); setViewEnd(viewEnd + (e.key === "ArrowLeft" ? -1 : 1) * winSec * .1);
    }
  });

  // ---------- loop ----------
  function loop() {
    const t = performance.now();
    if (live) viewEnd = now();
    if (lanesDue || (live && t - lastLanes > 2000)) { computeLanes(); lanesDue = false; lastLanes = t; }
    if (dirty || (live && t - lastDraw > 100)) { draw(); drawOverview(); lastDraw = t; dirty = false; }
    requestAnimationFrame(loop);
  }
  new ResizeObserver(() => { lanesDue = true; }).observe($("scope"));

  // ---------- data ----------
  VN.start(s => {
    snap = s;
    ingestDns(s);
    if (histReady) reconcile(s);
    $("host").textContent = s.host.hostname + (s.config.demo ? " · demo data" : "");
    $("job").textContent = VN.jobText(s);
    lanesDue = true; dirty = true;
    renderLog(false); emptyState();
  });
  VN.history((events, series, all) => {
    hist = all;
    ingest(events);
    if (!histReady) { histReady = true; if (snap) reconcile(snap); }
    meters(); lanesDue = true; dirty = true;
    renderLog(false); emptyState();
  });
  emptyState(); renderLog(true); meters();
  requestAnimationFrame(loop);
})();

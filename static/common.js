// Shared data layer for all three mockups: polling, actions, naming helpers, icons and the detail renderers.
const VN = (() => {
  const listeners = [];
  let snap = null;
  let learn = null;
  let timer = null;

  async function api(path, body) {
    const opt = body === undefined ? {} : {
      method: "POST", body: JSON.stringify(body),
      headers: { "Content-Type": "application/json", "X-VisualNetwork": "1" },
    };
    const r = await fetch(path, opt);
    return r.json();
  }

  async function refresh() {
    try {
      snap = await api("/api/snapshot");
      snap.byIp = Object.fromEntries(snap.devices.map(d => [d.ip, d]));
      listeners.forEach(fn => fn(snap));
    } catch (e) { console.error(e); }
    const busy = Object.values(snap?.jobs || {}).some(j => j.state === "running");
    clearTimeout(timer);
    timer = setTimeout(refresh, busy ? 1000 : 4000);
  }

  async function start(fn) {
    listeners.push(fn);
    learn = await api("/api/learn");
    refresh();
  }

  const discover = () => api("/api/discover", {}).then(refresh);
  const ack = ips => api("/api/ack", ips ? { ips } : {}).then(refresh);

  // Event timeline + throughput series. Keeps everything seen so far; onData gets (events, series, all).
  function history(onData, every = 3000) {
    const all = { events: [], series: [] };
    let since = 0;
    async function poll() {
      try {
        const h = await api("/api/history?since=" + since);
        if (h.events.length || h.series.length) {
          all.events.push(...h.events); all.series.push(...h.series);
          if (all.events.length > 5000) all.events.splice(0, all.events.length - 5000);
          if (all.series.length > 1200) all.series.splice(0, all.series.length - 1200);
          since = Math.max(since, ...h.events.map(e => e.t), ...h.series.map(x => x.t));
          onData(h.events, h.series, all);
        }
      } catch (e) { console.error(e); }
      setTimeout(poll, every);
    }
    poll();
    return all;
  }
  const scan = targets => api("/api/scan", targets ? { targets } : {}).then(refresh);
  const nmap = ip => api("/api/nmap", { ip }).then(refresh);

  // ---------- naming ----------
  const ORG_SUFFIX = [
    [/1e100\.net$|google|googleusercontent|gstatic|youtube/i, "Google"], [/amazonaws|awsglobalaccelerator|aws\b|cloudfront/i, "Amazon AWS"],
    [/akamai/i, "Akamai"], [/apple\.com$|aaplimg|icloud/i, "Apple"], [/fbcdn|facebook|instagram/i, "Meta"],
    [/github/i, "GitHub"], [/cloudflare/i, "Cloudflare"], [/microsoft|msedge|azure|windows\.net|live\.com|office/i, "Microsoft"],
    [/dropbox/i, "Dropbox"], [/slack/i, "Slack"], [/spotify/i, "Spotify"], [/anthropic|claude/i, "Anthropic"], [/fastly/i, "Fastly"],
  ];
  const ORG_NET = [["17.", "Apple"], ["160.79.104.", "Anthropic"], ["160.79.105.", "Anthropic"], ["140.82.11", "GitHub"],
    ["104.16.", "Cloudflare"], ["104.17.", "Cloudflare"], ["104.18.", "Cloudflare"], ["157.240.", "Meta"], ["31.13.", "Meta"],
    ["142.250.", "Google"], ["172.217.", "Google"], ["216.58.", "Google"], ["142.251.", "Google"], ["13.107.", "Microsoft"],
    ["20.", "Microsoft"], ["52.", "Amazon AWS"], ["54.", "Amazon AWS"], ["3.", "Amazon AWS"], ["35.", "Google Cloud"], ["34.", "Google Cloud"]];

  function orgOf(r) {
    for (const [re, name] of ORG_SUFFIX) if (r.host && re.test(r.host)) return name;
    if (r.scope === "private") return "Local network";
    if (r.scope === "cgnat") return "Tailscale / CGNAT";
    for (const [pre, name] of ORG_NET) if (r.ip.startsWith(pre)) return name;
    if (r.host) { const p = r.host.split("."); return p.slice(-2).join("."); }
    return "Unknown";
  }

  function remoteLabel(r) { return r.host ? r.host.replace(/\.$/, "") : r.ip; }

  // ---------- formatting ----------
  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const bytes = n => { if (!n) return "0 B"; const u = ["B", "KB", "MB", "GB", "TB"]; const i = Math.min(4, Math.floor(Math.log(n) / Math.log(1024))); return (n / 1024 ** i).toFixed(i ? 1 : 0) + " " + u[i]; };
  const ago = t => { if (!t) return "never"; const s = Date.now() / 1000 - t; if (s < 60) return "just now"; if (s < 3600) return Math.floor(s / 60) + " min ago"; if (s < 86400) return Math.floor(s / 3600) + " h ago"; return Math.floor(s / 86400) + " d ago"; };
  const SEV = { high: "High", medium: "Medium", low: "Low", info: "Info" };

  // ---------- icons (24x24 stroke) ----------
  const ICON_PATHS = {
    router: "M4 14h16v5H4zM7 16.5h.01M10 16.5h.01M8 14l-2-6M16 14l2-6M9 8a4 4 0 0 1 6 0M7 5.5a7 7 0 0 1 10 0",
    this: "M4 5h16v10H4zM2 19h20M9 15l-1 4M15 15l1 4",
    computer: "M4 5h16v10H4zM2 19h20",
    phone: "M8 2h8a1 1 0 0 1 1 1v18a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1zM11 18h2",
    tv: "M3 6h18v11H3zM8 21h8M12 17v4",
    speaker: "M6 3h12v18H6zM12 14m-3 0a3 3 0 1 0 6 0a3 3 0 1 0-6 0M12 7h.01",
    printer: "M6 9V3h12v6M6 18H4v-8h16v8h-2M7 14h10v7H7z",
    camera: "M3 8h12v8H3zM15 11l6-3v8l-6-3M7 12h.01",
    homekit: "M3 11l9-7 9 7M5 10v10h14V10M10 20v-5h4v5",
    nas: "M4 3h16v6H4zM4 9h16v6H4zM4 15h16v6H4zM8 6h.01M8 12h.01M8 18h.01",
    pi: "M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4",
    apple: "M15 4c-1 .2-2 1-2.4 2M12 7c-2-1-6-1-6 4 0 4 3 9 5 8 1-.5 1-.5 2 0 2 1 5-4 5-8 0-5-4-5-6-4z",
    unknown: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM9.5 9a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6V14M12 17h.01",
    globe: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM3 12h18M12 3c2.5 2.5 3.5 5.5 3.5 9s-1 6.5-3.5 9c-2.5-2.5-3.5-5.5-3.5-9s1-6.5 3.5-9z",
    process: "M12 2l9 5v10l-9 5-9-5V7zM12 12l9-5M12 12v10M12 12L3 7",
    port: "M5 12h14M12 5v14M8 8h8v8H8z",
    shield: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z",
    dns: "M4 6h16M4 12h16M4 18h10M18 16l2 2-2 2",
  };
  const icon = (k, size = 18, extra = "") =>
    `<svg ${extra} width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="${ICON_PATHS[k] || ICON_PATHS.unknown}"/></svg>`;

  // ---------- derived ----------
  function processes(s) {
    const map = {};
    const get = (name, pid) => map[name] ??= { name, pids: new Set(), listening: [], connections: [], remotes: new Set(), exe: "" };
    s.listening.forEach(l => { const p = get(l.process, l.pid); p.pids.add(l.pid); p.listening.push(l); p.exe ||= l.exe; });
    s.connections.forEach(c => { const p = get(c.process, c.pid); p.pids.add(c.pid); p.connections.push(c); if (c.scope !== "loopback") p.remotes.add(c.rip); p.exe ||= c.exe; });
    return Object.values(map).map(p => ({ ...p, pids: [...p.pids], remotes: [...p.remotes] }));
  }

  function stats(s) {
    const exposed = new Set(s.listening.filter(l => l.exposed && l.proto === "tcp").map(l => l.port));
    return {
      devices: s.devices.length,
      listening: new Set(s.listening.map(l => l.proto + l.port)).size,
      exposed: exposed.size,
      connections: s.connections.filter(c => c.status === "ESTABLISHED").length,
      remotes: s.remotes.filter(r => r.scope === "public").length,
      high: s.findings.filter(f => f.severity === "high").length,
      medium: s.findings.filter(f => f.severity === "medium").length,
      low: s.findings.filter(f => f.severity === "low").length,
    };
  }

  // Plain-English lines for the learning panel.
  function narrate(s) {
    const out = [];
    const procs = processes(s).filter(p => p.remotes.length).sort((a, b) => b.remotes.length - a.remotes.length);
    for (const p of procs.slice(0, 8)) {
      const rs = p.remotes.map(ip => s.remotes.find(r => r.ip === ip)).filter(Boolean);
      const orgs = [...new Set(rs.map(orgOf))].filter(o => o !== "Unknown");
      // Remote ports above 49151 are the other side's temporary port: those are incoming connections, not services.
      const ports = [...new Set(p.connections.map(c => c.rport))].filter(pt => pt < 49152);
      const incoming = p.connections.filter(c => c.rport >= 49152).length;
      const portTxt = ports.slice(0, 3).map(pt => `${pt} (${learn?.ports?.[pt]?.name || "port " + pt})`).join(", ");
      const orgTxt = orgs.length ? ` run by ${esc(orgs.slice(0, 3).join(", "))}${orgs.length > 3 ? " and others" : ""}` : "";
      out.push(`<b>${esc(p.name)}</b> has ${p.connections.length} connection${p.connections.length > 1 ? "s" : ""} with ${rs.length} host${rs.length > 1 ? "s" : ""}${orgTxt}${portTxt ? `, on ${esc(portTxt)}` : ""}${incoming ? `; ${incoming} of them are incoming` : ""}.`);
    }
    const exp = s.listening.filter(l => l.exposed && l.proto === "tcp");
    const expProcs = [...new Set(exp.map(l => l.process))];
    if (expProcs.length) out.push(`${expProcs.length} program${expProcs.length > 1 ? "s accept" : " accepts"} connections from other devices: ${expProcs.slice(0, 6).map(esc).map(x => `<b>${x}</b>`).join(", ")}${expProcs.length > 6 ? "…" : ""}.`);
    const kinds = {};
    s.devices.forEach(d => kinds[d.kind_label] = (kinds[d.kind_label] || 0) + 1);
    out.push(`Your network has ${s.devices.length} device${s.devices.length === 1 ? "" : "s"}: ${Object.entries(kinds).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${n} ${esc(k.toLowerCase())}`).join(", ")}.`);
    if (s.pihole?.summary) out.push(`Pi-hole answered ${s.pihole.summary.total.toLocaleString()} DNS lookups today and blocked ${s.pihole.summary.percent_blocked}% of them.`);
    return out;
  }

  // ---------- detail renderers (shared HTML; each mockup styles .vn-detail) ----------
  function portChip(p, extra = "") {
    const info = p.info || learn?.ports?.[p.port] || {};
    const r = info.risk || 0;
    return `<span class="vn-chip risk${r}" title="${esc(info.about || "")}${info.risk_note ? "\n\n" + esc(info.risk_note) : ""}">${p.port}<small>${esc(info.name || "")}</small>${extra}</span>`;
  }

  function learnBlock(key) {
    const t = learn?.glossary?.[key];
    return t ? `<div class="vn-learn">${icon("dns", 14)}<span><b>${esc(key.replace("_", " "))}</b>: ${esc(t)}</span></div>` : "";
  }

  function findingList(list) {
    if (!list?.length) return `<p class="vn-muted">No issues found${"" }.</p>`;
    return list.map(f => `<div class="vn-finding sev-${f.severity}"><span class="vn-sev">${SEV[f.severity]}</span><div><b>${esc(f.title)}</b><p>${esc(f.detail)}</p></div></div>`).join("");
  }

  function deviceDetail(d, s) {
    const rows = [
      ["Status", d.online === false ? `offline, last seen ${ago(d.last_seen)}` : d.is_new ? "online · new since your baseline" : "online"],
      ["IP address", d.ip + (d.previous_ips?.length ? ` (was ${d.previous_ips.join(", ")})` : "")], ["MAC", d.mac ? d.mac + (d.mac_random ? " (private / randomized)" : "") : "unknown"],
      ["Vendor", d.vendor || (d.mac_random ? "hidden by private MAC" : "unknown")], ["Type", d.kind_label],
      ["Reverse DNS", d.rdns], ["Bonjour names", (d.names || []).join(", ")],
      ["Model", d.mdns_txt?.model || d.mdns_txt?.md || d.mdns_txt?.am || d.upnp?.model],
      ["UPnP", d.upnp ? [d.upnp.friendly_name, d.upnp.manufacturer, d.upnp.server].filter(Boolean).join(" · ") : ""],
      ["Ping", d.rtt_ms ? `${d.rtt_ms} ms (TTL ${d.ttl ?? "?"})` : ""], ["First seen", d.first_seen ? ago(d.first_seen) : ""],
      ["Port scan", d.scanned ? ago(d.scanned) : "not scanned yet"],
    ].filter(r => r[1]);
    const svc = (d.services || []).map(x => `<span class="vn-tag">${esc(x)}</span>`).join("");
    const ports = (d.open_ports || []).map(p => portChip(p)).join("");
    const portDetail = (d.open_ports || []).filter(p => p.banner || p.http?.server).map(p =>
      `<div class="vn-kv"><span>${p.port}</span><code>${esc(p.banner || p.http.server)}</code></div>`).join("");
    const dns = (d.pihole_domains || []).map(([dom, n, blocked]) => `<div class="vn-dns ${blocked ? "blocked" : ""}"><span>${esc(dom)}</span><b>${n}</b></div>`).join("");
    const nm = s.nmap?.[d.ip];
    return `<div class="vn-detail">
      <div class="vn-detail-head">${icon(d.kind, 28)}<div><h2>${esc(d.display_name)}</h2><p>${esc(d.kind_label)} · ${esc(d.ip)}</p></div></div>
      <div class="vn-actions">
        <button data-act="scan" data-ip="${esc(d.ip)}">${d.scanned ? "Rescan ports" : "Scan ports"}</button>
        ${d.is_new ? `<button data-act="ack" data-ip="${esc(d.ip)}">Mark as known</button>` : ""}
        ${s.config.nmap ? `<button data-act="nmap" data-ip="${esc(d.ip)}">Deep scan (nmap + CVEs)</button>` : `<button disabled title="Install nmap (brew install nmap / nmap.org) to enable CVE lookups">nmap not installed</button>`}
      </div>
      <section><h3>Identity</h3>${rows.map(([k, v]) => `<div class="vn-kv"><span>${k}</span><b>${esc(v)}</b></div>`).join("")}
      ${d.mac_random ? learnBlock("RANDOM_MAC") : learnBlock("MAC")}</section>
      ${svc ? `<section><h3>Announced services (mDNS)</h3><div class="vn-tags">${svc}</div>${learnBlock("mDNS")}</section>` : ""}
      <section><h3>Open ports</h3>${ports ? `<div class="vn-chips">${ports}</div>${portDetail}` : `<p class="vn-muted">${d.scanned ? "No common ports open." : "Run a port scan to see what this device exposes."}</p>`}</section>
      <section><h3>Security findings</h3>${findingList(d.findings)}</section>
      ${dns ? `<section><h3>DNS lookups via Pi-hole</h3><p class="vn-muted">${(d.pihole_queries || 0).toLocaleString()} queries. Red = blocked.</p><div class="vn-dnslist">${dns}</div></section>` : ""}
      ${nm ? `<section><h3>nmap ${ago(nm.time)}</h3><pre class="vn-pre">${esc(nm.output || "running…")}</pre></section>` : ""}
    </div>`;
  }

  function processDetail(p, s) {
    const listen = p.listening.map(l => `<div class="vn-kv"><span>${l.proto.toUpperCase()} ${esc(l.ip)}:${l.port}</span><b>${l.exposed ? "reachable from network" : "this computer only"}</b></div>`).join("");
    const conns = p.connections.slice(0, 60).map(c => {
      const r = s.remotes.find(x => x.ip === c.rip) || { ip: c.rip, host: c.rhost, scope: c.scope };
      return `<div class="vn-kv"><span>${esc(remoteLabel(r))}:${c.rport}</span><b>${esc(orgOf(r))} · ${esc(c.status)}</b></div>`;
    }).join("");
    return `<div class="vn-detail">
      <div class="vn-detail-head">${icon("process", 28)}<div><h2>${esc(p.name)}</h2><p>PID ${p.pids.join(", ")}</p></div></div>
      ${p.exe ? `<section><h3>Program</h3><code class="vn-code">${esc(p.exe)}</code></section>` : ""}
      ${listen ? `<section><h3>Listening</h3>${listen}${learnBlock("LISTEN")}</section>` : ""}
      ${conns ? `<section><h3>Connections (${p.connections.length})</h3>${conns}${learnBlock("ESTABLISHED")}</section>` : ""}
    </div>`;
  }

  function remoteDetail(r, s) {
    const conns = s.connections.filter(c => c.rip === r.ip);
    return `<div class="vn-detail">
      <div class="vn-detail-head">${icon("globe", 28)}<div><h2>${esc(remoteLabel(r))}</h2><p>${esc(orgOf(r))} · ${esc(r.ip)} · ${esc(r.scope)}</p></div></div>
      <section><h3>Ports</h3><div class="vn-chips">${r.ports.map(p => portChip({ port: p })).join("")}</div></section>
      <section><h3>Who on this computer talks to it</h3>${conns.map(c => `<div class="vn-kv"><span>${esc(c.process)} (PID ${c.pid})</span><b>:${c.lport} → :${c.rport} ${esc(c.status)}</b></div>`).join("")}</section>
      <section><h3>Learn</h3>${r.scope === "public" ? `<p class="vn-muted">A public internet address. The name comes from reverse DNS, which the owner of the IP controls; the organisation is a best guess from that name or the IP range.</p>` : learnBlock("ARP")}</section>
    </div>`;
  }

  function portDetail(port, s) {
    const info = learn?.ports?.[port] || { name: "Unknown" };
    const local = s.listening.filter(l => l.port === port);
    const remote = s.devices.filter(d => (d.open_ports || []).some(p => p.port === port));
    return `<div class="vn-detail">
      <div class="vn-detail-head">${icon("port", 28)}<div><h2>Port ${port}</h2><p>${esc(info.name)}</p></div></div>
      <section><h3>What it is</h3><p>${esc(info.about || "No well-known service is registered for this port.")}</p>${info.risk_note ? `<div class="vn-finding sev-${info.risk >= 3 ? "high" : "medium"}"><span class="vn-sev">Why it matters</span><div><p>${esc(info.risk_note)}</p></div></div>` : ""}</section>
      ${local.length ? `<section><h3>On this computer</h3>${local.map(l => `<div class="vn-kv"><span>${esc(l.process)}</span><b>${l.proto} ${esc(l.ip)} ${l.exposed ? "(network)" : "(local only)"}</b></div>`).join("")}</section>` : ""}
      ${remote.length ? `<section><h3>Open on devices</h3>${remote.map(d => `<div class="vn-kv"><span>${esc(d.display_name)}</span><b>${esc(d.ip)}</b></div>`).join("")}</section>` : ""}
    </div>`;
  }

  function piholeDetail(s) {
    const p = s.pihole;
    if (!p) return `<div class="vn-detail"><div class="vn-detail-head">${icon("dns", 28)}<div><h2>Pi-hole</h2><p>Not connected</p></div></div>
      <p>${s.pihole_error ? esc(s.pihole_error) : "Connect a Pi-hole to see which device looks up which domain."}</p>${learnBlock("PIHOLE")}
      <div class="vn-actions"><button data-act="pihole">Connect Pi-hole</button></div></div>`;
    const bar = (rows, cls) => { const max = Math.max(1, ...rows.map(r => r.count)); return rows.slice(0, 12).map(r =>
      `<div class="vn-bar ${cls}"><i style="width:${(100 * r.count / max).toFixed(1)}%"></i><span>${esc(r.domain || r.name || r.ip)}</span><b>${r.count.toLocaleString()}</b></div>`).join(""); };
    const clients = p.clients.map(c => ({ ...c, name: s.byIp[c.ip]?.display_name || c.name || c.ip }));
    return `<div class="vn-detail">
      <div class="vn-detail-head">${icon("dns", 28)}<div><h2>Pi-hole${p.demo ? " (demo)" : ""}</h2><p>v${p.version} · updated ${ago(p.fetched)}</p></div></div>
      <section><div class="vn-kv"><span>Queries today</span><b>${p.summary.total.toLocaleString()}</b></div>
      <div class="vn-kv"><span>Blocked</span><b>${p.summary.blocked.toLocaleString()} (${p.summary.percent_blocked}%)</b></div>
      <div class="vn-kv"><span>Active clients</span><b>${p.summary.clients}</b></div>
      <div class="vn-kv"><span>Domains on blocklists</span><b>${(p.summary.gravity || 0).toLocaleString()}</b></div>${learnBlock("PIHOLE")}</section>
      <section><h3>Busiest devices</h3>${bar(clients, "")}</section>
      <section><h3>Top blocked domains</h3>${bar(p.top_blocked, "blocked")}</section>
      <section><h3>Top allowed domains</h3>${bar(p.top_domains, "")}</section>
      <div class="vn-actions"><button data-act="pihole">Pi-hole settings</button></div>
    </div>`;
  }

  // Wire buttons inside a rendered detail panel.
  function bindActions(root) {
    root.querySelectorAll("[data-act]").forEach(b => b.onclick = () => {
      b.disabled = true; b.textContent = "Started…";
      if (b.dataset.act === "scan") scan([b.dataset.ip]);
      if (b.dataset.act === "nmap") nmap(b.dataset.ip);
      if (b.dataset.act === "ack") ack([b.dataset.ip]);
      if (b.dataset.act === "pihole") { b.disabled = false; b.textContent = "Pi-hole settings"; piholeDialog(); }
    });
  }

  // ---------- Pi-hole settings dialog ----------
  function piholeDialog() {
    let dlg = document.getElementById("vn-pihole");
    if (!dlg) {
      dlg = document.createElement("dialog");
      dlg.id = "vn-pihole";
      dlg.className = "vn-dialog";
      dlg.innerHTML = `<form method="dialog">
        <h2>Connect Pi-hole</h2>
        <p>Pi-hole sees every DNS lookup on your network, so it can show which device talks to which domain. Works with Pi-hole v6 (password or app password) and v5 (API token).</p>
        <label>Address<input name="url" placeholder="http://192.168.1.2 or http://pi.hole"></label>
        <label>Password / app password / API token<input name="pw" type="password" placeholder="leave empty to keep the saved one"></label>
        <p class="vn-muted">Saved only in config.json in the app folder on this computer.</p>
        <p class="vn-msg"></p>
        <menu><button value="cancel" formnovalidate>Close</button><button value="save" class="primary">Save &amp; test</button></menu>
      </form>`;
      document.body.appendChild(dlg);
      dlg.querySelector("form").addEventListener("submit", async e => {
        if (e.submitter?.value !== "save") return;
        e.preventDefault();
        const f = e.target;
        const msg = f.querySelector(".vn-msg");
        msg.textContent = "Testing…";
        const body = { pihole_url: f.url.value };
        if (f.pw.value) body.pihole_password = f.pw.value;
        const r = await api("/api/config", body);
        msg.textContent = r.ok ? "Connected." : (r.error || "Saved, but Pi-hole did not answer.");
        if (r.ok) { refresh(); setTimeout(() => dlg.close(), 700); }
      });
    }
    dlg.querySelector("[name=url]").value = snap?.config?.pihole_url || "";
    dlg.querySelector(".vn-msg").textContent = snap?.pihole_error || "";
    dlg.showModal();
  }

  function jobText(s) {
    const j = Object.entries(s.jobs || {}).find(([, j]) => j.state === "running");
    return j ? `${j[0]}: ${j[1].msg} (${j[1].pct}%)` : "";
  }

  const fmtRate = bps => bytes(bps) + "/s";
  // Every view links to the others; keep this list in sync with static/index.html.
  const VIEWS = [["constellation.html", "Constellation"], ["console.html", "Console"], ["orbit.html", "Orbit"], ["pulse.html", "Pulse"], ["flow.html", "Flow"]];
  const viewLinks = cur => VIEWS.map(([f, n]) => `<a href="${f}"${f === cur ? ' aria-current="page"' : ""}>${n}</a>`).join("");

  return { start, refresh, discover, scan, nmap, api, ack, history, fmtRate, VIEWS, viewLinks, orgOf, remoteLabel, esc, bytes, ago, icon, processes, stats, narrate,
    deviceDetail, processDetail, remoteDetail, portDetail, piholeDetail, ICON_PATHS, portChip, findingList, learnBlock, bindActions, piholeDialog, jobText,
    get snap() { return snap; }, get learn() { return learn; }, SEV };
})();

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

  let catalog = null;
  async function start(fn) {
    listeners.push(fn);
    [learn, catalog] = await Promise.all([api("/api/learn"), api("/api/catalog")]);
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
    if (r?.org) return r.org;
    const known = snap?.remotes?.find(x => x.ip === (r?.ip || r?.rip));
    if (known?.org) return known.org;
    r = { ip: r?.ip || r?.rip || "", host: r?.host || r?.rhost || "", scope: r?.scope };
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
    const rank = l => LEVELS.indexOf(l || "ok");
    return Object.values(map).map(p => {
      const level = [...p.connections, ...p.listening].reduce((w, x) => rank(x.assess?.level) > rank(w) ? x.assess.level : w, "ok");
      return { ...p, pids: [...p.pids], remotes: [...p.remotes], entry: s.proc_catalog?.[p.name] || null, level };
    });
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


  // ---------- field guide: verdicts, identity, how to stop ----------
  const LEVELS = ["ok", "info", "caution", "danger"];
  const LEVEL_LABEL = { ok: "Looks normal", info: "Worth a look", caution: "Check you set this up", danger: "Looks dangerous" };
  const verdictBadge = level => `<span class="vn-verdict v-${level || "ok"}">${LEVEL_LABEL[level || "ok"]}</span>`;
  function verdictBlock(assess) {
    if (!assess) return "";
    return `<div class="vn-verdict-box v-${assess.level}">${verdictBadge(assess.level)}<ul>${assess.reasons.map(r => `<li class="v-${r.level}">${esc(r.text)}</li>`).join("")}</ul></div>`;
  }
  function mergeAssess(list) {
    const reasons = new Map();
    let level = "ok";
    list.filter(Boolean).forEach(a => { if (LEVELS.indexOf(a.level) > LEVELS.indexOf(level)) level = a.level; a.reasons.forEach(r => reasons.set(r.text, r)); });
    const rs = [...reasons.values()].sort((x, y) => LEVELS.indexOf(y.level) - LEVELS.indexOf(x.level));
    return { level, reasons: level === "ok" ? rs.slice(0, 1) : rs.filter(r => r.level !== "ok") };
  }
  const platform = s => /windows/i.test(s.host.os) ? "win" : /darwin/i.test(s.host.os) ? "mac" : "linux";
  // How to give the app full visibility: macOS and Linux need root, Windows needs an elevated process.
  const elevate = s => platform(s) === "win" ? "run it as administrator" : "run it with sudo";

  function whatIsBlock(e, rawName) {
    if (!e) return `<section><h3>What is this?</h3><p>${esc(rawName)} is not in the field guide yet. Check who signed it and where it runs from (below); a well-known vendor signature and a normal install folder usually settle it. Searching the exact program path also helps.</p></section>`;
    return `<section><h3>What is this?</h3>
      <p><b>${esc(e.title)}</b>${e.vendor ? ` by ${esc(e.vendor)}` : ""} <span class="vn-tag">${esc(e.category_label)}</span></p>
      <p>${esc(e.what)}</p>
      ${e.network ? `<p><b>Why it uses the network:</b> ${esc(e.network)}</p>` : ""}
      ${e.expect?.length ? `<p class="vn-muted">Normally talks to: ${e.expect.map(esc).join(", ")}</p>` : ""}
      ${e.watch ? `<div class="vn-learn">${icon("shield", 14)}<span><b>Red flag:</b> ${esc(e.watch)}</span></div>` : ""}
    </section>`;
  }

  function controlBlock(s, e, exe, host) {
    const pf = platform(s), name = e?.title || "this program";
    const generic = {
      mac: `<p>macOS's built-in firewall only filters <i>incoming</i> connections (System Settings > Network > Firewall > Options). To block or allow an app's <i>outgoing</i> traffic, use an app firewall such as LuLu (free, objective-see.org) or Little Snitch. To stop it starting with your Mac: System Settings > General > Login Items & Extensions.</p>`,
      win: `<p>Block its outgoing traffic with a Windows Defender Firewall rule (PowerShell as administrator):</p><code class="vn-code">New-NetFirewallRule -DisplayName "Block ${esc(name)}" -Direction Outbound -Action Block -Program "${esc(exe || "C:\\path\\to\\program.exe")}"</code><p class="vn-muted">Undo with <code>Remove-NetFirewallRule -DisplayName "Block ${esc(name)}"</code>. Startup apps: Settings > Apps > Startup.</p>`,
      linux: `<p>Per-app outgoing rules need an app firewall such as OpenSnitch; ufw and nftables filter by address and port.</p>`,
    }[pf];
    const pihole = host ? `<p>To block <b>${esc(host.replace(/\.$/, ""))}</b> for every device on your network, add the domain to Pi-hole's deny list (Pi-hole > Domains). Reverse-DNS names of cloud and CDN servers are often generic; block the domain the app looks up, which Pi-hole's query log shows.</p>` : "";
    return `<section><h3>How to stop or allow it</h3>${e?.control ? `<p>${esc(e.control)}</p>` : ""}${generic}${pihole}</section>`;
  }

  // Filled in after render by bindActions (needs a round trip to the server).
  const identityBlock = pid => pid ? `<section><h3>Who made it</h3><div data-procinfo="${pid}"><p class="vn-muted">Checking signature and parent process…</p></div></section>` : "";
  function renderProcInfo(i) {
    if (i.error) return `<p class="vn-muted">${esc(i.error)}</p>`;
    const sig = i.signature || {};
    const lvl = !sig.known ? "info" : !sig.signed ? "caution" : sig.adhoc ? "info" : "ok";
    return `<div class="vn-verdict-box v-${lvl}"><ul><li class="v-${lvl}">${esc(sig.summary || "Signature not checked on this platform.")}</li></ul></div>
      ${i.exe ? `<div class="vn-kv"><span>Program file</span></div><code class="vn-code">${esc(i.exe)}</code>` : ""}
      ${i.cmdline && i.cmdline !== i.exe ? `<div class="vn-kv"><span>Command line</span></div><code class="vn-code">${esc(i.cmdline)}</code>` : ""}
      <div class="vn-kv"><span>Started</span><b>${i.started ? new Date(i.started * 1000).toLocaleString() : "?"}</b></div>
      <div class="vn-kv"><span>Runs as</span><b>${esc(i.user || "?")}</b></div>
      ${i.parents?.length ? `<div class="vn-kv"><span>Started by</span><b>${i.parents.map(p => `${esc(p.name)} (${p.pid})`).join(" ← ")}</b></div>` : ""}`;
  }

  function externalLookups(ip) {
    const links = [["ipinfo.io", `https://ipinfo.io/${ip}`], ["bgp.he.net", `https://bgp.he.net/ip/${ip}`], ["AbuseIPDB", `https://www.abuseipdb.com/check/${ip}`],
      ["VirusTotal", `https://www.virustotal.com/gui/ip-address/${ip}`], ["Shodan", `https://www.shodan.io/host/${ip}`]];
    return `<p class="vn-muted">Open in a lookup site (sends this IP address to that site): ${links.map(([n, u]) => `<a href="${u}" target="_blank" rel="noopener noreferrer">${n}</a>`).join(" · ")}</p>`;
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
    // Each open port explained in place, so nobody has to look up what "554" means on a camera.
    const portDetail = (d.open_ports || []).map(p => {
      const i = p.info || learn?.ports?.[p.port] || {};
      const lvl = (i.risk || 0) >= 3 ? "danger" : i.risk === 2 ? "caution" : i.risk === 1 ? "info" : "ok";
      const seen = p.banner || p.http?.server;
      return `<div class="vn-portx"><div>${portChip(p)} ${verdictBadge(lvl)}</div><p>${esc(i.about || "No well-known service uses this port; it is specific to this device's software.")}</p>
        ${i.risk_note ? `<p class="v-${lvl}">${esc(i.risk_note)}</p>` : ""}${seen ? `<p class="vn-muted">Answered: <code>${esc(seen)}</code></p>` : ""}</div>`;
    }).join("");
    const dns = (d.pihole_domains || []).map(([dom, n, blocked]) => `<div class="vn-dns ${blocked ? "blocked" : ""}"><span>${esc(dom)}</span><b>${n}</b></div>`).join("");
    const nm = s.nmap?.[d.ip];
    return `<div class="vn-detail">
      <div class="vn-detail-head">${icon(d.kind, 28)}<div><h2>${esc(d.display_name)}</h2><p>${esc(d.kind_label)} · ${esc(d.ip)}</p></div></div>
      <div class="vn-actions">
        <button class="vn-ask" data-act="ask" data-ctx="device" data-id="${esc(d.ip)}">Ask AI</button>
        <button data-act="scan" data-ip="${esc(d.ip)}">${d.scanned ? "Rescan ports" : "Scan ports"}</button>
        ${d.is_new ? `<button data-act="ack" data-ip="${esc(d.ip)}">Mark as known</button>` : ""}
        ${s.config.nmap ? `<button data-act="nmap" data-ip="${esc(d.ip)}">Deep scan (nmap + CVEs)</button>` : `<button disabled title="Install nmap (brew install nmap / nmap.org) to enable CVE lookups">nmap not installed</button>`}
      </div>
      <section><h3>Identity</h3>${rows.map(([k, v]) => `<div class="vn-kv"><span>${k}</span><b>${esc(v)}</b></div>`).join("")}
      ${d.mac_random ? learnBlock("RANDOM_MAC") : learnBlock("MAC")}</section>
      ${svc ? `<section><h3>Announced services (mDNS)</h3><div class="vn-tags">${svc}</div>${learnBlock("mDNS")}</section>` : ""}
      <section><h3>Open ports</h3>${ports ? portDetail : `<p class="vn-muted">${d.scanned ? "No common ports open." : "Run a port scan to see what this device exposes."}</p>`}</section>
      <section><h3>Security findings</h3>${findingList(d.findings)}</section>
      ${dns ? `<section><h3>DNS lookups via Pi-hole</h3><p class="vn-muted">${(d.pihole_queries || 0).toLocaleString()} queries. Red = blocked.</p><div class="vn-dnslist">${dns}</div></section>` : ""}
      ${nm ? `<section><h3>nmap ${ago(nm.time)}</h3><pre class="vn-pre">${esc(nm.output || "running…")}</pre></section>` : ""}
    </div>`;
  }

  function processDetail(p, s) {
    const e = p.entry || s.proc_catalog?.[p.name];
    const overall = mergeAssess([...p.connections, ...p.listening].map(x => x.assess));
    const byOrg = {};
    p.connections.forEach(c => (byOrg[c.org || orgOf(c)] ??= []).push(c));
    const groups = Object.entries(byOrg).sort((a, b) => b[1].length - a[1].length).map(([org, cs]) => {
      const a = mergeAssess(cs.map(c => c.assess));
      const about = cs[0].org_about;
      const rows = cs.slice(0, 12).map(c => `<div class="vn-conn"><span>${esc(c.story || `${c.process} → ${c.rhost || c.rip}:${c.rport}`)}</span><small>${esc(c.rip)}:${c.rport} · ${esc(c.status)}</small></div>`).join("");
      return `<details class="vn-org"><summary>${verdictBadge(a.level)} <b>${esc(org)}</b> <span class="vn-muted">${cs.length} connection${cs.length > 1 ? "s" : ""}</span></summary>
        ${about ? `<p class="vn-muted">${esc(about)}</p>` : ""}${a.level !== "ok" ? verdictBlock(a) : ""}${rows}${cs.length > 12 ? `<p class="vn-muted">and ${cs.length - 12} more</p>` : ""}</details>`;
    }).join("");
    const listen = p.listening.map(l => `<div class="vn-portx"><div>${portChip(l)} <span class="vn-muted">${l.proto.toUpperCase()} ${esc(l.ip)}</span> ${verdictBadge(l.assess?.level)}</div>
      <p>${l.exposed ? "Other devices can connect to this port." : "Only programs on this computer can connect."} ${esc(l.info?.about || "")}</p></div>`).join("");
    const host = p.connections.find(c => c.rhost && c.scope === "public")?.rhost;
    return `<div class="vn-detail">
      <div class="vn-detail-head">${icon("process", 28)}<div><h2>${esc(e?.title || p.name)}</h2><p>${e && e.title !== p.name ? `process "${esc(p.name)}" · ` : ""}PID ${p.pids.join(", ")}</p></div></div>
      <div class="vn-actions"><button class="vn-ask" data-act="ask" data-ctx="process" data-id="${esc(p.name)}">Ask AI</button></div>
      ${verdictBlock(overall)}
      ${whatIsBlock(e, p.name)}
      ${identityBlock(p.pids[0])}
      ${groups ? `<section><h3>Where it connects (${p.connections.length})</h3>${groups}</section>` : ""}
      ${listen ? `<section><h3>Ports it listens on</h3>${listen}${learnBlock("LISTEN")}</section>` : ""}
      ${controlBlock(s, e, p.exe, host)}
    </div>`;
  }

  function remoteDetail(r, s) {
    const conns = s.connections.filter(c => c.rip === r.ip);
    const a = mergeAssess(conns.map(c => c.assess));
    const org = r.org || orgOf(r);
    const how = r.org_via ? `Identified from its ${esc(r.org_via)}.` : "Not identified yet.";
    const apps = {};
    conns.forEach(c => (apps[c.process] ??= []).push(c));
    const appRows = Object.entries(apps).map(([name, cs]) => {
      const e = s.proc_catalog?.[name];
      return `<div class="vn-conn" data-proc="${esc(name)}"><span><b>${esc(e?.title || name)}</b>${e ? ` <span class="vn-muted">(${esc(name)})</span>` : ""}: ${cs.length} connection${cs.length > 1 ? "s" : ""}, local port${cs.length > 1 ? "s" : ""} ${cs.slice(0, 4).map(c => c.lport).join(", ")}</span>${e?.what ? `<small>${esc(e.what)}</small>` : ""}</div>`;
    }).join("");
    const ports = r.ports.map(p => { const i = learn?.ports?.[p] || {}; const sus = catalog?.suspicious_ports?.[p];
      return `<div class="vn-portx"><div>${portChip({ port: p })}</div><p>${esc(i.about || (p >= 49152 ? "A temporary port on the other side: this is an incoming connection, or a peer-to-peer link." : "No well-known service uses this port."))}</p>${sus && r.scope === "public" ? `<p class="v-${sus.level}">${esc(sus.text)}</p>` : ""}</div>`; }).join("");
    return `<div class="vn-detail">
      <div class="vn-detail-head">${icon("globe", 28)}<div><h2>${esc(remoteLabel(r))}</h2><p>${esc(org)} · ${esc(r.ip)} · ${esc(r.scope)}</p></div></div>
      <div class="vn-actions"><button class="vn-ask" data-act="ask" data-ctx="remote" data-id="${esc(r.ip)}">Ask AI</button></div>
      ${verdictBlock(a)}
      <section><h3>Who runs this server</h3><p><b>${esc(org)}</b>. ${r.org_about ? esc(r.org_about) : ""}</p><p class="vn-muted">${how}${r.host ? ` Reverse DNS name: ${esc(r.host)}. The owner of the address sets that name, so treat it as a hint.` : " It has no reverse DNS name."}</p>
        ${r.scope === "public" ? `<div data-whois="${esc(r.ip)}"><div class="vn-actions"><button data-act="whois" data-ip="${esc(r.ip)}">Look up the owner (RDAP)</button></div><p class="vn-muted">Asks the regional internet registry who holds this address. Sends only the IP address.</p></div>${externalLookups(r.ip)}` : learnBlock(r.scope === "private" ? "ARP" : "GATEWAY")}</section>
      <section><h3>Which apps on this computer talk to it</h3>${appRows}</section>
      <section><h3>Ports</h3>${ports}</section>
      ${r.scope === "public" ? controlBlock(s, null, "", r.host) : ""}
    </div>`;
  }

  function portDetail(port, s) {
    const info = learn?.ports?.[port] || { name: "Unknown" };
    const local = s.listening.filter(l => l.port === port);
    const remote = s.devices.filter(d => (d.open_ports || []).some(p => p.port === port));
    const outgoing = s.connections.filter(c => c.rport === port && c.scope !== "loopback");
    const sus = catalog?.suspicious_ports?.[port];
    return `<div class="vn-detail">
      <div class="vn-detail-head">${icon("port", 28)}<div><h2>Port ${port}</h2><p>${esc(info.name)}</p></div></div>
      <div class="vn-actions"><button class="vn-ask" data-act="ask" data-ctx="port" data-id="${esc(port)}">Ask AI</button></div>
      <section><h3>What it is</h3><p>${esc(info.about || "No well-known service is registered for this port.")}</p>${info.risk_note ? `<div class="vn-finding sev-${info.risk >= 3 ? "high" : "medium"}"><span class="vn-sev">Why it matters</span><div><p>${esc(info.risk_note)}</p></div></div>` : ""}</section>
      ${local.length ? `<section><h3>On this computer</h3>${local.map(l => `<div class="vn-kv"><span>${esc(l.process)}</span><b>${l.proto} ${esc(l.ip)} ${l.exposed ? "(network)" : "(local only)"}</b></div>`).join("")}</section>` : ""}
      ${sus ? `<section><h3>If you see it going out to the internet</h3><p class="v-${sus.level}">${esc(sus.text)}</p></section>` : ""}
      ${outgoing.length ? `<section><h3>Connections to this port right now</h3>${outgoing.slice(0, 20).map(c => `<div class="vn-conn" data-proc="${esc(c.process)}"><span>${esc(c.story || c.process)}</span><small>${verdictBadge(c.assess?.level)}</small></div>`).join("")}</section>` : ""}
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
  const procCache = {};
  function bindActions(root) {
    root.querySelectorAll("[data-procinfo]").forEach(async el => {
      const pid = el.dataset.procinfo;
      const i = procCache[pid] ??= await api("/api/procinfo?pid=" + encodeURIComponent(pid)).catch(() => ({ error: "Lookup failed." }));
      el.innerHTML = renderProcInfo(i);
    });
    root.querySelectorAll("[data-whois]").forEach(el => { const hit = whoisCache[el.dataset.whois]; if (hit) el.innerHTML = renderWhois(hit); });
    root.querySelectorAll("[data-act=whois]").forEach(b => b.onclick = async () => {
      b.disabled = true; b.textContent = "Asking the registry…";
      const ip = b.dataset.ip;
      const res = whoisCache[ip] = await api("/api/whois", { ip });
      root.querySelectorAll(`[data-whois="${CSS.escape(ip)}"]`).forEach(el => el.innerHTML = renderWhois(res));
      refresh();
    });
    root.querySelectorAll(".vn-conn[data-proc]").forEach(el => el.onclick = () => {
      // Views that track their own selection listen for this; otherwise show the app in place.
      const ev = new CustomEvent("vn-open", { detail: { t: "process", id: el.dataset.proc }, cancelable: true });
      if (document.dispatchEvent(ev)) {
        const p = processes(snap).find(x => x.name === el.dataset.proc);
        if (p) { root.innerHTML = processDetail(p, snap); bindActions(root); }
      }
    });
    root.querySelectorAll("[data-act=ask]").forEach(b => b.onclick = () => askAI({ type: b.dataset.ctx, id: b.dataset.id }));
    root.querySelectorAll("[data-act]:not([data-act=whois]):not([data-act=ask])").forEach(b => b.onclick = () => {
      b.disabled = true; b.textContent = "Started…";
      if (b.dataset.act === "scan") scan([b.dataset.ip]);
      if (b.dataset.act === "nmap") nmap(b.dataset.ip);
      if (b.dataset.act === "ack") ack([b.dataset.ip]);
      if (b.dataset.act === "pihole") { b.disabled = false; b.textContent = "Pi-hole settings"; piholeDialog(); }
    });
  }


  // ---------- AI assistant (local model through an OpenAI-compatible server) ----------
  let aiState = { ctx: null, messages: [], busy: false, ctrl: null };
  function mdLite(t) {
    const inline = x => x.replace(/\*\*(.+?)\*\*/g, "<b>$1</b>").replace(/`([^`]+)`/g, "<code>$1</code>").replace(/(^|\s)\*(\S[^*]*?)\*(?=\s|$|[.,;:])/g, "$1<i>$2</i>");
    let html = "", list = false, code = null;
    for (const line of esc(t).split("\n")) {
      if (/^\s*```/.test(line)) {
        if (code === null) { if (list) { html += "</ul>"; list = false; } code = []; }
        else { html += `<pre class="vn-pre">${code.join("\n").trim()}</pre>`; code = null; }
        continue;
      }
      if (code !== null) { code.push(line); continue; }
      const li = line.match(/^\s*(?:[-*•]|\d+[.)])\s+(.*)/), h = line.match(/^\s*#{1,6}\s+(.*)/);
      if (li) { if (!list) { html += "<ul>"; list = true; } html += `<li>${inline(li[1])}</li>`; continue; }
      if (list) { html += "</ul>"; list = false; }
      if (h) html += `<h4>${inline(h[1])}</h4>`;
      else if (/^\s*(\*\*\*|---|___)\s*$/.test(line)) html += "<hr>";
      else if (line.trim()) html += `<p>${inline(line)}</p>`;
    }
    if (code !== null) html += `<pre class="vn-pre">${code.join("\n").trim()}</pre>`;
    return html + (list ? "</ul>" : "");
  }
  function aiDrawer() {
    let el = document.getElementById("vn-ai");
    if (el) return el;
    el = document.createElement("div");
    el.id = "vn-ai";
    el.className = "vn-ai";
    el.innerHTML = `<header><b>Ask AI</b><span class="vn-ai-model"></span><button class="vn-ai-gear" title="AI settings" aria-label="AI settings">${icon("process", 15)}</button><button class="vn-ai-x" aria-label="Close">×</button></header>
      <div class="vn-ai-log"></div>
      <form class="vn-ai-form"><input placeholder="Ask a follow-up…" autocomplete="off"><button>Send</button></form>
      <p class="vn-ai-note">Answers come from a model on this computer and only use the facts VisualNetwork collected. It can be wrong; the verdicts in the panels are the app's own rules.</p>`;
    document.body.appendChild(el);
    el.querySelector(".vn-ai-x").onclick = () => { aiState.ctrl?.abort(); el.classList.remove("open"); };
    el.querySelector(".vn-ai-gear").onclick = aiSettings;
    el.querySelector("form").onsubmit = e => {
      e.preventDefault();
      const i = el.querySelector("input"), q = i.value.trim();
      if (q && !aiState.busy) { i.value = ""; aiSend(q); }
    };
    return el;
  }
  function aiRender() {
    const log = aiDrawer().querySelector(".vn-ai-log");
    log.innerHTML = aiState.messages.map(m => m.role === "user" ? `<div class="vn-ai-q">${esc(m.content)}</div>`
      : `<div class="vn-ai-a">${m.error ? `<p class="v-danger">${esc(m.error)}</p>` : m.content ? mdLite(m.content)
        : `<p class="vn-muted">${m.thinking ? "Thinking…" : "Waiting for the model…"}</p>`}</div>`).join("");
    log.scrollTop = log.scrollHeight;
  }
  function askAI(ctx, question) {
    const el = aiDrawer();
    el.classList.add("open");
    aiState.ctrl?.abort();
    aiState = { ctx, messages: [], busy: false, ctrl: null };
    aiSend(question || null);
  }
  async function aiSend(question) {
    const el = aiDrawer();
    if (question) aiState.messages.push({ role: "user", content: question });
    const answer = { role: "assistant", content: "" };
    const history = aiState.messages.filter(m => !m.error).map(m => ({ role: m.role, content: m.content }));
    aiState.messages.push(answer);
    aiState.busy = true;
    aiRender();
    aiState.ctrl = new AbortController();
    try {
      const r = await fetch("/api/ai/chat", {
        method: "POST", signal: aiState.ctrl.signal,
        headers: { "Content-Type": "application/json", "X-VisualNetwork": "1" },
        body: JSON.stringify({ context: aiState.ctx, messages: history.length ? history : null }),
      });
      const reader = r.body.getReader(), dec = new TextDecoder();
      let buf = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let i;
        while ((i = buf.indexOf("\n\n")) >= 0) {
          const line = buf.slice(0, i).replace(/^data: ?/, "");
          buf = buf.slice(i + 2);
          let ev;
          try { ev = JSON.parse(line); } catch { continue; }
          if (ev.type === "start") {
            // The opening question is chosen by the server for the panel's context; show it as the user's.
            if (!question) aiState.messages.splice(aiState.messages.length - 1, 0, { role: "user", content: ev.question });
            el.querySelector(".vn-ai-model").textContent = ev.model ? `${ev.model} · ${ev.server}` : "";
          }
          if (ev.type === "text") answer.content += ev.text;
          if (ev.type === "thinking") answer.thinking = true;
          if (ev.type === "error") answer.error = ev.message;
          if (ev.type === "done" && ev.finish_reason === "length") answer.content += "\n\n*(Answer cut off at the length limit.)*";
          aiRender();
        }
      }
    } catch (e) {
      if (e.name !== "AbortError") { answer.error = "Could not reach VisualNetwork's server: " + e.message; aiRender(); }
    }
    aiState.busy = false;
  }
  async function aiSettings() {
    let dlg = document.getElementById("vn-ai-settings");
    if (!dlg) {
      dlg = document.createElement("dialog");
      dlg.id = "vn-ai-settings";
      dlg.className = "vn-dialog";
      document.body.appendChild(dlg);
    }
    dlg.innerHTML = `<form method="dialog"><h2>AI assistant</h2><p>Checking for local model servers…</p></form>`;
    dlg.showModal();
    const st = await api("/api/ai/status");
    const servers = st.detected.filter(x => x.up);
    const opts = servers.flatMap(sv => sv.models.map(m => `<option value="${esc(sv.base_url)}|${esc(m)}" ${st.model === m ? "selected" : ""}>${esc(m)}${sv.loaded.includes(m) ? " (loaded)" : ""} · ${esc(sv.name)}</option>`)).join("");
    dlg.innerHTML = `<form method="dialog">
      <h2>AI assistant</h2>
      <p>Uses a model running on this computer (LM Studio, Ollama or llama.cpp). Your network data does not leave the machine.</p>
      ${servers.length ? `<label>Model<select name="pick"><option value="">Automatic: whatever model is loaded in ${esc(servers[0].name)}</option>${opts}</select></label>`
        : `<p class="v-caution">No local model server is running. In LM Studio open the Developer tab and start the server (or run <code>lms server start</code>), or start Ollama.</p>`}
      <label>Custom OpenAI-compatible server URL (optional)<input name="base" placeholder="http://127.0.0.1:1234/v1" value="${esc(st.base_url || "")}"></label>
      <label style="display:flex;gap:8px;align-items:center"><input type="checkbox" name="think" ${st.think ? "checked" : ""} style="width:auto;margin:0">Let the model think before answering (much slower; can help larger models)</label>
      <p class="vn-muted">${st.active ? `Now using <b>${esc(st.active.model)}</b> on ${esc(st.active.server)}.` : esc(st.error || "")}</p>
      <menu><button value="cancel" formnovalidate>Close</button><button value="save" class="primary">Save</button></menu></form>`;
    dlg.querySelector("form").addEventListener("submit", async e => {
      if (e.submitter?.value !== "save") return;
      e.preventDefault();
      const f = e.target, pick = f.pick?.value || "";
      const [pb, pm] = pick ? pick.split("|") : ["", ""];
      await api("/api/config", { ai_base_url: f.base.value.trim() || pb, ai_model: pm, ai_think: f.think.checked });
      dlg.close();
    });
  }

  const whoisCache = {};
  function renderWhois(w) {
    if (w.error) return `<p class="vn-muted">${esc(w.error)}</p>`;
    return `<div class="vn-whois"><div class="vn-kv"><span>Registered to</span><b>${esc(w.org || "?")}</b></div>
      ${w.network_name ? `<div class="vn-kv"><span>Network name</span><b>${esc(w.network_name)}</b></div>` : ""}
      ${w.range ? `<div class="vn-kv"><span>Address block</span><b>${esc(w.range)}</b></div>` : ""}
      ${w.country ? `<div class="vn-kv"><span>Country</span><b>${esc(w.country)}</b></div>` : ""}
      ${w.abuse ? `<div class="vn-kv"><span>Abuse contact</span><b>${esc(w.abuse)}</b></div>` : ""}
      <p class="vn-muted">From ${esc(w.source)}. A cloud or hosting company here means the server is rented: the company runs the hardware, a customer runs the service.</p></div>`;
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
  const VIEWS = [["constellation.html", "Constellation"], ["console.html", "Console"], ["orbit.html", "Orbit"], ["pulse.html", "Pulse"], ["flow.html", "Flow"], ["guide.html", "Field Guide"]];
  const viewLinks = cur => VIEWS.map(([f, n]) => `<a href="${f}"${f === cur ? ' aria-current="page"' : ""}>${n}</a>`).join("");

  return { elevate, askAI, aiSettings, verdictBadge, verdictBlock, mergeAssess, whatIsBlock, controlBlock, LEVEL_LABEL, LEVELS, get catalog() { return catalog; },
    start, refresh, discover, scan, nmap, api, ack, history, fmtRate, VIEWS, viewLinks, orgOf, remoteLabel, esc, bytes, ago, icon, processes, stats, narrate,
    deviceDetail, processDetail, remoteDetail, portDetail, piholeDetail, ICON_PATHS, portChip, findingList, learnBlock, bindActions, piholeDialog, jobText,
    get snap() { return snap; }, get learn() { return learn; }, SEV };
})();

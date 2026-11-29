"""Local web server: serves the UI from ./static and a JSON API under /api."""
import json
import mimetypes
import os
import socketserver
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import ai, catalog, discover, local, lookups, paths, scan
from .history import SAMPLE_SECONDS, DemoTraffic, History
from .knowledge import GLOSSARY, PORTS
from .pihole import PiHole

STATIC = paths.STATIC
CONFIG_PATH = paths.CONFIG
DEVICES_PATH = paths.DEVICES


class State:
    def __init__(self, demo=False):
        self.demo = demo
        self.lock = threading.Lock()
        self.devices = {}
        self.discovery_note = None
        self.jobs = {}
        self.nmap = {}
        self.pihole = None
        self.pihole_error = None
        self.config = self._load_config()
        self._fw = (0, {})
        self._arp = (0, {})
        self._socks = (0, None)
        self.history = History()
        self.baseline = None   # when the first full discovery finished; devices first seen after it are "new"
        self.auto_discover_minutes = 0
        if demo:
            from . import demo as demo_mod
            self.demo_data = demo_mod.build()
            self.devices = self.demo_data["devices"]
            self.pihole = self.demo_data["pihole"]
            self.baseline = self.demo_data["baseline"]
            self.demo_traffic = DemoTraffic(self.demo_data)
        else:
            self._load_devices()

    # ---------- device memory ----------
    def _load_devices(self):
        try:
            with open(DEVICES_PATH) as f:
                data = json.load(f)
        except Exception:
            return
        self.baseline = data.get("baseline")
        for d in data.get("devices", []):
            d["online"] = False
            d.pop("findings", None)
            self.devices[d["ip"]] = d

    def save_devices(self):
        if self.demo:
            return
        with self.lock:
            data = {"baseline": self.baseline, "devices": list(self.devices.values())}
            os.makedirs(os.path.dirname(DEVICES_PATH), exist_ok=True)
            with open(DEVICES_PATH + ".tmp", "w") as f:
                json.dump(data, f, default=_json_default)
        os.replace(DEVICES_PATH + ".tmp", DEVICES_PATH)

    def ack(self, ips=None):
        with self.lock:
            for ip, d in self.devices.items():
                if ips is None or ip in ips:
                    d["acked"] = True
        self.save_devices()

    # ---------- background ----------
    def start_background(self, auto_discover_minutes=15):
        self.auto_discover_minutes = auto_discover_minutes if not self.demo else 0

        def sampler():
            while True:
                try:
                    if self.demo:
                        io = self.demo_traffic.step()
                        self.history.sample(self.demo_data["sockets"], io)
                    else:
                        socks = local.sockets()
                        self._socks = (time.time(), socks)
                        self.history.sample(socks)
                except Exception:
                    traceback.print_exc()
                time.sleep(SAMPLE_SECONDS)

        def discoverer():
            time.sleep(2)
            while self.auto_discover_minutes:
                self.start_job("discovery", self.run_discovery)
                time.sleep(self.auto_discover_minutes * 60)
        threading.Thread(target=sampler, daemon=True).start()
        if self.auto_discover_minutes:
            threading.Thread(target=discoverer, daemon=True).start()

    # ---------- config ----------
    def _load_config(self):
        try:
            with open(CONFIG_PATH) as f:
                return json.load(f)
        except Exception:
            return {"pihole_url": "", "pihole_password": ""}

    def save_config(self, updates):
        for k in ("pihole_url", "pihole_password", "ai_base_url", "ai_model"):
            if k in updates and updates[k] is not None:
                self.config[k] = str(updates[k]).strip()
        if "ai_think" in updates:
            self.config["ai_think"] = bool(updates["ai_think"])
        # The Pi-hole password lives only in this file on this machine.
        os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
        fd = os.open(CONFIG_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.config, f, indent=2)
        self.pihole = None
        self.pihole_error = None

    def public_config(self):
        return {"pihole_url": self.config.get("pihole_url", ""),
                "pihole_has_password": bool(self.config.get("pihole_password")),
                "nmap": scan.nmap_available(), "demo": self.demo, "oui_loaded": os.path.exists(discover.OUI_PATH)}

    # ---------- jobs ----------
    def start_job(self, name, fn):
        with self.lock:
            j = self.jobs.get(name)
            if j and j["state"] == "running":
                return False
            self.jobs[name] = {"state": "running", "msg": "Starting", "pct": 0, "started": time.time(), "error": None}

        def progress(msg, pct):
            self.jobs[name].update(msg=msg, pct=pct)

        def runner():
            try:
                fn(progress)
                self.jobs[name].update(state="done", pct=100, finished=time.time())
            except RuntimeError as e:
                if "interpreter shutdown" in str(e):
                    return  # the window closed while a job was running; nothing to report
                traceback.print_exc()
                self.jobs[name].update(state="error", error=str(e), finished=time.time())
            except Exception as e:
                traceback.print_exc()
                self.jobs[name].update(state="error", error=str(e), finished=time.time())
        threading.Thread(target=runner, daemon=True).start()
        return True

    def run_discovery(self, progress):
        host = local.host_info()
        self_ips = {a["ip"] for i in host["interfaces"] for a in i["ipv4"]}
        found, note = discover.discover(host["primary"], host["gateway"], self_ips, progress)
        now = time.time()
        if len([ip for ip in found if ip not in self_ips]) == 0:
            # Nothing answered: the network is down or the OS blocked us (macOS Local Network privacy).
            # Do not mark every device offline or set the "new device" baseline from an empty sweep.
            self.discovery_note = ("No devices answered the sweep. On macOS, check System Settings > Privacy & Security > "
                                   "Local Network and allow VisualNetwork (or your terminal), then press Discover devices.")
            self.history.add("discovery", "Discovery finished: no devices answered", count=0)
            return
        events = []
        with self.lock:
            by_mac = {d["mac"]: ip for ip, d in self.devices.items() if d.get("mac") and not d.get("mac_random")}
            for ip, dev in found.items():
                old = self.devices.get(ip)
                mac = dev.get("mac")
                if old and old.get("mac") and mac and old["mac"] != mac:
                    old = None  # DHCP gave this address to different hardware
                if mac and not dev.get("mac_random") and by_mac.get(mac, ip) != ip:
                    prev_ip = by_mac[mac]
                    moved = self.devices.pop(prev_ip, None)
                    old = old or moved
                    dev["previous_ips"] = sorted(set((moved or {}).get("previous_ips", [])) | {prev_ip})
                    events.append(("device_moved", f"{discover.best_name(dev)} moved from {prev_ip} to {ip}", ip))
                old = old or {}
                for k in ("open_ports", "scanned", "acked"):
                    if k in old:
                        dev[k] = old[k]
                dev.setdefault("open_ports", [])
                dev["first_seen"] = old.get("first_seen", now)
                dev["last_seen"] = now
                dev["online"] = True
                if not old and self.baseline:
                    events.append(("device_new", f"New device joined: {discover.best_name(dev)} ({ip})", ip))
                elif old and old.get("online") is False:
                    events.append(("device_online", f"{discover.best_name(dev)} ({ip}) came back online", ip))
                self.devices[ip] = dev
            for ip, d in self.devices.items():
                if ip not in found and not d.get("is_self") and d.get("online", True):
                    d["online"] = False
                    events.append(("device_offline", f"{discover.best_name(d)} ({ip}) went offline", ip))
            self.discovery_note = note
            if not self.baseline:
                self.baseline = now
        for type_, text, ip in events:
            self.history.add(type_, text, ip=ip)
        self.history.add("discovery", f"Discovery finished: {len(found)} devices answered", count=len(found))
        self.save_devices()

    def run_scan(self, targets, progress):
        targets = [t for t in targets if scan.allowed_target(t)]
        for i, ip in enumerate(targets):
            progress(f"Scanning {ip} ({i + 1}/{len(targets)})", int(100 * i / max(1, len(targets))))
            ports = scan.scan_host(ip)
            with self.lock:
                dev = self.devices.setdefault(ip, {"ip": ip, "mac": None, "names": [], "services": [], "seen": time.time()})
                dev["open_ports"] = ports
                dev["scanned"] = time.time()
            self.history.add("scan", f"Port scan of {ip}: {len(ports)} open ({', '.join(str(p['port']) for p in ports[:8]) or 'none'})",
                             ip=ip, ports=[p["port"] for p in ports])
        self.save_devices()

    def run_whois_unknown(self, progress):
        socks = self._socks[1] or local.sockets()
        annotate(socks)
        ips = sorted({c["rip"] for c in socks["connections"] if c["scope"] == "public" and c.get("org_via") != "known address range"
                      and not lookups.cached(c["rip"])})[:60]
        for i, ip in enumerate(ips):
            progress(f"Asking the internet registries who owns {ip} ({i + 1}/{len(ips)})", int(100 * i / max(1, len(ips))))
            lookups.whois(ip)
            time.sleep(0.4)  # registries rate-limit; stay well under it
        self.history.add("whois", f"Looked up the owners of {len(ips)} servers", count=len(ips))

    def run_nmap(self, ip, progress):
        progress(f"nmap -sV --script vulners {ip}", 10)
        self.nmap[ip] = {"output": scan.nmap_scan(ip), "time": time.time()}

    def refresh_pihole(self):
        url = self.config.get("pihole_url")
        if self.demo or not url:
            return
        try:
            self.pihole = PiHole(url, self.config.get("pihole_password")).snapshot()
            self.pihole_error = None
        except Exception as e:
            self.pihole_error = f"{type(e).__name__}: {e}"

    # ---------- snapshot ----------
    def _firewall(self):
        if time.time() - self._fw[0] > 60:
            self._fw = (time.time(), local.firewall_state())
        return self._fw[1]

    def _arp_now(self):
        if time.time() - self._arp[0] > 15:
            self._arp = (time.time(), discover.arp_table())
        return self._arp[1]

    def snapshot(self):
        if self.demo:
            host, socks = self.demo_data["host"], self.demo_data["sockets"]
        else:
            host = local.host_info()
            host["firewall"] = self._firewall()
            socks = self._socks[1] if time.time() - self._socks[0] < 2 else local.sockets()
            self._merge_arp(host)
            if self.config.get("pihole_url") and (not self.pihole or time.time() - self.pihole.get("fetched", 0) > 30):
                self.refresh_pihole()

        with self.lock:
            devices = [dict(d) for d in self.devices.values()]
        pi_clients = {c["ip"]: c for c in (self.pihole or {}).get("clients", [])}
        pi_queries = (self.pihole or {}).get("queries", [])
        for d in devices:
            c = pi_clients.get(d["ip"])
            if c:
                d["pihole_queries"] = c["count"]
                d["pihole_name"] = c["name"]
                doms = {}
                for q in pi_queries:
                    if q["client"] == d["ip"]:
                        doms.setdefault(q["domain"], [0, q["blocked"]])[0] += 1
                d["pihole_domains"] = sorted(([k, v[0], v[1]] for k, v in doms.items()), key=lambda x: -x[1])[:30]
            d["kind"], d["kind_label"] = discover.classify(d)
            d["display_name"] = discover.best_name(d)
            d.setdefault("online", True)
            d["is_new"] = bool(self.baseline and d.get("first_seen", 0) > self.baseline + 1 and not d.get("acked") and not d.get("is_self"))
        devices.sort(key=lambda d: tuple(int(x) for x in d["ip"].split(".")) if d["ip"].count(".") == 3 else (999,))

        findings = scan.findings_for_local(socks["listening"], host.get("firewall", {}))
        order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        for d in devices:
            d["findings"] = sorted(scan.findings_for_device(d), key=lambda f: order.get(f["severity"], 9))
            findings.extend(d["findings"])
        findings.sort(key=lambda f: order.get(f["severity"], 9))

        proc_catalog, proc_unknown = annotate(socks)
        return {
            "proc_catalog": proc_catalog, "proc_unknown": proc_unknown,
            "time": time.time(), "host": host, "listening": socks["listening"], "connections": socks["connections"],
            "visibility": {"complete": socks["complete"], "hidden_processes": socks["hidden_processes"]},
            "remotes": _remotes(socks["connections"]), "devices": devices, "discovery_note": self.discovery_note,
            "findings": findings, "jobs": self.jobs, "pihole": self.pihole, "pihole_error": self.pihole_error,
            "config": self.public_config(), "nmap": self.nmap, "baseline": self.baseline,
            "auto_discover_minutes": self.auto_discover_minutes,
        }

    def _merge_arp(self, host):
        """Between full discoveries, still show neighbours the OS already knows about."""
        prim = host.get("primary")
        if not prim:
            return
        import ipaddress
        net = ipaddress.ip_network(prim["cidr"], strict=False)
        now = time.time()
        with self.lock:
            for ip, mac in self._arp_now().items():
                if ipaddress.ip_address(ip) not in net:
                    continue
                d = self.devices.get(ip)
                if d:
                    d["arp_seen"] = now
                    d["is_self"] = d.get("is_self") or ip == prim["ip"]
                    continue
                if self.baseline:
                    self.history.add("device_new", f"New device in ARP table: {ip}", ip=ip)
                self.devices[ip] = {"ip": ip, "mac": mac, "mac_random": discover.mac_is_random(mac), "online": True, "last_seen": now,
                                    "vendor": discover.vendor_for(mac), "names": [], "services": [], "rdns": local.rdns(ip) or "",
                                    "is_gateway": ip == host.get("gateway"), "is_self": ip == prim["ip"], "alive": None,
                                    "seen": now, "first_seen": now, "arp_seen": now, "open_ports": [], "source": "arp"}
                if ip == prim["ip"]:
                    self.devices[ip]["names"] = [host["hostname"]]
            sip = prim["ip"]
            if sip not in self.devices:
                self.devices[sip] = {"ip": sip, "mac": prim.get("mac"), "mac_random": False, "vendor": None,
                                     "names": [host["hostname"]], "services": [], "rdns": "", "is_gateway": False,
                                     "is_self": True, "alive": True, "seen": now, "first_seen": now, "open_ports": []}


_match_cache = {}


def _match(name, exe):
    k = (name, exe or "")
    if k not in _match_cache:
        _match_cache[k] = catalog.match_process(name, exe or "")
    return _match_cache[k]


def annotate(socks):
    """Attach field-guide identity, organisation, a one-line story and a verdict to every socket."""
    registry = lookups.all_cached()
    procs, unknown = {}, set()
    for c in socks["connections"]:
        e = _match(c["process"], c.get("exe"))
        if c["scope"] == "loopback":
            org, about, via = "This computer", "A connection between two programs on this computer; it never leaves the machine.", ""
        elif c["scope"] in ("private", "link-local"):
            org, about, via = "Local network", "A device on your own network.", ""
        elif c["scope"] == "cgnat":
            org, about, via = catalog.identify_org(c["rip"], c.get("rhost"), registry.get(c["rip"]))
            if org == "Unknown":
                org, about, via = ("Private overlay network", "An address in 100.64.0.0/10: a Tailscale device, or your ISP's carrier-grade NAT.", "address range")
        else:
            org, about, via = catalog.identify_org(c["rip"], c.get("rhost"), registry.get(c["rip"]))
        c.update(cat=e["id"] if e else None, org=org, org_about=about, org_via=via,
                 story=catalog.describe_connection(c, e, org))
        c["assess"] = {"level": "ok", "reasons": [{"level": "ok", "text": "Stays on this computer."}]} if c["scope"] == "loopback" \
            else catalog.assess_connection(c, e, org)
        if e:
            procs[c["process"]] = catalog.entry_public(e)
        else:
            unknown.add(c["process"])
    for l in socks["listening"]:
        e = _match(l["process"], l.get("exe"))
        l["cat"] = e["id"] if e else None
        l["assess"] = catalog.assess_listen(l, e)
        if e:
            procs[l["process"]] = catalog.entry_public(e)
        else:
            unknown.add(l["process"])
    return procs, sorted(unknown)


def _remotes(connections):
    out = {}
    for c in connections:
        if c["scope"] == "loopback":
            continue
        r = out.setdefault(c["rip"], {"ip": c["rip"], "host": c.get("rhost") or "", "scope": c["scope"],
                                      "org": c.get("org", ""), "org_about": c.get("org_about", ""), "org_via": c.get("org_via", ""),
                                      "level": "ok", "ports": set(), "processes": set(), "count": 0, "states": set()})
        if catalog.LEVELS.index(c.get("assess", {}).get("level", "ok")) > catalog.LEVELS.index(r["level"]):
            r["level"] = c["assess"]["level"]
        r["count"] += 1
        r["ports"].add(c["rport"])
        r["processes"].add(c["process"])
        r["states"].add(c["status"])
        if c.get("rhost"):
            r["host"] = c["rhost"]
    res = []
    for r in out.values():
        r.update(ports=sorted(r["ports"]), processes=sorted(r["processes"]), states=sorted(r["states"]))
        res.append(r)
    return sorted(res, key=lambda r: -r["count"])


def make_handler(state, port):
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}

    class Handler(BaseHTTPRequestHandler):
        server_version = "VisualNetwork/0.1"

        def log_message(self, fmt, *args):
            pass

        def _guard(self):
            # Blocks DNS-rebinding: a hostile page cannot reach this server under its own hostname.
            if self.headers.get("Host") not in allowed_hosts:
                self._send(403, {"error": "bad host"})
                return False
            return True

        def _send(self, code, obj=None, body=None, ctype="application/json"):
            if body is None:
                body = json.dumps(obj, default=_json_default).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if not self._guard():
                return
            path = urlparse(self.path).path
            try:
                if path == "/api/snapshot":
                    return self._send(200, state.snapshot())
                if path == "/api/config":
                    return self._send(200, state.public_config())
                if path == "/api/history":
                    q = parse_qs(urlparse(self.path).query)
                    try:
                        since = float(q.get("since", ["0"])[0])
                    except ValueError:
                        since = 0
                    events, series = state.history.since(since)
                    return self._send(200, {"now": time.time(), "events": events, "series": series})
                if path == "/api/ai/status":
                    target, err = ai.resolve(state.config)
                    return self._send(200, {"base_url": state.config.get("ai_base_url", ""), "model": state.config.get("ai_model", ""), "think": bool(state.config.get("ai_think")),
                                            "detected": ai.detect_local(), "active": target and {"base_url": target[0], "model": target[1], "server": target[3]},
                                            "error": err})
                if path == "/api/catalog":
                    return self._send(200, catalog.catalog_public())
                if path == "/api/procinfo":
                    q = parse_qs(urlparse(self.path).query)
                    if state.demo:
                        return self._send(200, {"error": "Not available with demo data."})
                    return self._send(200, lookups.process_info(q.get("pid", ["0"])[0]))
                if path == "/api/learn":
                    return self._send(200, {"glossary": GLOSSARY, "ports": {p: {"name": v[0], "about": v[1], "risk_note": v[2], "risk": v[3]} for p, v in PORTS.items()}})
                return self._static(path)
            except Exception as e:
                traceback.print_exc()
                return self._send(500, {"error": str(e)})

        def do_POST(self):
            if not self._guard():
                return
            # Custom header forces a CORS preflight, which we never approve, so other sites cannot POST here.
            if self.headers.get("X-VisualNetwork") != "1":
                return self._send(403, {"error": "missing X-VisualNetwork header"})
            length = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(length) or b"{}") if length else {}
            except ValueError:
                return self._send(400, {"error": "bad json"})
            path = urlparse(self.path).path
            if state.demo and path in ("/api/discover", "/api/scan", "/api/nmap"):
                return self._send(200, {"started": False, "demo": True})
            if path == "/api/discover":
                return self._send(200, {"started": state.start_job("discovery", state.run_discovery)})
            if path == "/api/scan":
                targets = body.get("targets") or [d["ip"] for d in state.devices.values() if not d.get("is_self")]
                return self._send(200, {"started": state.start_job("scan", lambda p: state.run_scan(targets, p))})
            if path == "/api/nmap":
                ip = body.get("ip", "")
                if not scan.allowed_target(ip):
                    return self._send(400, {"error": "only private addresses can be scanned"})
                return self._send(200, {"started": state.start_job("nmap", lambda p: state.run_nmap(ip, p))})
            if path == "/api/ai/chat":
                return self._ai_chat(body)
            if path == "/api/whois":
                # POST (not GET) because it contacts an outside service; the custom header check above keeps other sites from triggering it.
                if state.demo:
                    return self._send(200, {"error": "Not available with demo data."})
                return self._send(200, lookups.whois(str(body.get("ip", ""))))
            if path == "/api/whois_unknown":
                if state.demo:
                    return self._send(200, {"started": False, "demo": True})
                return self._send(200, {"started": state.start_job("whois", state.run_whois_unknown)})
            if path == "/api/ack":
                ips = body.get("ips")
                state.ack(set(ips) if isinstance(ips, list) else None)
                return self._send(200, {"ok": True})
            if path == "/api/config":
                state.save_config(body)
                state.refresh_pihole()
                return self._send(200, {"ok": state.pihole_error is None, "error": state.pihole_error, **state.public_config()})
            return self._send(404, {"error": "not found"})

        def _ai_chat(self, body):
            target, err = ai.resolve(state.config)
            snap = state.snapshot()
            events, _ = state.history.since(time.time() - 1800)
            kind, facts = ai.build_facts(snap, body.get("context"), events, demo=state.demo)
            history = body.get("messages") or [{"role": "user", "content": ai.opening_question(kind)}]
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()

            def emit(obj):
                self.wfile.write(f"data: {json.dumps(obj)}\n\n".encode())
                self.wfile.flush()
            try:
                emit({"type": "start", "context": kind, "question": history[-1]["content"],
                      "model": target and target[1], "server": target and target[3]})
                if not target:
                    emit({"type": "error", "message": err})
                    return
                for typ, val in ai.stream_chat(target, facts, history, think=bool(state.config.get("ai_think"))):
                    emit({"type": typ, "text": val} if typ in ("text", "thinking") else
                         {"type": typ, "message": val} if typ == "error" else {"type": typ, **val})
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass  # the page closed the panel (Windows reports this as an aborted connection); stop reading from the model

        def _static(self, path):
            if path == "/":
                path = "/index.html"
            full = os.path.realpath(os.path.join(STATIC, path.lstrip("/")))
            if not full.startswith(os.path.realpath(STATIC) + os.sep) or not os.path.isfile(full):
                return self._send(404, {"error": "not found"})
            with open(full, "rb") as f:
                body = f.read()
            ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
            if ctype.startswith("text/") or ctype.endswith("javascript"):
                ctype += "; charset=utf-8"
            return self._send(200, body=body, ctype=ctype)

    return Handler


def _json_default(o):
    if isinstance(o, set):
        return sorted(o)
    return str(o)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):
        # HTTPServer.server_bind calls socket.getfqdn(), a reverse DNS lookup that can block for a long time
        # (seen in the packaged macOS app while the Local Network permission is pending). The name is unused.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def serve(port=8765, demo=False, auto_discover_minutes=15):
    state = State(demo=demo)
    state.start_background(auto_discover_minutes)
    httpd = Server(("127.0.0.1", port), make_handler(state, port))
    return httpd, state

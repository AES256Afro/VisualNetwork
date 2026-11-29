"""Port scan + risk checks for devices on your own LAN.

Plain TCP connect scan (no raw packets, no root). Banners are read where the service talks first,
and HTTP ports get a HEAD request so we can see the server software and whether it redirects to HTTPS.
If nmap is installed, a deeper per-host scan with `-sV --script vulners` can be run as well.
"""
import ipaddress
import re
import shutil
import socket
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor

from .knowledge import SCAN_PORTS, port_info

HTTP_PORTS = {80, 3000, 5000, 7000, 8000, 8008, 8080, 8123, 8888, 9000, 32400, 49152}
TLS_PORTS = {443, 5001, 8443}


def allowed_target(ip):
    """Only scan addresses on private networks. Scanning hosts you do not own is not what this tool is for."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_private or a.is_link_local or a in ipaddress.ip_network("100.64.0.0/10")


def probe(ip, port, timeout=0.7):
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return None
    result = {"port": port, "banner": "", "http": None}
    try:
        s.settimeout(1.0)
        if port in HTTP_PORTS:
            s.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: VisualNetwork\r\n\r\n".encode())
            result["http"] = _parse_http(s.recv(2048).decode("latin-1", "replace"))
        elif port in TLS_PORTS:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with ctx.wrap_socket(s, server_hostname=ip) as t:
                t.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                result["http"] = _parse_http(t.recv(2048).decode("latin-1", "replace"))
                result["tls"] = t.version()
        else:
            try:
                raw = s.recv(256).decode("latin-1", "replace")
                # Keep the readable greeting line; SSH servers send binary key-exchange data right after it.
                result["banner"] = "".join(ch for ch in raw.split("\n")[0] if ch.isprintable()).strip()[:200]
            except socket.timeout:
                pass
    except Exception:
        pass
    finally:
        try:
            s.close()
        except Exception:
            pass
    return result


def _parse_http(raw):
    if not raw.startswith("HTTP/"):
        return None
    lines = raw.split("\r\n")
    status = lines[0].split(" ", 2)
    headers = {}
    for l in lines[1:]:
        if ":" in l:
            k, v = l.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return {"status": int(status[1]) if len(status) > 1 and status[1].isdigit() else 0,
            "server": headers.get("server", ""), "location": headers.get("location", ""),
            "auth": headers.get("www-authenticate", "")}


def scan_host(ip, ports=SCAN_PORTS):
    with ThreadPoolExecutor(max_workers=48) as pool:
        hits = [r for r in pool.map(lambda p: probe(ip, p), ports) if r]
    for h in hits:
        h["info"] = port_info(h["port"])
    return sorted(hits, key=lambda h: h["port"])


def findings_for_device(dev):
    out = []
    ports = {p["port"]: p for p in dev.get("open_ports", [])}
    name = dev.get("display_name") or dev["ip"]

    def add(sev, title, detail, port=None):
        out.append({"severity": sev, "title": title, "detail": detail, "ip": dev["ip"], "device": name, "port": port})

    for port, p in ports.items():
        info = p["info"]
        banner = p.get("banner", "")
        if info["risk"] >= 3:
            add("high", f'{info["name"]} open on {name}', info["risk_note"] or info["about"], port)
        elif info["risk"] == 2 and port in (139, 445, 548, 2049) and dev.get("kind") in ("nas", "computer", "this"):
            add("info", f'{info["name"]} file sharing on {name}', f'Expected on a {dev.get("kind_label", "file server").lower()}. ' + info["risk_note"], port)
        elif info["risk"] == 2:
            add("medium", f'{info["name"]} reachable on {name}', info["risk_note"] or info["about"], port)
        http = p.get("http")
        if http and port in HTTP_PORTS and not (http.get("location", "").startswith("https")):
            if http.get("auth", "").lower().startswith("basic"):
                add("medium", f"Plain-HTTP Basic auth on {name}:{port}",
                    "The login page asks for a password over unencrypted HTTP. The password crosses the LAN in clear text.", port)
        if http and http.get("server"):
            m = re.search(r"(lighttpd|nginx|apache|boa|mini_httpd|goahead|micro_httpd)/?([\d.]*)", http["server"], re.I)
            if m and m.group(1).lower() in ("boa", "goahead", "mini_httpd", "micro_httpd"):
                add("medium", f"Embedded web server {m.group(0)} on {name}",
                    f"{m.group(1)} is a tiny web server used in cheap routers and cameras. Old versions have known remote exploits; check for firmware updates.", port)
        if banner:
            m = re.match(r"SSH-[\d.]+-OpenSSH_(\d+)\.(\d+)", banner)
            if m and (int(m.group(1)), int(m.group(2))) < (8, 0):
                add("medium", f"Old OpenSSH on {name}", f"Banner '{banner}'. OpenSSH before 8.0 has several published vulnerabilities.", port)
            if "dropbear" in banner.lower():
                add("low", f"Dropbear SSH on {name}", f"Banner '{banner}'. Embedded SSH server; make sure the device's default password was changed.", port)
    if 23 in ports and dev.get("kind") in ("camera", "homekit", "unknown", "router"):
        out[:] = [f for f in out if f["port"] != 23]
        add("high", f"Telnet on an IoT device ({name})", "Telnet on cameras and smart devices is the main way IoT botnets such as Mirai spread. Disable it or isolate the device.", 23)
    if dev.get("is_gateway") and (1900 in ports or 49152 in ports):
        add("low", "UPnP enabled on the router", "Any device on the LAN can ask the router to open ports to the internet. Turn UPnP off unless a game console or app needs it.", 1900)
    if dev.get("kind") == "unknown" and not dev.get("mac_random") and not dev.get("vendor"):
        add("info", f"Unidentified device {dev['ip']}", "No name, vendor or services were found. Check your router's client list to see what it is.")
    return out


def findings_for_local(listening, firewall):
    out = []
    if firewall.get("known") and not firewall.get("enabled"):
        out.append({"severity": "medium", "title": "Firewall is off on this computer",
                    "detail": "Every service listening on all interfaces below is reachable by every device on your network.", "ip": "this", "device": "This computer", "port": None})
    seen = set()
    for l in listening:
        if l["proto"] != "tcp" or not l["exposed"] or (l["process"], l["port"]) in seen:
            continue
        seen.add((l["process"], l["port"]))
        info = l["info"]
        if info["risk"] >= 2:
            out.append({"severity": "high" if info["risk"] >= 3 else "medium",
                        "title": f'{l["process"]} exposes {info["name"]} on port {l["port"]}',
                        "detail": f'Bound to {l["ip"]}, {_reach(l)}. {info["risk_note"]} If only this computer needs it, bind it to 127.0.0.1.',
                        "ip": "this", "device": "This computer", "port": l["port"]})
        elif l["port"] in (3000, 5173, 8000, 8080, 8888, 4200, 9000):
            out.append({"severity": "low", "title": f'Dev server {l["process"]} on port {l["port"]} is reachable from the LAN',
                        "detail": f'Bound to {l["ip"]}, {_reach(l)}. Dev servers rarely need to be visible to other devices.', "ip": "this", "device": "This computer", "port": l["port"]})
    return out


def _reach(l):
    return {"cgnat": "so devices on your Tailscale / VPN network can reach it",
            "public": "a public address, so the internet may reach it"}.get(l["bind_scope"], "so other devices on your network can reach it")


def nmap_available():
    return shutil.which("nmap") is not None


def nmap_scan(ip):
    """Service/version detection plus the vulners NSE script (CVE lookup against detected versions)."""
    if not nmap_available() or not allowed_target(ip):
        return None
    try:
        out = subprocess.run(["nmap", "-sV", "--version-light", "-T4", "--top-ports", "200", "--script", "vulners", ip],
                             capture_output=True, text=True, timeout=600, errors="replace",
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return out.stdout[-20000:]
    except Exception as e:
        return f"nmap failed: {e}"

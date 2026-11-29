"""What this computer is doing: interfaces, listening ports, live connections, owning processes."""
import ipaddress
import json
import platform
import re
import socket
import queue
import subprocess
import threading
import time
from collections import namedtuple

import psutil

from .knowledge import port_info

IS_MAC = platform.system() == "Darwin"
IS_WIN = platform.system() == "Windows"

Conn = namedtuple("Conn", "family type laddr raddr status pid")

_rdns_cache = {}
_rdns_pending = set()
_rdns_queue = queue.Queue()
_rdns_workers = []


def run(cmd, timeout=5, env=None):
    try:
        # Windows tools print in the OEM code page, so decode with it and never let one odd byte empty the result.
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                             encoding="oem" if IS_WIN else None, errors="replace", env=env,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return out.stdout
    except Exception:
        return ""


def ip_scope(ip):
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return "unknown"
    if a.is_loopback:
        return "loopback"
    if a.is_link_local:
        return "link-local"
    if a.is_multicast:
        return "multicast"
    if a.is_unspecified:
        return "any"
    # 100.64/10 is carrier-grade NAT and Tailscale; Python treats it as neither private nor global.
    if isinstance(a, ipaddress.IPv4Address) and a in ipaddress.ip_network("100.64.0.0/10"):
        return "cgnat"
    if a.is_private:
        return "private"
    return "public"


def rdns(ip):
    """Reverse DNS without blocking the request: returns the cached name or None and resolves in the background."""
    if ip in _rdns_cache:
        return _rdns_cache[ip]
    if ip not in _rdns_pending:
        _rdns_pending.add(ip)
        if not _rdns_workers:
            # Daemon threads, not a ThreadPoolExecutor: a lookup can hang (macOS blocks them for an app without
            # Local Network permission) and executor threads are joined at exit, which would stop the app quitting.
            for _ in range(8):
                t = threading.Thread(target=_rdns_worker, daemon=True)
                t.start()
                _rdns_workers.append(t)
        _rdns_queue.put(ip)
    return None


def _rdns_worker():
    while True:
        ip = _rdns_queue.get()
        try:
            name = socket.gethostbyaddr(ip)[0]
        except Exception:
            name = ""
        _rdns_cache[ip] = name
        _rdns_pending.discard(ip)


def default_gateway():
    if IS_MAC:
        # With a VPN up, `route get default` names the tunnel; the LAN router is the default entry with an IP gateway.
        for line in run(["netstat", "-rn", "-f", "inet"]).splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "default" and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", parts[1]):
                return parts[1]
        return None
    if IS_WIN:
        # Active routes only (the persistent section repeats the gateway but may be stale). A VPN can add a default
        # route whose gateway is "On-link", so keep IPv4 gateways and take the one with the lowest metric.
        best = None
        for line in run(["route", "print", "-4", "0.0.0.0"]).split("Persistent")[0].splitlines():
            parts = line.split()
            if (len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0"
                    and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", parts[2]) and parts[4].isdigit()):
                if best is None or int(parts[4]) < best[0]:
                    best = (int(parts[4]), parts[2])
        return best[1] if best else None
    m = re.search(r"default via (\S+)", run(["ip", "route"]))
    return m.group(1) if m else None


def firewall_state():
    if IS_MAC:
        out = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
        stealth = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getstealthmode"])
        if not out:
            return {"known": False}
        return {"known": True, "enabled": "enabled" in out.lower() and "disabled" not in out.lower(),
                "stealth": "on" in stealth.lower() or "enabled" in stealth.lower(), "raw": out.strip()}
    if IS_WIN:
        # PowerShell gives language-independent values; netsh prints localized words on non-English Windows.
        ps = run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                  "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress"], timeout=15)
        try:
            profiles = json.loads(ps)
            if isinstance(profiles, dict):
                profiles = [profiles]
            if profiles:
                return {"known": True, "enabled": all(bool(p["Enabled"]) for p in profiles),
                        "raw": ", ".join(f'{p["Name"]}: {"on" if p["Enabled"] else "off"}' for p in profiles)}
        except (ValueError, KeyError, TypeError):
            pass
        out = run(["netsh", "advfirewall", "show", "allprofiles", "state"])
        states = re.findall(r"State\s+(ON|OFF)", out, re.I)
        if not states:
            return {"known": False}
        return {"known": True, "enabled": all(s.upper() == "ON" for s in states), "raw": out.strip()}
    return {"known": False}


def interfaces():
    stats = psutil.net_if_stats()
    io = psutil.net_io_counters(pernic=True)
    result = []
    for name, addrs in psutil.net_if_addrs().items():
        st = stats.get(name)
        entry = {"name": name, "up": bool(st and st.isup), "speed": st.speed if st else 0,
                 "mac": None, "ipv4": [], "ipv6": [],
                 "bytes_sent": io[name].bytes_sent if name in io else 0,
                 "bytes_recv": io[name].bytes_recv if name in io else 0}
        for a in addrs:
            if a.family == socket.AF_INET:
                entry["ipv4"].append({"ip": a.address, "netmask": a.netmask})
            elif a.family == socket.AF_INET6:
                entry["ipv6"].append(a.address.split("%")[0])
            elif a.family == psutil.AF_LINK:
                entry["mac"] = (a.address or "").lower().replace("-", ":")
        if entry["ipv4"] or entry["ipv6"]:
            result.append(entry)
    return result


def primary_network(ifaces, gateway):
    """Pick the interface/subnet that holds the default gateway (or the first private IPv4)."""
    candidates = []
    for i in ifaces:
        for a in i["ipv4"]:
            if not a["netmask"] or a["ip"].startswith("127."):
                continue
            net = ipaddress.ip_network(f'{a["ip"]}/{a["netmask"]}', strict=False)
            candidates.append((i, a, net))
    for i, a, net in candidates:
        if gateway and ipaddress.ip_address(gateway) in net:
            return {"interface": i["name"], "ip": a["ip"], "cidr": str(net), "mac": i["mac"]}
    for i, a, net in candidates:
        if ip_scope(a["ip"]) == "private":
            return {"interface": i["name"], "ip": a["ip"], "cidr": str(net), "mac": i["mac"]}
    return None


def _proc_info(pid, cache):
    if pid in cache:
        return cache[pid]
    info = {"pid": pid, "name": "?", "exe": "", "user": "", "cmdline": ""}
    if pid:
        try:
            p = psutil.Process(pid)
            with p.oneshot():
                info["name"] = p.name()
                try:
                    info["exe"] = p.exe()
                except Exception:
                    pass
                try:
                    info["user"] = p.username()
                except Exception:
                    pass
                try:
                    info["cmdline"] = " ".join(p.cmdline())[:400]
                except Exception:
                    pass
        except Exception:
            pass
    cache[pid] = info
    return info


def _all_connections():
    """psutil.net_connections needs root on macOS. Fall back to asking each visible process."""
    try:
        return psutil.net_connections(kind="inet"), True, 0
    except psutil.AccessDenied:
        pass
    conns, hidden = [], 0
    for p in psutil.process_iter(["pid"]):
        try:
            for c in p.net_connections(kind="inet"):
                conns.append(Conn(c.family, c.type, c.laddr, c.raddr, c.status, p.pid))
        except (psutil.AccessDenied, psutil.ZombieProcess):
            hidden += 1
        except psutil.NoSuchProcess:
            pass
    return conns, False, hidden


def sockets():
    conns, full, hidden = _all_connections()
    cache = {}
    listening, connections = [], []
    for c in conns:
        if not c.laddr:
            continue
        proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
        proc = _proc_info(c.pid, cache)
        lip, lport = c.laddr.ip, c.laddr.port
        if c.status == psutil.CONN_LISTEN or (proto == "udp" and not c.raddr):
            scope = ip_scope(lip)
            listening.append({
                "proto": proto, "ip": lip, "port": lport, "pid": c.pid, "process": proc["name"],
                "exe": proc["exe"], "user": proc["user"], "cmdline": proc["cmdline"],
                "exposed": scope in ("any", "private", "public", "cgnat", "link-local"),
                "bind_scope": scope, "info": port_info(lport)})
        elif c.raddr:
            rip, rport = c.raddr.ip, c.raddr.port
            connections.append({
                "proto": proto, "status": c.status, "lip": lip, "lport": lport, "rip": rip, "rport": rport,
                "pid": c.pid, "process": proc["name"], "exe": proc["exe"], "user": proc["user"],
                "scope": ip_scope(rip), "rhost": rdns(rip) if ip_scope(rip) != "loopback" else "localhost",
                "info": port_info(rport)})
    # A UDP socket bound to an ephemeral port with no peer is a client socket, not a service.
    listening = [l for l in listening if l["port"] and not (l["proto"] == "udp" and l["port"] >= 49152)]
    seen, uniq = set(), []
    for l in sorted(listening, key=lambda x: (x["port"], x["proto"], x["ip"])):
        k = (l["proto"], l["ip"], l["port"], l["pid"])
        if k not in seen:
            seen.add(k)
            uniq.append(l)
    return {"listening": uniq, "connections": connections, "complete": full, "hidden_processes": hidden}


def _boot_time():
    try:
        return psutil.boot_time()
    except Exception:
        return None


def host_info():
    ifaces = interfaces()
    gw = default_gateway()
    return {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "os_pretty": platform.mac_ver()[0] and f"macOS {platform.mac_ver()[0]}" or platform.platform(),
        "boot_time": _boot_time(),
        "now": time.time(),
        "interfaces": ifaces,
        "gateway": gw,
        "primary": primary_network(ifaces, gw),
        "firewall": firewall_state(),
    }

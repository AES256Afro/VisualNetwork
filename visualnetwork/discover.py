"""Find every device on the local network.

Sources, combined per IP:
  ping sweep  -> fills the OS ARP table and tells us who answers
  ARP table   -> IP to MAC for every neighbour
  MAC OUI     -> manufacturer (IEEE registry, downloaded once into data/oui.csv)
  mDNS        -> Bonjour names and services (_airplay, _googlecast, _hap, _ipp ...)
  SSDP        -> UPnP make/model from TVs, routers, speakers
  reverse DNS -> names your router's DNS (or Pi-hole) hands out
"""
import csv
import ipaddress
import os
import re
import socket
import struct
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

from . import paths
from .local import IS_MAC, IS_WIN, run

DATA_DIR = paths.DATA
OUI_PATH = paths.OUI
OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
_oui = None


# ---------- MAC vendor ----------

def load_oui(download=True):
    global _oui
    if _oui and not (download and not os.path.exists(OUI_PATH)):
        return _oui
    if not os.path.exists(OUI_PATH) and download:
        os.makedirs(DATA_DIR, exist_ok=True)
        try:
            req = urllib.request.Request(OUI_URL, headers={"User-Agent": "VisualNetwork/0.1"})
            with urllib.request.urlopen(req, timeout=20) as r, open(OUI_PATH + ".tmp", "wb") as f:
                f.write(r.read())
            os.replace(OUI_PATH + ".tmp", OUI_PATH)
        except Exception:
            # python.org builds on macOS ship without a CA bundle; curl uses the OS trust store (macOS and Windows 10+).
            run(["curl", "-sSfL", "--max-time", "30", "-A", "VisualNetwork/0.1", "-o", OUI_PATH + ".tmp", OUI_URL], timeout=40)
            if os.path.exists(OUI_PATH + ".tmp") and os.path.getsize(OUI_PATH + ".tmp") > 100_000:
                os.replace(OUI_PATH + ".tmp", OUI_PATH)
    table = {}
    if os.path.exists(OUI_PATH):
        with open(OUI_PATH, newline="", encoding="utf-8", errors="replace") as f:
            for row in csv.reader(f):
                if len(row) >= 3 and len(row[1]) == 6:
                    table[row[1].upper()] = row[2].strip()
    _oui = table
    return table


def normalize_mac(mac):
    parts = re.split(r"[:-]", mac.strip().lower())
    if len(parts) != 6:
        return None
    return ":".join(p.zfill(2) for p in parts)


def mac_is_random(mac):
    return bool(mac) and int(mac[1], 16) & 0x2 == 0x2


def vendor_for(mac):
    if not mac:
        return None
    if mac_is_random(mac):
        return None
    return load_oui(download=False).get(mac.replace(":", "")[:6].upper())


# ---------- ARP + ping ----------

ARP_RE = re.compile(r"\(?(\d+\.\d+\.\d+\.\d+)\)?\s+(?:at\s+)?([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})")


def arp_table():
    out = run(["arp", "-a"] if IS_WIN else ["arp", "-a", "-n"], timeout=10)
    table = {}
    for line in out.splitlines():
        m = ARP_RE.search(line)
        if not m:
            continue
        mac = normalize_mac(m.group(2))
        if not mac or mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or mac.startswith("01:00:5e"):
            continue
        table[m.group(1)] = mac
    return table


def ping(ip):
    if IS_WIN:
        cmd = ["ping", "-n", "1", "-w", "600", ip]
    elif IS_MAC:
        cmd = ["ping", "-c", "1", "-W", "600", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
    t = time.time()
    out = run(cmd, timeout=3)
    ok = ("ttl=" in out.lower()) or (" 0.0% packet loss" in out) or ("1 packets received" in out) or ("1 received" in out)
    m = re.search(r"ttl=(\d+)", out, re.I)
    return ip, ok, (time.time() - t) * 1000 if ok else None, int(m.group(1)) if m else None


def sweep_targets(cidr):
    net = ipaddress.ip_network(cidr, strict=False)
    # Sweeping a /16 would take minutes and look like an attack; limit to the /24 around us.
    if net.prefixlen < 24:
        return None
    return [str(h) for h in net.hosts()]


# ---------- mDNS (Bonjour) ----------

MDNS_SERVICES = ["_services._dns-sd._udp.local", "_airplay._tcp.local", "_raop._tcp.local",
                 "_googlecast._tcp.local", "_hap._tcp.local", "_homekit._tcp.local", "_ipp._tcp.local",
                 "_printer._tcp.local", "_pdl-datastream._tcp.local", "_spotify-connect._tcp.local",
                 "_companion-link._tcp.local", "_smb._tcp.local", "_ssh._tcp.local", "_sftp-ssh._tcp.local",
                 "_http._tcp.local", "_device-info._tcp.local", "_sonos._tcp.local", "_hue._tcp.local",
                 "_matter._tcp.local", "_meshcop._udp.local", "_amzn-wplay._tcp.local", "_rdlink._tcp.local",
                 "_workstation._tcp.local", "_home-assistant._tcp.local", "_esphomelib._tcp.local",
                 "_mqtt._tcp.local", "_androidtvremote2._tcp.local", "_nvstream._tcp.local", "_adisk._tcp.local"]


def _dns_name(buf, off):
    labels, jumped, end = [], False, off
    for _ in range(64):
        n = buf[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            ptr = ((n & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                end = off + 2
            off, jumped = ptr, True
            continue
        labels.append(buf[off + 1: off + 1 + n].decode("utf-8", "replace"))
        off += 1 + n
    return ".".join(labels), (end if jumped else off)


def _parse_dns(buf):
    _, flags, qd, an, ns, ar = struct.unpack("!6H", buf[:12])
    off = 12
    for _ in range(qd):
        _, off = _dns_name(buf, off)
        off += 4
    records = []
    for _ in range(an + ns + ar):
        name, off = _dns_name(buf, off)
        rtype, _, _, rdlen = struct.unpack("!HHIH", buf[off: off + 10])
        off += 10
        rdata = buf[off: off + rdlen]
        val = None
        if rtype == 1 and rdlen == 4:
            val = socket.inet_ntoa(rdata)
        elif rtype == 12:
            val = _dns_name(buf, off)[0]
        elif rtype == 33:
            val = _dns_name(buf, off + 6)[0]
        elif rtype == 16:
            txt, i = [], 0
            while i < len(rdata):
                ln = rdata[i]
                txt.append(rdata[i + 1: i + 1 + ln].decode("utf-8", "replace"))
                i += 1 + ln
            val = txt
        records.append((name, rtype, val))
        off += rdlen
    return records


def _dns_query(names):
    pkt = struct.pack("!6H", 0, 0, len(names), 0, 0, 0)
    for n in names:
        for label in n.split("."):
            pkt += bytes([len(label)]) + label.encode()
        # QTYPE PTR, QCLASS IN with the unicast-response bit
        pkt += b"\x00" + struct.pack("!HH", 12, 0x8001)
    return pkt


def _mcast_socket(bind_ip, ttl):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, ttl)
    if bind_ip:
        # Without this, multicast follows the default route, which is the tunnel when a VPN is up.
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(bind_ip))
        s.bind((bind_ip, 0))
    s.settimeout(0.3)
    return s


def mdns_browse(bind_ip=None, timeout=3.0):
    """Ask for well-known service types from an ephemeral port. Responders answer us by unicast (RFC 6762 5.1)."""
    found = {}  # ip -> {"names": set, "services": set, "txt": {}}
    host_ip = {}
    instance_host = {}
    instance_svc = {}
    try:
        s = _mcast_socket(bind_ip, 255)
        for i in range(0, len(MDNS_SERVICES), 8):
            s.sendto(_dns_query(MDNS_SERVICES[i:i + 8]), ("224.0.0.251", 5353))
    except OSError:
        return {}
    end = time.time() + timeout
    while time.time() < end:
        try:
            buf, (src, _) = s.recvfrom(9000)
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            recs = _parse_dns(buf)
        except Exception:
            continue
        d = found.setdefault(src, {"names": set(), "services": set(), "txt": {}})
        for name, rtype, val in recs:
            if rtype == 1 and val:
                host_ip[name] = val
                found.setdefault(val, {"names": set(), "services": set(), "txt": {}})["names"].add(name.removesuffix(".local"))
            elif rtype == 12 and val and not name.startswith("_services"):
                svc = name.removesuffix(".local")
                instance_svc[val] = svc
                d["services"].add(svc)
            elif rtype == 33 and val:
                instance_host[name] = val
            elif rtype == 16 and val:
                kv = dict(x.split("=", 1) for x in val if "=" in x)
                for k in ("model", "fn", "ty", "manufacturer", "am", "rpMd", "usb_MFG", "usb_MDL"):
                    if k in kv and kv[k]:
                        d["txt"][k] = kv[k][:80]
                if "_googlecast" in name and kv.get("md"):
                    d["txt"]["md"] = kv["md"][:80]
                for k in ():
                    if k in kv and kv[k]:
                        d["txt"][k] = kv[k][:80]
                inst = name.split("._")[0]
                # AirPlay audio (RAOP) instances are named "<MAC>@<device name>".
                inst = re.sub(r"^[0-9A-Fa-f]{12}@", "", inst)
                if inst:
                    d["names"].add(inst)
    s.close()
    # attach services found via SRV -> host -> A
    for inst, host in instance_host.items():
        ip = host_ip.get(host)
        if ip and inst in instance_svc:
            found.setdefault(ip, {"names": set(), "services": set(), "txt": {}})["services"].add(instance_svc[inst])
    return {ip: {"names": sorted(v["names"]), "services": sorted(v["services"]), "txt": v["txt"]}
            for ip, v in found.items() if v["names"] or v["services"]}


# ---------- SSDP (UPnP) ----------

def ssdp_discover(bind_ip=None, timeout=3.0):
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
           "MX: 2\r\nST: ssdp:all\r\n\r\n").encode()
    found = {}
    try:
        s = _mcast_socket(bind_ip, 2)
        s.sendto(msg, ("239.255.255.250", 1900))
        s.sendto(msg, ("239.255.255.250", 1900))
    except OSError:
        return {}
    end = time.time() + timeout
    while time.time() < end:
        try:
            buf, (src, _) = s.recvfrom(4096)
        except socket.timeout:
            continue
        except OSError:
            break
        headers = {}
        for line in buf.decode("utf-8", "replace").split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        d = found.setdefault(src, {"server": "", "location": "", "types": set()})
        d["server"] = headers.get("server", d["server"])
        d["location"] = headers.get("location", d["location"])
        if headers.get("st"):
            d["types"].add(headers["st"])
    s.close()
    out = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        details = dict(zip(found, pool.map(lambda ip: _upnp_description(found[ip]["location"], ip), found)))
    for ip, d in found.items():
        out[ip] = {"server": d["server"], "types": sorted(d["types"])[:12], **details.get(ip, {})}
    return out


def _upnp_description(url, ip):
    # Only fetch descriptions hosted by the device that announced them.
    if not url or f"//{ip}" not in url:
        return {}
    try:
        with urllib.request.urlopen(url, timeout=2) as r:
            root = ET.fromstring(r.read(200_000))
        ns = {"u": "urn:schemas-upnp-org:device-1-0"}
        dev = root.find("u:device", ns)
        if dev is None:
            return {}
        get = lambda tag: (dev.findtext(f"u:{tag}", default="", namespaces=ns) or "").strip()[:80]
        return {"friendly_name": get("friendlyName"), "manufacturer": get("manufacturer"),
                "model": get("modelName"), "model_number": get("modelNumber"), "device_type": get("deviceType")}
    except Exception:
        return {}


# ---------- classification ----------

TYPE_RULES = [
    # (kind, label, test(dev) -> bool)
    ("router", "Router / gateway", lambda d: d.get("is_gateway")),
    ("this", "This computer", lambda d: d.get("is_self")),
    ("printer", "Printer", lambda d: _svc(d, "_ipp", "_printer", "_pdl-datastream") or _ports(d, 631, 9100) or _v(d, "brother", "epson", "canon", "hewlett", "lexmark", "xerox")),
    ("camera", "Camera", lambda d: _ports(d, 554) or _v(d, "hikvision", "dahua", "wyze", "reolink", "amcrest", "ring", "arlo", "eufy", "axis comm")),
    ("tv", "TV / streaming", lambda d: _svc(d, "_googlecast", "_amzn-wplay", "_androidtvremote2", "_nvstream") or _v(d, "roku", "vizio", "lg electronics", "samsung electronics", "tcl", "hisense", "nvidia") or _upnp(d, "mediarenderer", "tv", "roku")),
    ("speaker", "Speaker / audio", lambda d: _svc(d, "_sonos", "_spotify-connect", "_raop") and not _svc(d, "_companion-link", "_workstation") or _v(d, "sonos", "bose", "harman")),
    ("apple", "Apple device", lambda d: _svc(d, "_companion-link", "_airplay") or _v(d, "apple")),
    ("homekit", "Smart home", lambda d: _svc(d, "_hap", "_homekit", "_hue", "_matter", "_esphomelib", "_mqtt", "_home-assistant") or _v(d, "espressif", "tuya", "shelly", "signify", "philips lighting", "ecobee", "nest", "google", "amazon", "tp-link", "itead", "lifx", "wiz", "ikea", "sengled", "wemo", "belkin", "chamberlain", "august", "ring")),
    ("nas", "NAS / server", lambda d: _svc(d, "_adisk") or _v(d, "synology", "qnap", "western digital", "asustor", "mycloud", "diskstation")),
    ("pi", "Raspberry Pi", lambda d: _v(d, "raspberry")),
    ("computer", "Computer", lambda d: _svc(d, "_workstation", "_ssh", "_sftp-ssh", "_smb", "_rdlink") or _ports(d, 3389, 22, 445) or _v(d, "intel", "dell", "lenovo", "hewlett", "asustek", "micro-star", "gigabyte", "microsoft")),
    ("phone", "Phone / tablet (private MAC)", lambda d: d.get("mac_random")),
]


def _svc(d, *names):
    return any(s.startswith(n) for s in d.get("services", []) for n in names)


def _ports(d, *ports):
    return any(p["port"] in ports for p in d.get("open_ports", []))


def _v(d, *words):
    text = " ".join(filter(None, [d.get("vendor"), (d.get("upnp") or {}).get("manufacturer"), " ".join(d.get("names", []))])).lower()
    return any(w in text for w in words)


def _upnp(d, *words):
    u = d.get("upnp") or {}
    text = " ".join([u.get("device_type", ""), u.get("model", ""), u.get("server", "")]).lower()
    return any(w in text for w in words)


def classify(dev):
    for kind, label, test in TYPE_RULES:
        try:
            if test(dev):
                return kind, label
        except Exception:
            continue
    return "unknown", "Unknown device"


def best_name(dev):
    u = dev.get("upnp") or {}
    for cand in [u.get("friendly_name"), *(dev.get("names") or []), dev.get("rdns"), dev.get("pihole_name")]:
        if cand and not re.fullmatch(r"[\d.]+", cand):
            return cand
    return dev.get("vendor") or dev["ip"]


# ---------- full discovery ----------

def discover(primary, gateway, self_ips, progress=lambda msg, pct: None):
    load_oui(download=True)
    devices = {}
    cidr = primary["cidr"] if primary else None
    targets = sweep_targets(cidr) if cidr else []
    note = None
    if targets is None:
        base = ipaddress.ip_network(f'{primary["ip"]}/24', strict=False)
        targets = [str(h) for h in base.hosts()]
        note = f"Network {cidr} is larger than /24; only {base} was swept."

    alive = {}
    if targets:
        progress(f"Pinging {len(targets)} addresses", 5)
        with ThreadPoolExecutor(max_workers=64) as pool:
            for i, (ip, ok, rtt, ttl) in enumerate(pool.map(ping, targets)):
                if ok:
                    alive[ip] = {"rtt_ms": round(rtt, 1), "ttl": ttl}
                if i % 32 == 0:
                    progress(f"Pinging {len(targets)} addresses ({len(alive)} answered)", 5 + int(50 * i / len(targets)))

    progress("Listening for Bonjour / mDNS announcements", 58)
    with ThreadPoolExecutor(max_workers=2) as pool:
        bind_ip = primary["ip"] if primary else None
        f_mdns = pool.submit(mdns_browse, bind_ip)
        f_ssdp = pool.submit(ssdp_discover, bind_ip)
        mdns, ssdp = f_mdns.result(), f_ssdp.result()
    progress("Reading ARP table", 80)
    arp = arp_table()

    net = ipaddress.ip_network(cidr, strict=False) if cidr else None
    ips = set(alive) | set(arp) | set(mdns) | set(ssdp)
    if net:
        ips = {ip for ip in ips if ipaddress.ip_address(ip) in net}

    progress("Resolving names", 88)
    names = resolve_names(ips)

    others_alive = [ip for ip in alive if ip not in self_ips]
    others_arp = [ip for ip in arp if ip not in self_ips]
    if others_alive and not others_arp:
        note = ("Devices answered ping, but macOS hid their hardware addresses and names. Allow VisualNetwork under "
                "System Settings > Privacy & Security > Local Network, then press Discover devices.")

    now = time.time()
    for ip in ips:
        mac = arp.get(ip)
        if ip in self_ips and primary:
            mac = primary.get("mac") or mac
        m = mdns.get(ip, {})
        dev = {
            "ip": ip, "mac": mac, "mac_random": mac_is_random(mac) if mac else False,
            "vendor": vendor_for(mac) if mac else None,
            "alive": ip in alive, **alive.get(ip, {}),
            "rdns": names.get(ip) or "", "names": m.get("names", []), "services": m.get("services", []),
            "mdns_txt": m.get("txt", {}), "upnp": ssdp.get(ip),
            "is_gateway": ip == gateway, "is_self": ip in self_ips,
            "seen": now, "open_ports": [],
        }
        if dev["is_self"] and not dev["names"]:
            # Reverse DNS for our own address can come from the hosts file (Docker Desktop maps it to
            # host.docker.internal on Windows), so name this computer after itself.
            dev["names"] = [socket.gethostname()]
        if not dev["vendor"] and dev["upnp"] and dev["upnp"].get("manufacturer"):
            dev["vendor"] = dev["upnp"]["manufacturer"]
        devices[ip] = dev
    progress("Done", 100)
    return devices, note


def resolve_names(ips, timeout=5.0):
    """Reverse DNS for many addresses with an overall deadline; lookups still running after it are abandoned."""
    names = {}

    def work(ip):
        names[ip] = _rdns_quick(ip)
    threads = [threading.Thread(target=work, args=(ip,), daemon=True) for ip in ips]
    for t in threads:
        t.start()
    deadline = time.time() + timeout
    for t in threads:
        t.join(max(0, deadline - time.time()))
    return dict(names)


def _rdns_quick(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""

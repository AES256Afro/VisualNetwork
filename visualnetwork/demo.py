"""Sample home network for `python run.py --demo`. Lets you explore the UI without scanning anything."""
import random
import time

from .knowledge import port_info

R = random.Random(7)
NOW = time.time()


def _dev(ip, mac, vendor, names=(), services=(), ports=(), rdns="", upnp=None, gateway=False, self_=False, rnd=False, txt=None):
    return {"ip": ip, "mac": mac, "mac_random": rnd, "vendor": vendor, "names": list(names), "services": list(services),
            "mdns_txt": txt or {}, "upnp": upnp, "rdns": rdns, "is_gateway": gateway, "is_self": self_, "alive": True,
            "rtt_ms": round(R.uniform(1, 40), 1), "ttl": 64, "seen": NOW, "first_seen": NOW - R.randint(86400 * 8, 86400 * 60),
            "scanned": NOW - 600,
            "open_ports": [{"port": p, "banner": b, "http": h, "info": port_info(p)} for p, b, h in ports]}


def _http(server="", auth="", loc=""):
    return {"status": 200, "server": server, "location": loc, "auth": auth}


def build():
    devices = [
        _dev("192.168.1.1", "a0:40:a0:12:34:56", "NETGEAR", ["routerlogin"], [], [(53, "", None), (80, "", _http("lighttpd/1.4.59", "Basic realm=\"NETGEAR\"")), (443, "", _http("lighttpd/1.4.59")), (1900, "", None), (49152, "", None)],
             rdns="routerlogin.net", upnp={"server": "Linux/4.4 UPnP/1.0 MiniUPnPd/2.1", "friendly_name": "NETGEAR Nighthawk RAX50", "manufacturer": "NETGEAR", "model": "RAX50", "device_type": "urn:schemas-upnp-org:device:InternetGatewayDevice:1"}, gateway=True),
        _dev("192.168.1.10", "3c:22:fb:aa:bb:01", "Apple, Inc.", ["Demo-MacBook-Pro"], ["_companion-link._tcp", "_ssh._tcp", "_smb._tcp"], [(22, "SSH-2.0-OpenSSH_9.8", None), (445, "", None), (5000, "", _http("AirTunes/860.7.1")), (7000, "", _http("AirTunes/860.7.1"))], self_=True),
        _dev("192.168.1.2", "dc:a6:32:11:22:33", "Raspberry Pi Trading Ltd", ["pihole"], ["_ssh._tcp", "_workstation._tcp"], [(22, "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", None), (53, "", None), (80, "", _http("lighttpd/1.4.69"))], rdns="pi.hole"),
        _dev("192.168.1.20", "f6:3a:91:4c:2e:08", None, ["Demo-iPhone"], ["_companion-link._tcp", "_apple-mobdev2._tcp"], [(62078, "", None)], rnd=True),
        _dev("192.168.1.21", "92:1d:7e:50:a1:c3", None, ["Galaxy-S24"], [], [], rnd=True),
        _dev("192.168.1.30", "90:dd:5d:01:02:03", "Apple, Inc.", ["Living-Room"], ["_airplay._tcp", "_raop._tcp", "_companion-link._tcp", "_hap._tcp"], [(7000, "", _http("AirTunes/860.7.1")), (49152, "", None)], txt={"model": "AppleTV14,1"}),
        _dev("192.168.1.31", "f4:f5:d8:44:55:66", "Google, Inc.", ["Bedroom TV"], ["_googlecast._tcp"], [(8008, "", _http()), (8009, "", None), (8443, "", _http())], txt={"md": "Chromecast"}),
        _dev("192.168.1.32", "48:a6:b8:77:88:99", "Sonos, Inc.", ["Kitchen"], ["_sonos._tcp", "_spotify-connect._tcp", "_raop._tcp"], [(1400, "", None), (4070, "", None)],
             upnp={"server": "Linux UPnP/1.0 Sonos/80.1", "friendly_name": "Kitchen - Sonos One", "manufacturer": "Sonos, Inc.", "model": "Sonos One", "device_type": "urn:schemas-upnp-org:device:ZonePlayer:1"}),
        _dev("192.168.1.40", "3c:52:82:aa:00:11", "Hewlett Packard", ["HP OfficeJet Pro 9010"], ["_ipp._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_http._tcp"], [(80, "", _http("HP HTTP Server; HP OfficeJet Pro 9010")), (443, "", _http()), (631, "", None), (9100, "", None)]),
        _dev("192.168.1.50", "2c:aa:8e:12:ab:cd", "Wyze Labs Inc", [], [], [(23, "", None), (80, "", _http("GoAhead-Webs", "Basic realm=\"camera\"")), (554, "RTSP/1.0 401 Unauthorized", None)]),
        _dev("192.168.1.51", "ec:71:db:99:00:01", "Reolink Innovation Limited", ["Driveway Cam"], [], [(80, "", _http("nginx")), (443, "", _http("nginx")), (554, "", None), (9000, "", None)]),
        _dev("192.168.1.60", "00:17:88:6b:22:11", "Philips Lighting BV", ["Hue Bridge"], ["_hue._tcp", "_hap._tcp"], [(80, "", _http("nginx")), (443, "", _http("nginx"))],
             upnp={"server": "Hue/1.0 UPnP/1.0 IpBridge/1.65.0", "friendly_name": "Hue Bridge (192.168.1.60)", "manufacturer": "Signify", "model": "Philips hue bridge 2015", "device_type": "urn:schemas-upnp-org:device:Basic:1"}),
        _dev("192.168.1.61", "24:62:ab:0c:1d:2e", "Espressif Inc.", ["plug-desk"], ["_esphomelib._tcp"], [(80, "", _http())]),
        _dev("192.168.1.62", "50:02:91:33:44:55", "Espressif Inc.", [], [], [(80, "", _http()), (1883, "", None), (23, "", None)]),
        _dev("192.168.1.63", "d8:1f:12:aa:bb:cc", "Tuya Smart Inc.", [], [], [(6668, "", None)]),
        _dev("192.168.1.64", "44:61:32:5a:6b:7c", "ecobee inc", ["Thermostat"], ["_hap._tcp"], []),
        _dev("192.168.1.70", "00:11:32:9a:8b:7c", "Synology Incorporated", ["nas"], ["_smb._tcp", "_adisk._tcp", "_http._tcp", "_ssh._tcp"], [(22, "SSH-2.0-OpenSSH_8.2", None), (80, "", _http("nginx")), (139, "", None), (445, "", None), (5000, "", _http("nginx")), (5001, "", _http("nginx")), (32400, "", _http())], rdns="nas.lan"),
        _dev("192.168.1.80", "04:d9:f5:10:20:30", "ASUSTek COMPUTER INC.", ["GAMING-PC"], ["_rdlink._tcp"], [(135, "", None), (139, "", None), (445, "", None), (3389, "", None), (5040, "", None)], rdns="gaming-pc.lan"),
        _dev("192.168.1.90", "fc:65:de:01:fe:dc", "Amazon Technologies Inc.", ["Echo-Kitchen"], ["_amzn-wplay._tcp"], [(8080, "", _http())]),
        _dev("192.168.1.91", "08:84:9d:aa:11:22", "Amazon Technologies Inc.", ["Fire TV"], ["_amzn-wplay._tcp"], [(5555, "", None), (8009, "", None)]),
        _dev("192.168.1.99", "00:1a:2b:3c:4d:5e", None, [], [], [(80, "", _http("Boa/0.94.14rc21"))]),
    ]
    devmap = {d["ip"]: d for d in devices}

    def L(proto, ip, port, pid, proc, exe="", user="demo"):
        scope = "loopback" if ip.startswith("127.") or ip == "::1" else "any" if ip in ("0.0.0.0", "::", "*") else "private"
        return {"proto": proto, "ip": ip, "port": port, "pid": pid, "process": proc, "exe": exe, "user": user, "cmdline": exe,
                "exposed": scope != "loopback", "bind_scope": scope, "info": port_info(port)}
    listening = [
        L("tcp", "0.0.0.0", 3000, 4411, "node", "/usr/local/bin/node server.js"),
        L("tcp", "127.0.0.1", 5432, 812, "postgres", "/opt/homebrew/opt/postgresql@16/bin/postgres"),
        L("tcp", "0.0.0.0", 6379, 813, "redis-server", "/opt/homebrew/bin/redis-server *:6379"),
        L("tcp", "::", 5000, 701, "ControlCenter", "/System/Library/CoreServices/ControlCenter.app"),
        L("tcp", "::", 7000, 701, "ControlCenter", "/System/Library/CoreServices/ControlCenter.app"),
        L("tcp", "::", 49178, 655, "rapportd", "/usr/libexec/rapportd"),
        L("tcp", "127.0.0.1", 8765, 9001, "Python", "python run.py"),
        L("tcp", "127.0.0.1", 11434, 990, "ollama", "/Applications/Ollama.app"),
        L("udp", "0.0.0.0", 5353, 300, "mDNSResponder", "/usr/sbin/mDNSResponder", "_mdnsresponder"),
        L("udp", "0.0.0.0", 137, 1, "launchd", "/sbin/launchd", "root"),
    ]
    remotes = [
        ("142.250.72.110", "lax17s49-in-f14.1e100.net", 443, "Google Chrome Helper", 6),
        ("172.217.14.99", "lax28s10-in-f3.1e100.net", 443, "Google Chrome Helper", 3),
        ("35.186.224.25", "25.224.186.35.bc.googleusercontent.com", 443, "Spotify", 2),
        ("3.33.152.147", "a2aa9ff50de748dbe.awsglobalaccelerator.com", 443, "Slack Helper", 2),
        ("162.125.21.3", "edge-block-www-env.dropbox-dns.com", 443, "Dropbox", 1),
        ("17.57.146.52", "", 5223, "apsd", 1),
        ("17.253.17.201", "", 443, "nsurlsessiond", 1),
        ("160.79.104.10", "", 443, "claude", 2),
        ("140.82.112.26", "lb-140-82-112-26-iad.github.com", 443, "git-remote-https", 1),
        ("104.16.132.229", "", 443, "Google Chrome Helper", 2),
        ("192.168.1.2", "pi.hole", 53, "mDNSResponder", 1),
        ("192.168.1.70", "nas.lan", 445, "kernel_task", 1),
        ("192.168.1.30", "Living-Room", 7000, "ControlCenter", 1),
        ("100.101.102.103", "", 443, "tailscaled", 1),
    ]
    connections = []
    for rip, host, rport, proc, n in remotes:
        for i in range(n):
            scope = "private" if rip.startswith("192.168.") else "cgnat" if rip.startswith("100.") else "public"
            connections.append({"proto": "tcp", "status": "ESTABLISHED" if i or R.random() > .2 else "TIME_WAIT",
                                "lip": "192.168.1.10", "lport": R.randint(50000, 65000), "rip": rip, "rport": rport,
                                "pid": R.randint(400, 9000), "process": proc, "exe": "", "user": "demo", "scope": scope,
                                "rhost": host, "info": port_info(rport)})
    host = {"hostname": "Demo-MacBook-Pro", "os": "Darwin 25.2.0", "os_pretty": "macOS 26.2 (demo data)",
            "boot_time": NOW - 86400 * 3, "now": NOW, "gateway": "192.168.1.1",
            "primary": {"interface": "en0", "ip": "192.168.1.10", "cidr": "192.168.1.0/24", "mac": "3c:22:fb:aa:bb:01"},
            "firewall": {"known": True, "enabled": False, "stealth": False},
            "interfaces": [{"name": "en0", "up": True, "speed": 1200, "mac": "3c:22:fb:aa:bb:01", "ipv4": [{"ip": "192.168.1.10", "netmask": "255.255.255.0"}], "ipv6": ["fe80::1c2d:3e4f"], "bytes_sent": 8.2e9, "bytes_recv": 41.7e9},
                           {"name": "utun4", "up": True, "speed": 0, "mac": None, "ipv4": [{"ip": "100.88.12.4", "netmask": "255.255.255.255"}], "ipv6": [], "bytes_sent": 2.1e8, "bytes_recv": 9.4e8},
                           {"name": "lo0", "up": True, "speed": 0, "mac": None, "ipv4": [{"ip": "127.0.0.1", "netmask": "255.0.0.0"}], "ipv6": ["::1"], "bytes_sent": 3e8, "bytes_recv": 3e8}]}

    domains = {
        "192.168.1.10": [("github.com", 0), ("api.anthropic.com", 0), ("www.google.com", 0), ("slack.com", 0), ("doubleclick.net", 1), ("googletagmanager.com", 1), ("spotify.com", 0)],
        "192.168.1.20": [("gateway.icloud.com", 0), ("graph.instagram.com", 0), ("app-measurement.com", 1), ("i.instagram.com", 0), ("mask.icloud.com", 0)],
        "192.168.1.21": [("mtalk.google.com", 0), ("samsungads.com", 1), ("graph.facebook.com", 0), ("tiktokv.com", 0)],
        "192.168.1.31": [("clients3.google.com", 0), ("youtube.com", 0), ("googlevideo.com", 0), ("ad.doubleclick.net", 1)],
        "192.168.1.50": [("wyze-device-alarm-file.s3.amazonaws.com", 0), ("api.wyzecam.com", 0), ("p2p.tutk.com", 0), ("cn-hangzhou.log.aliyuncs.com", 1)],
        "192.168.1.62": [("a1.tuyaus.com", 0), ("m1.tuyaus.com", 0), ("pool.ntp.org", 0)],
        "192.168.1.63": [("a3.tuyaus.com", 0), ("m2.tuyaus.com", 0), ("ntp.aliyun.com", 0)],
        "192.168.1.90": [("device-metrics-us.amazon.com", 1), ("avs-alexa-na.amazon.com", 0), ("api.amazonalexa.com", 0)],
        "192.168.1.91": [("device-metrics-us-2.amazon.com", 1), ("aviary.amazon.com", 0), ("mads.amazon.com", 1), ("firetv-ota.amazon.com", 0)],
        "192.168.1.30": [("init.itunes.apple.com", 0), ("tv.apple.com", 0), ("xp.apple.com", 1)],
        "192.168.1.32": [("sonos.com", 0), ("api.spotify.com", 0), ("sonos-logs.amazonaws.com", 1)],
        "192.168.1.80": [("steamcontent.com", 0), ("vortex.data.microsoft.com", 1), ("settings-win.data.microsoft.com", 1), ("discord.gg", 0)],
        "192.168.1.70": [("checkip.synology.com", 0), ("update.synology.com", 0)],
        "192.168.1.99": [("119.29.29.29", 0), ("hi3518.dvrdns.org", 1)],
    }
    queries = []
    for ip, ds in domains.items():
        for d, blocked in ds:
            for _ in range(R.randint(2, 18)):
                queries.append({"time": NOW - R.randint(0, 3600), "type": "A", "domain": d, "client": ip,
                                "client_name": devmap[ip]["names"][0] if devmap[ip]["names"] else "", "status": "GRAVITY" if blocked else "FORWARDED", "blocked": bool(blocked)})
    queries.sort(key=lambda q: -q["time"])
    counts = {}
    for q in queries:
        counts[q["client"]] = counts.get(q["client"], 0) + 1
    top, blk = {}, {}
    for q in queries:
        (blk if q["blocked"] else top)[q["domain"]] = (blk if q["blocked"] else top).get(q["domain"], 0) + 1
    total = 24 * len(queries)
    blocked_n = 24 * sum(1 for q in queries if q["blocked"])
    pihole = {"ok": True, "version": 6, "fetched": NOW, "demo": True,
              "summary": {"total": total, "blocked": blocked_n, "percent_blocked": round(100 * blocked_n / total, 1), "clients": len(counts), "gravity": 148213},
              "clients": [{"ip": ip, "name": devmap[ip]["names"][0] if devmap[ip]["names"] else "", "count": c * 24} for ip, c in sorted(counts.items(), key=lambda x: -x[1])],
              "top_domains": [{"domain": k, "count": v * 24} for k, v in sorted(top.items(), key=lambda x: -x[1])[:25]],
              "top_blocked": [{"domain": k, "count": v * 24} for k, v in sorted(blk.items(), key=lambda x: -x[1])[:25]],
              "queries": queries[:400], "devices": []}
    # A week-old baseline, two devices that joined since, and one that has gone offline.
    for ip, ago in (("192.168.1.99", 1800), ("192.168.1.63", 7200)):
        devmap[ip]["first_seen"] = NOW - ago
    devmap["192.168.1.21"].update(online=False, last_seen=NOW - 5 * 3600, alive=False)
    for d in devmap.values():
        d.setdefault("online", True)
        d.setdefault("last_seen", NOW)
    return {"baseline": NOW - 7 * 86400, "devices": devmap, "host": host, "sockets": {"listening": listening, "connections": connections, "complete": True, "hidden_processes": 0}, "pihole": pihole}

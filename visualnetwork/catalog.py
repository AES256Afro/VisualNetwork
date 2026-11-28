"""Field guide engine: identify programs and remote organisations, and judge whether a connection looks normal.

The reference text lives in catalog_data.py (PROCESSES, ORGS). This module matches against it and applies
the risk heuristics. Verdict levels, mildest first:
  ok       expected for this program
  info     unusual or unidentified, worth a look
  caution  could be legitimate, but worth confirming you set it up
  danger   matches a pattern commonly used by malware or by attackers
"""
import ipaddress
import os
import re

from .catalog_data import ORGS, PROCESSES
from .knowledge import port_info

LEVELS = ["ok", "info", "caution", "danger"]

CATEGORIES = {
    "system": ("Operating system", "Part of the operating system. Stopping it usually breaks a feature; leave it running unless the path looks wrong."),
    "browser": ("Web browser", "Browsers open many connections to every site and service a page uses. Close tabs or use the browser's own content blocking to reduce them."),
    "ai": ("AI tool", "Talks to its vendor's API to answer prompts. Quit the app to stop it."),
    "dev": ("Developer tool", "Started by you or a project you are working on. Stop the dev server or close the project to end it."),
    "server": ("Local server", "Accepts connections. If it listens on all interfaces, other devices can reach it; bind it to 127.0.0.1 if only this computer needs it."),
    "sync": ("Cloud sync", "Keeps files in sync with its cloud. Pause syncing from its menu bar icon, or quit it."),
    "remote-access": ("Remote access", "Lets someone view or control this computer from elsewhere. Fine if you set it up; if you did not, quit it, uninstall it and change your passwords."),
    "vpn": ("VPN / private network", "Carries traffic through an encrypted tunnel. Disconnect from its menu to stop it."),
    "tunnel": ("Tunnel", "Publishes a service on this computer to the internet through the vendor's servers. Anyone with the address may reach it."),
    "chat": ("Chat and calls", "Keeps a connection open for messages and calls. Quit it to stop."),
    "media": ("Media", "Streams or syncs media. Quit it to stop."),
    "game": ("Games", "Game store, launcher or game. Uses peer-to-peer connections for downloads, voice and multiplayer."),
    "productivity": ("Productivity", "Syncs documents or settings with its vendor."),
    "security": ("Security tool", "Antivirus, firewall, password manager or similar. Expect update and sync traffic."),
    "input-sharing": ("Keyboard/mouse sharing", "Shares one keyboard and mouse across computers on the LAN. Anyone who can reach its port could send keystrokes if it is misconfigured."),
    "p2p": ("Peer to peer", "Connects directly to many strangers' computers. Expected for file sharing apps; unexpected elsewhere."),
    "shell": ("Shell or scripting", "A command interpreter. A shell holding a connection to an internet server is how reverse shells work; fine if you ran a script that downloads something."),
    "network-tool": ("Network tool", "A general-purpose network program. What it does depends entirely on how it was started; check its command line."),
    "updater": ("Updater", "Checks for and downloads updates."),
    "other": ("Application", "A regular application."),
}

# Remote ports that legitimate desktop software rarely uses.
SUSPICIOUS_REMOTE_PORTS = {
    4444: ("danger", "Port 4444 is the default for Metasploit reverse shells and some crypto-mining pools."),
    1337: ("caution", "Port 1337 is a 'leet' port often picked by hand-written backdoors and test servers."),
    31337: ("danger", "Port 31337 ('eleet') is a classic backdoor port."),
    6666: ("caution", "Ports 6665-6669 are IRC, used by old botnets for command and control."),
    6667: ("caution", "Port 6667 is IRC, used by old botnets for command and control."),
    6697: ("info", "Port 6697 is IRC over TLS: chat, but also a known botnet channel."),
    9001: ("caution", "Port 9001 is the usual Tor relay port. Tor hides where traffic goes; fine if you run Tor Browser."),
    9030: ("caution", "Port 9030 is a Tor directory port."),
    9050: ("caution", "Port 9050 is the Tor SOCKS proxy."),
    9150: ("caution", "Port 9150 is Tor Browser's SOCKS proxy."),
    3333: ("caution", "Port 3333 is common for crypto-mining pools (Stratum protocol)."),
    5555: ("caution", "Port 5555 to the internet is unusual: Android debug (ADB) or a mining pool."),
    7777: ("info", "Port 7777 is used by some games and by some mining pools."),
    14444: ("danger", "Port 14444 is a Monero mining pool port."),
    14433: ("danger", "Port 14433 is a Monero mining pool port (TLS)."),
    8333: ("info", "Port 8333 is the Bitcoin network. Expected only if you run a Bitcoin node or wallet."),
    30303: ("info", "Port 30303 is the Ethereum network."),
    23: ("danger", "Telnet to the internet sends logins in clear text and is almost never legitimate today."),
    2323: ("danger", "Port 2323 is an alternate Telnet port scanned and used by IoT botnets such as Mirai."),
    21: ("caution", "FTP sends passwords in clear text."),
    445: ("danger", "SMB (Windows file sharing) to the internet is blocked by most ISPs and is how worms like WannaCry spread."),
    139: ("danger", "NetBIOS file sharing to the internet should never happen."),
    135: ("danger", "Windows RPC to the internet should never happen."),
    3389: ("caution", "Outgoing Remote Desktop: fine if you are connecting to a server you manage."),
    5900: ("caution", "Outgoing VNC screen sharing: fine if you are controlling a machine you manage."),
    25: ("caution", "Sending mail directly on port 25 from a desktop program is typical of spam bots; mail apps use 465 or 587."),
    6881: ("info", "BitTorrent."),
}
SHELL_NAMES = {"bash", "sh", "zsh", "dash", "fish", "csh", "tcsh", "ksh", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
               "cmd.exe", "osascript", "perl", "nc", "ncat", "netcat", "socat", "telnet", "mshta.exe", "rundll32.exe",
               "regsvr32.exe", "wscript.exe", "cscript.exe", "certutil.exe", "bitsadmin.exe"}
TEMP_PATHS = [r"^/tmp/", r"^/private/tmp/", r"^/private/var/folders/[^/]+/[^/]+/T/", r"/Downloads/", r"/\.Trash/",
              r"\\AppData\\Local\\Temp\\", r"\\Windows\\Temp\\", r"^C:\\Users\\Public\\", r"\\Downloads\\", r"^/dev/shm/"]
SYSTEM_PATHS = {
    "mac": [r"^/System/", r"^/usr/(s?bin|libexec|lib)/", r"^/(s?bin)/", r"^/Library/Apple/", r"^/System/Volumes/Preboot/Cryptexes/"],
    "win": [r"^[A-Z]:\\Windows\\"],
    "linux": [r"^/usr/", r"^/(s?bin)/", r"^/lib"],
}

_proc_index = None


def _compile():
    global _proc_index
    if _proc_index is None:
        idx = []
        for e in PROCESSES:
            idx.append((e, {n.lower() for n in e.get("names", [])},
                        [re.compile(p, re.I) for p in e.get("name_patterns", [])],
                        [re.compile(p, re.I) for p in e.get("exe_patterns", [])]))
        _proc_index = idx
    return _proc_index


def match_process(name, exe=""):
    """Best catalog entry for a running program, or None. An executable-path match beats a name match."""
    best, best_score = None, 0
    lname = (name or "").lower()
    for e, names, name_res, exe_res in _compile():
        exe_hit = bool(exe) and any(r.search(exe) for r in exe_res)
        name_hit = lname in names or any(r.search(name or "") for r in name_res)
        if e.get("require_exe") and not exe_hit:
            continue
        score = (2 if exe_hit else 0) + (1 if name_hit else 0)
        if score > best_score:
            best, best_score = e, score
    return best


def entry_public(e):
    if not e:
        return None
    cat = CATEGORIES.get(e.get("category", "other"), CATEGORIES["other"])
    return {"id": e["id"], "title": e["title"], "vendor": e.get("vendor", ""), "category": e.get("category", "other"),
            "category_label": cat[0], "what": e.get("what", ""), "network": e.get("network", ""),
            "expect": e.get("expect", []), "risk": e.get("risk", 0), "watch": e.get("watch", ""),
            "control": e.get("control") or cat[1], "system": e.get("system", False)}


# ---------- organisations ----------

_org_index = None


def _orgs():
    global _org_index
    if _org_index is None:
        idx = []
        for o in ORGS:
            nets = []
            for n in o.get("nets", []):
                try:
                    nets.append(ipaddress.ip_network(n, strict=False))
                except ValueError:
                    pass
            idx.append((o, [re.compile(p, re.I) for p in o.get("dns", [])], nets))
        _org_index = idx
    return _org_index


def identify_org(ip, host="", registry=None):
    """(org name, about, how it was identified). registry is a cached RDAP result for this IP, if any."""
    host = (host or "").rstrip(".")
    for o, dns, _ in _orgs():
        if host and any(r.search(host) for r in dns):
            return o["name"], o.get("about", ""), "reverse DNS name"
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "Unknown", "", ""
    for o, _, nets in _orgs():
        if any(a in n for n in nets):
            return o["name"], o.get("about", ""), "known address range"
    if registry and registry.get("org"):
        return registry["org"], registry.get("about", ""), "internet registry (RDAP)"
    if host:
        parts = host.split(".")
        return ".".join(parts[-2:]), "", "reverse DNS name"
    return "Unknown", "", ""


def org_public(name):
    for o in ORGS:
        if o["name"] == name:
            return {"name": o["name"], "about": o.get("about", ""), "kind": o.get("kind", "")}
    return None


# ---------- verdicts ----------

def _platform():
    import sys
    return "win" if sys.platform == "win32" else "mac" if sys.platform == "darwin" else "linux"


def _worst(reasons):
    return max((LEVELS.index(l) for l, _ in reasons), default=0)


def assess_process(name, exe, entry):
    """Reasons that apply to the program whatever it connects to."""
    reasons = []
    exe = exe or ""
    if not entry:
        reasons.append(("info", "Not in the field guide. Check the program path and who signed it below."))
    else:
        r = entry.get("risk", 0)
        if r == 2:
            reasons.append(("caution", f'{entry["title"]} is {CATEGORIES.get(entry.get("category"), CATEGORIES["other"])[0].lower()} software. Fine if you installed it on purpose.'))
        elif r >= 3:
            reasons.append(("danger", entry.get("watch") or f'{entry["title"]} is commonly abused.'))
    if exe and any(re.search(p, exe, re.I) for p in TEMP_PATHS):
        reasons.append(("caution", "Runs from a temporary or Downloads folder. Installed software normally lives in Applications or system folders."))
    if entry and entry.get("system") and exe:
        plats = entry.get("platforms") or [_platform()]
        if not any(re.search(p, exe, re.I) for plat in plats for p in SYSTEM_PATHS.get(plat, [])):
            reasons.append(("danger", f"Named like the system process {entry['title']} but runs from {exe}. Malware often copies system names."))
    return reasons


def assess_connection(c, entry, org):
    """Verdict for one connection. c: a connection dict from local.sockets()."""
    reasons = list(assess_process(c["process"], c.get("exe"), entry))
    port, scope = c["rport"], c["scope"]
    public = scope == "public"
    if public and port in SUSPICIOUS_REMOTE_PORTS:
        lvl, text = SUSPICIOUS_REMOTE_PORTS[port]
        reasons.append((lvl, text))
    if public and (c["process"] or "").lower() in SHELL_NAMES:
        reasons.append(("caution", f'{c["process"]} is a command shell or scripting tool with a direct connection to an internet server.'))
    if public and port >= 1024 and port not in (5223, 5228, 3478, 8443, 8080, 4070, 27036, 41641) and not c.get("rhost") and org == "Unknown" and port < 49152:
        reasons.append(("info", f"Unidentified server on an uncommon port ({port}). Look up the owner below."))
    if entry and public and entry.get("expect") and org not in ("Unknown",) and org not in entry["expect"] \
            and not any(x.lower() in org.lower() for x in entry["expect"]):
        reasons.append(("info", f'{entry["title"]} usually talks to {", ".join(entry["expect"][:4])}; this server belongs to {org}.'))
    if port == 80 and public:
        reasons.append(("info", "Plain HTTP: the content is not encrypted. Common for update checks and certificate status (OCSP), not for logins."))
    level = LEVELS[_worst(reasons)]
    if not reasons:
        reasons.append(("ok", "Expected: a known program talking to the kind of service it normally uses."))
    return {"level": level, "reasons": [{"level": l, "text": t} for l, t in reasons]}


def assess_listen(l, entry):
    reasons = list(assess_process(l["process"], l.get("exe"), entry))
    info = l["info"]
    if l["exposed"]:
        if info["risk"] >= 3:
            reasons.append(("danger", f'{info["name"]} is reachable from other devices. {info["risk_note"]}'))
        elif info["risk"] == 2:
            reasons.append(("caution", f'{info["name"]} is reachable from other devices. {info["risk_note"]}'))
        elif entry and entry.get("category") in ("remote-access", "tunnel"):
            reasons.append(("caution", "Accepts remote connections from other devices."))
        elif l["proto"] == "udp" and l["port"] in (5353, 1900, 137, 138, 3722, 5355):
            reasons.append(("ok", f'Listens for {info["name"]} discovery traffic on the local network, which is normal.'))
        elif entry and entry.get("risk", 0) <= 1 and info["risk"] <= 1:
            reasons.append(("ok", f'Accepts connections from other devices on your network, as {entry["title"]} is designed to.'))
        else:
            reasons.append(("info", "Reachable from other devices on your network (bound to all interfaces)."))
    level = LEVELS[_worst(reasons)]
    if not reasons:
        reasons.append(("ok", "Only this computer can connect (bound to localhost)."))
    return {"level": level, "reasons": [{"level": l2, "text": t} for l2, t in reasons]}


def catalog_public():
    return {
        "processes": [entry_public(e) | {"names": e.get("names", []), "platforms": e.get("platforms", [])} for e in PROCESSES],
        "orgs": [{"name": o["name"], "about": o.get("about", ""), "kind": o.get("kind", ""), "nets": o.get("nets", [])} for o in ORGS],
        "categories": {k: {"label": v[0], "control": v[1]} for k, v in CATEGORIES.items()},
        "suspicious_ports": {str(k): {"level": v[0], "text": v[1]} for k, v in SUSPICIOUS_REMOTE_PORTS.items()},
    }


def describe_connection(c, entry, org):
    """One plain sentence: who, to whom, over what."""
    who = entry["title"] if entry else c["process"]
    p = port_info(c["rport"])
    where = c.get("rhost") or c["rip"]
    svc = p["name"] if p["name"] not in ("Unknown", "Ephemeral") else f"port {c['rport']}"
    if c["rport"] >= 49152 and c["lport"] < 49152:
        return f"{where} ({org}) connected in to {who} on local port {c['lport']}."
    return f"{who} is connected to {where} ({org}) over {svc}."


# Used by scripts/gen_field_guide.py
def all_entries():
    return PROCESSES, ORGS


if __name__ == "__main__":
    print(len(PROCESSES), "processes,", len(ORGS), "organisations")
    for name, exe in [("claude", "/Applications/Claude.app/Contents/Resources/claude-code/claude"), ("2.1.330", os.path.expanduser("~/.local/share/claude/versions/2.1.330"))]:
        print(name, "->", (match_process(name, exe) or {}).get("id"))

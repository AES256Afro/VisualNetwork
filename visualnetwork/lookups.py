"""On-demand detail for the field guide: who signed a program, what started it, and who owns an IP address."""
import ipaddress
import json
import os
import re
import subprocess
import threading
import time
import urllib.request

import psutil

from . import paths
from .local import IS_MAC, IS_WIN, run

_sig_cache = {}
RDAP_PATH = os.path.join(paths.DATA, "rdap.json")
_rdap = None
_rdap_lock = threading.Lock()


# ---------- programs ----------

def signature(exe):
    """Code signature of an executable: who signed it and whether macOS / Windows trusts it."""
    if not exe or not os.path.exists(exe):
        return {"known": False}
    if exe in _sig_cache:
        return _sig_cache[exe]
    res = {"known": False}
    if IS_MAC:
        target = exe
        m = re.match(r"(.+?\.(app|appex|framework))/", exe)
        if m:
            target = m.group(1)  # sign checks apply to the bundle, which carries the identity
        try:
            out = subprocess.run(["codesign", "-dv", "--verbose=2", target], capture_output=True, text=True, timeout=10, errors="replace").stderr
        except Exception:
            out = ""
        auth = re.findall(r"^Authority=(.+)$", out, re.M)
        team = re.search(r"^TeamIdentifier=(.+)$", out, re.M)
        ident = re.search(r"^Identifier=(.+)$", out, re.M)
        if "not signed at all" in out:
            res = {"known": True, "signed": False, "summary": "Not code-signed. Apple-distributed and most commercial software is signed."}
        elif "Signature=adhoc" in out:
            res = {"known": True, "signed": True, "adhoc": True, "identifier": ident.group(1) if ident else "",
                   "summary": "Signed ad hoc (no developer identity). Typical for tools you built or installed with a package manager."}
        elif auth:
            who = auth[0]
            ident_s = ident.group(1) if ident else ""
            team_s = team.group(1) if team and team.group(1) != "not set" else ""
            os_part = who in ("Software Signing", "macOS Software Signing")
            app_store = who == "Apple Mac OS Application Signing"
            if os_part:
                summary = "Signed by Apple as part of macOS."
            elif app_store:
                # App Store apps carry Apple's distribution signature; the developer shows up only as a team ID.
                summary = f"Installed from the Mac App Store ({ident_s}, developer team {team_s}). Apple reviewed and re-signed it."
            elif who.startswith("Developer ID Application:"):
                summary = f"Signed by {who.split(':', 1)[1].strip()} with an Apple Developer ID."
            elif who.startswith("Apple Development:"):
                summary = f"Signed with a development certificate ({who.split(':', 1)[1].strip()}): a build made on a developer's machine."
            else:
                summary = f"Signed by {who}."
            res = {"known": True, "signed": True, "authority": who, "chain": auth, "team": team_s, "identifier": ident_s,
                   "apple": os_part, "app_store": app_store, "summary": summary}
    elif IS_WIN:
        # Arguments after -Command are joined into the script text, so the path goes in through the environment.
        ps = ("$s=Get-AuthenticodeSignature -LiteralPath $env:VN_EXE;"
              "[pscustomobject]@{Status=[string]$s.Status;Subject=$s.SignerCertificate.Subject} | ConvertTo-Json -Compress")
        out = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=15, env={**os.environ, "VN_EXE": exe})
        try:
            d = json.loads(out)
            subj = d.get("Subject") or ""
            cn = re.search(r"CN=\"?([^,\"]+)", subj)
            ok = d.get("Status") == "Valid"
            res = {"known": True, "signed": bool(subj), "valid": ok, "authority": cn.group(1) if cn else subj,
                   "summary": (f"Signed by {cn.group(1) if cn else subj}" + ("" if ok else f" (status: {d.get('Status')})")) if subj else "Not signed."}
        except Exception:
            pass
    _sig_cache[exe] = res
    return res


def process_info(pid):
    try:
        p = psutil.Process(int(pid))
    except Exception as e:
        return {"error": f"Process {pid} is gone or not visible ({type(e).__name__})."}
    info = {"pid": p.pid}
    with p.oneshot():
        for k, fn in (("name", p.name), ("exe", p.exe), ("user", p.username), ("started", p.create_time), ("status", p.status)):
            try:
                info[k] = fn()
            except Exception:
                info[k] = None
        try:
            info["cmdline"] = " ".join(p.cmdline())[:1000]
        except Exception:
            info["cmdline"] = None
    chain = []
    try:
        for parent in p.parents()[:6]:
            try:
                chain.append({"pid": parent.pid, "name": parent.name()})
            except Exception:
                chain.append({"pid": parent.pid, "name": "?"})
    except Exception:
        pass
    info["parents"] = chain
    info["signature"] = signature(info.get("exe"))
    return info


# ---------- IP ownership (RDAP) ----------

def _load():
    global _rdap
    if _rdap is None:
        try:
            with open(RDAP_PATH) as f:
                _rdap = json.load(f)
        except Exception:
            _rdap = {}
    return _rdap


def cached(ip):
    return _load().get(ip)


def all_cached():
    return dict(_load())


def _fetch(url):
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/rdap+json", "User-Agent": "VisualNetwork"})
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read())
    except Exception:
        # python.org builds on macOS ship without a CA bundle; curl uses the OS trust store.
        out = run(["curl", "-sSfL", "--max-time", "15", "-H", "Accept: application/rdap+json", url], timeout=20)
        return json.loads(out) if out else None


def _vcard_name(entity):
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if item and item[0] == "fn":
            return item[3]
    return ""


def whois(ip):
    """Owner of a public IP from the regional internet registry (RDAP via rdap.org). Sends only the IP address."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return {"error": "not an IP address"}
    if not a.is_global:
        return {"error": "private or reserved address: it belongs to your own network, not a company on the internet"}
    hit = cached(ip)
    if hit and time.time() - hit.get("fetched", 0) < 30 * 86400:
        return hit
    data = _fetch(f"https://rdap.org/ip/{ip}")
    if not data:
        return {"error": "the registry lookup failed (offline, or rate limited); try again later"}
    orgs, abuse = [], ""
    for e in data.get("entities", []) or []:
        roles = e.get("roles", [])
        name = _vcard_name(e)
        if name and ("registrant" in roles or "administrative" in roles or not orgs):
            orgs.append(name)
        for sub in e.get("entities", []) or []:
            if "abuse" in sub.get("roles", []):
                for item in (sub.get("vcardArray") or [None, []])[1]:
                    if item and item[0] == "email":
                        abuse = item[3]
    rng = ""
    if data.get("startAddress") and data.get("endAddress"):
        rng = f'{data["startAddress"]} - {data["endAddress"]}'
    res = {"ip": ip, "org": orgs[0] if orgs else (data.get("name") or ""), "network_name": data.get("name", ""),
           "handle": data.get("handle", ""), "country": data.get("country", ""), "range": rng, "abuse": abuse,
           "source": (data.get("port43") or "").replace("whois.", "").upper() or "RDAP", "fetched": time.time()}
    with _rdap_lock:
        _load()[ip] = res
        os.makedirs(os.path.dirname(RDAP_PATH), exist_ok=True)
        with open(RDAP_PATH + ".tmp", "w") as f:
            json.dump(_rdap, f)
        os.replace(RDAP_PATH + ".tmp", RDAP_PATH)
    return res

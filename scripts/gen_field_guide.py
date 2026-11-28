#!/usr/bin/env python3
"""Write docs/FIELD-GUIDE.md from the same reference data the app uses (catalog_data.py, knowledge.py).

  python3 scripts/gen_field_guide.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from visualnetwork import catalog  # noqa: E402
from visualnetwork.knowledge import GLOSSARY, PORTS  # noqa: E402

RISK = {0: "", 1: "worth knowing", 2: "check you set it up", 3: "dangerous if unexpected"}
PLAT = {"mac": "macOS", "win": "Windows", "linux": "Linux"}


def cell(t):
    return str(t or "").replace("|", "\\|").replace("\n", " ")


def main():
    procs, orgs = catalog.all_entries()
    out = ["# VisualNetwork field guide", "",
           "What the programs, servers and ports that VisualNetwork shows are, why they use the network, and what would be a red flag. "
           "The app shows the same text when you click something; this file is generated from it by `scripts/gen_field_guide.py`.", "",
           "Contents: [How verdicts work](#how-verdicts-work) · [Programs](#programs) · [Organisations](#organisations) · [Ports](#ports) · [Concepts](#concepts)", "",
           "## How verdicts work", "",
           "| Verdict | Meaning |", "|---|---|",
           "| Looks normal | A known program talking to the kind of service it normally uses. |",
           "| Worth a look | Unusual or not identified. Usually fine. |",
           "| Check you set this up | Could be legitimate (remote access, tunnels, exposed servers). Confirm you installed it. |",
           "| Looks dangerous | Matches a pattern commonly used by malware or attackers. |", "",
           "Signals that raise a verdict: a system process name running from outside the system folders; a program running from Downloads, a temp folder or the Trash; "
           "remote-access, tunnel and peer-to-peer software; command shells holding internet connections; connections to the remote ports below; "
           "an unidentified server on an uncommon port; a program talking to organisations it does not normally use; risky services reachable from other devices.", "",
           "### Remote ports that stand out", "", "| Port | Verdict | Why |", "|---|---|---|"]
    for p, (lvl, text) in sorted(catalog.SUSPICIOUS_REMOTE_PORTS.items()):
        out.append(f"| {p} | {lvl} | {cell(text)} |")
    out += ["", "## Programs", ""]
    by_cat = {}
    for e in procs:
        by_cat.setdefault(e.get("category", "other"), []).append(e)
    for key, (label, control) in catalog.CATEGORIES.items():
        entries = by_cat.get(key)
        if not entries:
            continue
        out += [f"### {label}", "", f"_{control}_", ""]
        for e in sorted(entries, key=lambda x: x["title"].lower()):
            names = ", ".join(f"`{n}`" for n in e.get("names", [])[:6])
            meta = " · ".join(filter(None, [e.get("vendor", ""), ", ".join(PLAT.get(p, p) for p in e.get("platforms", [])), RISK.get(e.get("risk", 0), "")]))
            out.append(f"**{e['title']}**" + (f" ({meta})" if meta else ""))
            if names:
                out.append(f"Process names: {names}  ")
            out.append(e.get("what", "") + "  ")
            if e.get("network"):
                out.append(f"Network: {e['network']}  ")
            if e.get("expect"):
                out.append(f"Normally talks to: {', '.join(e['expect'])}  ")
            if e.get("watch"):
                out.append(f"Red flag: {e['watch']}  ")
            if e.get("control"):
                out.append(f"Stop or allow: {e['control']}  ")
            out.append("")
    out += ["## Organisations", "", "| Organisation | Kind | What their servers are | Address ranges |", "|---|---|---|---|"]
    for o in sorted(orgs, key=lambda x: x["name"].lower()):
        out.append(f"| {cell(o['name'])} | {cell(o.get('kind'))} | {cell(o.get('about'))} | {cell(', '.join(o.get('nets', [])))} |")
    out += ["", "## Ports", "", "| Port | Service | What it is | Why it matters |", "|---|---|---|---|"]
    for p, (name, about, note, risk) in sorted(PORTS.items()):
        out.append(f"| {p} | {cell(name)} | {cell(about)} | {cell(note)} |")
    out += ["", "## Concepts", ""]
    for k, v in GLOSSARY.items():
        out.append(f"**{k.replace('_', ' ')}**: {v}  ")
    os.makedirs(os.path.join(ROOT, "docs"), exist_ok=True)
    path = os.path.join(ROOT, "docs", "FIELD-GUIDE.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")
    print(f"wrote {path}: {len(procs)} programs, {len(orgs)} organisations, {len(PORTS)} ports")


if __name__ == "__main__":
    main()

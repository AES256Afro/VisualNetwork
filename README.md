# VisualNetwork

Local web app that shows everything on your network: each device on the LAN, every port open on this computer and the program behind it, who each app talks to on the internet, Pi-hole DNS activity per device, and a basic vulnerability scan. Runs on macOS and Windows (Linux mostly works).

Five views share one backend and the same live data; each links to the others:

| Page | Style | Good for |
|---|---|---|
| `constellation.html` | Dark force graph with animated traffic, list drawers (devices, ports, findings, activity, DNS, learn) that fly the graph to what you click | Exploring |
| `console.html` | Dashboard: KPI tiles, sortable tables, activity log, findings export | Investigating |
| `orbit.html` | Radial rings (computer, apps, LAN, internet) with plain-English notes, a guided tour and a quiz | Learning |
| `pulse.html` | Live timeline: bandwidth, connection lifetimes per app, device and scan events, DNS | Watching |
| `flow.html` | Sankey: apps to ports to organisations, devices to DNS domains, devices to exposed services | Seeing where traffic goes |
| `guide.html` | Field Guide: every app, server and open port explained, a searchable reference, the warning signs, and a Markdown report export | Knowing what everything is |

Every detail panel in every view answers the same questions: what is this program or server, who signed it and what started it, where does it connect and who runs those servers, does it look normal (with the reasons), and how to stop or allow it. The reference text is in `visualnetwork/catalog_data.py` and `visualnetwork/knowledge.py`; [docs/FIELD-GUIDE.md](docs/FIELD-GUIDE.md) is generated from it (`python3 scripts/gen_field_guide.py`).

## Run

Needs Python 3.10+ and `psutil`. The native window also needs `pywebview`.

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python run.py             # browser version, opens http://127.0.0.1:8765
.venv/bin/python app.py             # same app in its own window
.venv/bin/python run.py --demo      # sample home network, no scanning
sudo .venv/bin/python run.py        # macOS: also see ports owned by system processes
```

Devices are rediscovered every 15 minutes (`--discover-every MIN`, 0 to turn it off). Known devices are remembered in `data/devices.json`: anything that joins after the first sweep is marked new until you mark it known, and devices that stop answering stay on the map as offline.

On Windows every program's ports are visible without admin rights. Run as Administrator to also see the user and command line of system processes. When Windows Defender Firewall asks whether to allow Python, allow it on private networks: mDNS and UPnP replies are dropped otherwise, so devices appear without names.

## Desktop app

```bash
.venv/bin/pip install pyinstaller pillow
.venv/bin/python build.py
```

This builds `dist/VisualNetwork.app` and `dist/VisualNetwork-<version>-macos-<arch>.zip` on macOS (`dist/VisualNetwork/VisualNetwork.exe` and a zip on Windows). Drag the app to Applications. It keeps its settings, device list and vendor database in `~/Library/Application Support/VisualNetwork` (`%APPDATA%\VisualNetwork` on Windows).

### First launch of a downloaded copy

The app is signed ad hoc, not notarized, so the first time you open a copy downloaded from the internet (for example from the GitHub release) macOS says *"VisualNetwork" Not Opened: Apple could not verify "VisualNetwork" is free of malware*. Right-click > Open no longer gets past this (Apple removed it in macOS 15). Either:

- Click **Done**, open **System Settings > Privacy & Security**, scroll to **Security**, click **Open Anyway** next to the VisualNetwork message, enter your password and confirm. It opens normally after that.
- Or remove the download flag from this one app in Terminal:

  ```bash
  xattr -dr com.apple.quarantine /Applications/VisualNetwork.app
  ```

An app you build yourself with `build.py` is not flagged and opens directly.

On Windows, unzip `VisualNetwork-<version>-windows-x64.zip` anywhere and run `VisualNetwork.exe` from the `VisualNetwork` folder. The exe is not code-signed, so SmartScreen says *Windows protected your PC*: click **More info**, then **Run anyway**. Allow the firewall prompt on private networks. The window uses the Microsoft Edge WebView2 Runtime, which ships with Windows 11 (install it from Microsoft on Windows 10 if the window stays blank).

### Local Network access

On first launch macOS asks for **Local Network** access. Allow it: without it macOS hides hardware addresses, Bonjour names and reverse DNS from the app, and only ping gets through. To change it later: System Settings > Privacy & Security > Local Network. Rebuilding changes the signature, and macOS may ask again.

## AI assistant (local model)

Every detail panel has an **Ask AI** button, and the Field Guide has **Ask AI about my network**. The question goes to a model running on this computer through any OpenAI-compatible server: LM Studio, Ollama and llama.cpp are found automatically, and the model already loaded in LM Studio is used unless you pick another in **AI settings**. Nothing about your network leaves the machine.

- The model gets a compact set of facts for the thing you asked about (field guide entry, verdict reasons, signature, parent process, connections grouped by organisation, open ports), about 200 to 1,500 tokens.
- It is advisory only: it cannot scan, block or change anything, and the app's own verdicts stay the source of truth. Names, banners, DNS names and other text reported by devices are passed as untrusted data, since a hostile device can put instructions in its name.
- Reasoning models (Gemma 4, Qwen 3.5) are asked not to think first (`reasoning_effort: "none"`): with Gemma 4 E4B that turns a cut-off answer into a complete one that starts in under a second. "Let the model think" in AI settings turns it back on.
- In LM Studio, start the server from the Developer tab (or `lms server start`) and load a model. Small models (4B to 9B) work for explanations; they can still get details wrong.

## What it collects

- **This computer**: interfaces, listening TCP/UDP sockets and whether they are bound to all interfaces (reachable from the LAN), established connections with the owning process, firewall state. Uses `psutil`; on macOS without sudo, processes owned by other users are hidden and the UI says how many.
- **LAN devices**: ping sweep of the local /24, the OS ARP table, mDNS/Bonjour service browsing, SSDP/UPnP (with the device description XML), reverse DNS. MAC vendors come from the IEEE OUI registry, downloaded once to `data/oui.csv`. Randomized ("private Wi-Fi") MACs are detected. Device type is guessed from services, vendor and open ports.
- **Remote hosts**: reverse DNS, grouped into organisations by name and well-known IP ranges.
- **Pi-hole**: v6 REST API (password or app password) or v5 `api.php` (API token). Per-device query counts and the domains each device looked up, blocked ones marked. Settings live in `config.json` (mode 600, gitignored).
- **Vulnerability checks**: TCP connect scan of 45 common ports on private addresses only, banner grabbing, HTTP `HEAD` for server headers and Basic auth over plain HTTP, rules for Telnet, exposed databases, RDP, ADB, RTSP cameras, UPnP on the router, old OpenSSH, embedded web servers. If `nmap` is installed, a per-device deep scan runs `nmap -sV --script vulners` for CVE lookups.
- **Identification**: each program is matched against the field guide by name and executable path, its code signature is read on demand (`codesign` on macOS, `Get-AuthenticodeSignature` on Windows), and its parent processes are shown. Servers are named from reverse DNS and known address ranges; **Look up the owner** asks the regional internet registry over RDAP (rdap.org) and sends only that IP address, as does **Identify unknown servers** for all unidentified ones. Results are cached in `data/rdap.json`. Links to ipinfo, bgp.he.net, AbuseIPDB, VirusTotal and Shodan open those sites with the IP only when clicked.
- **History**: a background sampler records connections and listening ports opening and closing, devices joining, leaving and changing IP, scans, and throughput every 3 seconds for the last hour (`/api/history?since=`).

## Security of the app itself

- Binds to `127.0.0.1` only.
- Rejects requests whose `Host` header is not localhost (blocks DNS rebinding).
- POST endpoints require an `X-VisualNetwork: 1` header, which other websites cannot send without a CORS preflight the server never approves.
- Port scans refuse public IP addresses.

## Layout

```
run.py                     entry point (browser)
app.py                     entry point (native window via pywebview)
build.py, VisualNetwork.spec  PyInstaller packaging for .app / .exe
assets/                    app icon (SVG source and 1024 px PNG)
visualnetwork/server.py    HTTP server, job runner, snapshot assembly
visualnetwork/paths.py     where files live (project folder, or the user data folder when packaged)
visualnetwork/local.py     interfaces, sockets, processes, gateway, firewall
visualnetwork/discover.py  ping sweep, ARP, mDNS, SSDP, OUI, device classification
visualnetwork/scan.py      port scan, banners, findings, nmap
visualnetwork/pihole.py    Pi-hole v5/v6 client
visualnetwork/knowledge.py port reference and glossary used by the UI
visualnetwork/catalog.py   field guide engine: program and organisation matching, verdicts
visualnetwork/catalog_data.py  field guide text: programs and organisations
visualnetwork/lookups.py   code signatures, parent processes, RDAP owner lookups
visualnetwork/ai.py        local model assistant: server detection, facts for each question, streaming
scripts/gen_field_guide.py writes docs/FIELD-GUIDE.md
visualnetwork/history.py   background sampler, event log, throughput series
visualnetwork/demo.py      sample network for --demo
static/common.js|css       shared data layer, detail panels, icons
static/*.html              launcher (index.html), the five views and the Field Guide
```

## Open

- The macOS app is not notarized (needs an Apple Developer Program membership and a Developer ID certificate), so every downloaded copy needs the Open Anyway step above. The Windows exe is not code-signed either, so SmartScreen warns on first launch, and some antivirus tools flag PyInstaller builds.
- Sweeps are limited to a /24; larger subnets sweep only the /24 around this computer.
- Windows is tested on Windows 11 with English system language. Other languages should work (tool output is decoded with the OEM code page and the firewall state comes from PowerShell) but have not been tried.

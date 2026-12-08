# VisualNetwork

See every device on your network, every port open on your computer and the program behind it, and every server your apps talk to. Each one comes with a plain-language explanation and a verdict on whether it looks normal. Runs on macOS and Windows; everything stays on your computer.

![Animated tour: Constellation with live traffic flying to a camera and opening its panel, Orbit's guided tour, and Flow switching modes](docs/screenshots/animations.gif)

**[Download the latest release](https://github.com/AES256Afro/VisualNetwork/releases/latest)**: `VisualNetwork-<version>-macos-universal.zip` (Apple Silicon and Intel Macs) or `VisualNetwork-<version>-windows-x64.zip` (Windows 10 and 11). On a Mac, Homebrew works too. Install steps are [below](#install).

## Features

- **Devices on your network.** Ping sweep, ARP table, Bonjour (mDNS) and UPnP discovery, MAC vendor lookup, and a guess at each device's type (router, camera, TV, phone, printer, smart plug, NAS). Devices are remembered between runs: new ones are flagged until you mark them known, and devices that stop answering stay on the map as offline.
- **Ports and programs on this computer.** Every listening port with the program that owns it, and whether other devices can reach it. Every live connection with the program that opened it and the organisation that runs the other end.
- **Port scan and findings.** Scans 45 common ports on your own devices and flags Telnet, exposed databases, Remote Desktop, Android debug, open camera streams, logins over plain HTTP, UPnP on the router and old SSH servers. With `nmap` installed, a deep scan adds CVE lookups for the software versions it finds.
- **Field Guide.** Reference text for 265 programs, 86 organisations and 138 ports. Click anything to see what it is, who signed it, what started it, where it connects, whether that looks normal and why, and how to stop or allow it.
- **AI assistant.** Ask a model running on your own computer (LM Studio, Ollama or llama.cpp) about any finding. It answers from the facts the app collected.
- **Pi-hole.** Connect a Pi-hole (v5 or v6) to see which device looks up which domain, with blocked lookups marked.
- **History.** Connections and ports opening and closing, devices joining and leaving, scans, and bandwidth, sampled every 3 seconds for the last hour.
- **Reports.** Export everything on the network, with explanations and verdicts, as a Markdown file. Export findings as CSV or JSON.

## Views

Five views of the same live data, plus the Field Guide. Each one links to the others. Console, Orbit, Flow, the Field Guide and the launcher have a light and a dark theme that follow your system setting (Console and Orbit also have a switch); Constellation and Pulse are dark only.

| Light | Dark |
|---|---|
| ![The launcher with a card for each view, light theme](docs/screenshots/index-light.webp) | ![The launcher with a card for each view, dark theme](docs/screenshots/index-dark.webp) |

### Constellation

A live graph: your network on the left, this computer and its apps in the middle, the internet on the right. Dots move along active connections. Drawers list devices, ports, findings, activity, DNS and reference text; click an item and the graph flies to it.

![Constellation: devices on the network on the left, this computer and its apps in the middle, internet organisations on the right](docs/screenshots/constellation.webp)

![A camera selected in Constellation: its open ports explained, with Telnet flagged as dangerous](docs/screenshots/constellation-device.webp)

### Console

A dashboard with bandwidth, sortable tables for devices, ports, connections and DNS, an activity log, findings with export, and multi-select port scans.

| Light | Dark |
|---|---|
| ![Console overview: device, port, connection and finding counts, a bandwidth chart and a topology strip, light theme](docs/screenshots/console-light.webp) | ![Console overview: device, port, connection and finding counts, a bandwidth chart and a topology strip, dark theme](docs/screenshots/console-dark.webp) |

### Orbit

Rings from the centre out: this computer, its apps, your devices, the internet. The side column describes what is happening in plain sentences. A guided tour walks through your own network, and a lesson library and quiz explain ports and concepts.

| Light | Dark |
|---|---|
| ![Orbit: concentric rings for apps, devices and internet organisations, with field notes beside them, light theme](docs/screenshots/orbit-light.webp) | ![Orbit: concentric rings for apps, devices and internet organisations, with field notes beside them, dark theme](docs/screenshots/orbit-dark.webp) |

### Pulse

A timeline of the last hour: bandwidth, each connection as a bar from open to close, devices joining and leaving, scans, and DNS lookups. Drag to select a time range; scrub back through history.

![Pulse: bandwidth chart above swimlanes of connection bars for each app](docs/screenshots/pulse.webp)

### Flow

Sankey diagrams in three modes: apps to services to organisations, devices to the domains they look up, and devices to the services they expose by risk level.

| Light | Dark |
|---|---|
| ![Flow: apps on the left, services in the middle, organisations on the right, light theme](docs/screenshots/flow-light.webp) | ![Flow: apps on the left, services in the middle, organisations on the right, dark theme](docs/screenshots/flow-dark.webp) |

### Field Guide

Everything using the network right now, with anything flagged at the top. A searchable reference of programs, organisations and ports, and a page on the warning signs the verdicts are based on.

| Light | Dark |
|---|---|
| ![Field Guide: counts by verdict, flagged apps first, then every app with what it is and who it talks to, light theme](docs/screenshots/guide-light.webp) | ![Field Guide: counts by verdict, flagged apps first, then every app with what it is and who it talks to, dark theme](docs/screenshots/guide-dark.webp) |

The same reference is in [docs/FIELD-GUIDE.md](docs/FIELD-GUIDE.md).

## Verdicts

Every program, connection, server and port gets one of four verdicts, with the reasons listed:

| Verdict | Meaning |
|---|---|
| Looks normal | A known program talking to the kind of service it normally uses. |
| Worth a look | Unusual or not identified. Usually fine. |
| Check you set this up | Could be legitimate: remote access tools, tunnels, services other devices can reach. |
| Looks dangerous | Matches a pattern used by malware or attackers. |

Signals that raise a verdict: a system process name running from outside the system folders, a program running from Downloads or a temp folder, remote access and tunnel software, a command shell holding an internet connection, connections to known backdoor or mining ports, Telnet or Windows file sharing to the internet, and risky services reachable from other devices.

Program signatures are read live (`codesign` on macOS, Authenticode on Windows), so "Signed by Google LLC" or "Installed from the Mac App Store" comes from the file itself. **Look up the owner** asks the regional internet registry (RDAP) who holds a server's address.

## AI assistant

**Ask AI** in any detail panel, or **Ask AI about my network** in the Field Guide, sends the question to a model on your computer. LM Studio, Ollama and llama.cpp are found automatically, and the model already loaded in LM Studio is used.

| Light | Dark |
|---|---|
| ![The AI drawer explaining what to fix on a camera with Telnet, an embedded web server and an open video stream, light theme](docs/screenshots/ask-ai-light.webp) | ![The AI drawer explaining what to fix on a camera with Telnet, an embedded web server and an open video stream, dark theme](docs/screenshots/ask-ai-dark.webp) |

- Nothing about your network leaves the machine.
- The model gets a compact set of facts for the item you asked about (200 to 1,500 tokens) and answers from those.
- It cannot scan, block or change anything, and it is told not to overrule the app's verdicts.
- Text reported by devices (names, banners, DNS names) is passed as untrusted data, since a hostile device can put instructions in its name.
- Reasoning models (Gemma 4, Qwen 3.5) are asked to answer without reasoning first. On Gemma 4 E4B the answer then starts in under a second instead of being cut off. "Let the model think" in AI settings turns reasoning back on.

Small models (4B to 9B parameters) are enough for explanations, and can still get details wrong.

To set it up in LM Studio: download a model, load it, and start the server from the Developer tab (or run `lms server start`).

## Install

### macOS (Apple Silicon and Intel)

1. Install with Homebrew:

   ```bash
   brew tap aes256afro/tap
   brew trust --cask aes256afro/tap/visualnetwork
   brew install --cask visualnetwork
   ```

   Or download `VisualNetwork-<version>-macos-universal.zip` from the [latest release](https://github.com/AES256Afro/VisualNetwork/releases/latest), unzip it and drag **VisualNetwork.app** to Applications.
2. Open it. The app is signed with a Developer ID and notarized by Apple, so it opens like any downloaded app.
3. When macOS asks for **Local Network** access, allow it. Without it macOS hides hardware addresses, Bonjour names and reverse DNS from the app. To change it later: System Settings > Privacy & Security > Local Network. Each new version has a new signature, so macOS may ask again.

### Windows 10 and 11

1. Download `VisualNetwork-<version>-windows-x64.zip`, unzip it anywhere and run `VisualNetwork.exe` in the `VisualNetwork` folder.
2. The exe is not code-signed, so SmartScreen says *Windows protected your PC*. Click **More info**, then **Run anyway**.
3. When Windows Defender Firewall asks, allow VisualNetwork on **private** networks. Without this, devices still appear but without their names.

The window uses the Microsoft Edge WebView2 Runtime, which ships with Windows 11. On Windows 10, install it from Microsoft if the window stays blank.

Windows Defender's machine-learning check has flagged the unsigned exe as `Trojan:Win32/Bearfoos.A!ml`. The `!ml` suffix means a model's guess, not a match against known malware, and it is common for apps packaged with PyInstaller. If Defender blocks it, run from source or allow the file in Windows Security after checking it came from the release page.

Settings, the device list and the log are kept in `~/Library/Application Support/VisualNetwork` on macOS and `%APPDATA%\VisualNetwork` on Windows.

## Run from source

Needs Python 3.10 or later. Python 3.13 is the safest choice on Windows, where the native window depends on pythonnet.

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python run.py             # in your browser at http://127.0.0.1:8765
.venv/bin/python app.py             # in its own window
.venv/bin/python run.py --demo      # a sample home network, no scanning
sudo .venv/bin/python run.py        # macOS: also see ports owned by system processes
```

On Windows use `.venv\Scripts\python`. Every program's ports are visible without admin rights; run as administrator to also see the user and command line of system processes.

Devices are rediscovered every 15 minutes (`--discover-every MIN`, 0 to turn it off).

### Build the app

```bash
.venv/bin/pip install pyinstaller pillow
.venv/bin/python build.py
```

On macOS this builds `dist/VisualNetwork.app` and `dist/VisualNetwork-<version>-macos-<arch>.zip`, universal (Apple Silicon and Intel) when the Python is the universal2 one from python.org. Set `VN_SIGN_IDENTITY` to a Developer ID Application identity and `VN_NOTARY_PROFILE` to a notarytool keychain profile to sign and notarize it; on Windows, `dist/VisualNetwork/VisualNetwork.exe` and `dist/VisualNetwork-<version>-windows-x64.zip`. A copy you build yourself is not quarantined and opens directly.

### Update the screenshots

The README images come from the demo network. Start a demo server, then run the script (Node 22 or later and Google Chrome):

```bash
.venv/bin/python run.py --demo --no-browser --port 8790
node scripts/screenshots.mjs shots              # every screenshot into docs/screenshots
node scripts/screenshots.mjs shots pulse        # only the named ones
node scripts/screenshots.mjs gif                # docs/screenshots/animations.gif
```

It refuses to run against a server showing live data. Console and Pulse wait until the demo has five minutes of history, and the Ask AI shots are skipped when no local model server is running. The shots and the GIF's scenes are listed in `scripts/screenshots.json`.

## What it collects

- **This computer:** interfaces, listening TCP and UDP sockets and whether they are bound to all interfaces, live connections with the owning process, firewall state. On macOS without sudo, processes owned by other users are hidden and the app says how many.
- **Devices:** ping sweep of the local /24, the ARP table, Bonjour service browsing, UPnP (with each device's description), reverse DNS. MAC vendors come from the IEEE registry, downloaded once. Randomized ("private Wi-Fi") MAC addresses are detected.
- **Servers:** reverse DNS and known address ranges name the organisation. RDAP lookups happen only when you click **Look up the owner** or **Identify unknown servers**, and send only the IP address. Links to ipinfo, bgp.he.net, AbuseIPDB, VirusTotal and Shodan open only when clicked.
- **Pi-hole:** v6 REST API (password or app password) or v5 `api.php` (API token). The password is stored in `config.json`, readable only by your user.
- **Port scans:** TCP connect scans of private addresses only; public addresses are refused.

## Security of the app itself

- The server listens on `127.0.0.1` only.
- Requests whose `Host` header is not localhost are rejected, which blocks DNS rebinding.
- Requests that change anything need an `X-VisualNetwork: 1` header, which other websites cannot send without a CORS preflight the server never approves.

## Project layout

```
run.py                        browser version
app.py                        native window (pywebview)
build.py, VisualNetwork.spec  PyInstaller packaging for .app and .exe
visualnetwork/server.py       HTTP server, jobs, device memory, snapshot
visualnetwork/local.py        interfaces, sockets, processes, gateway, firewall
visualnetwork/discover.py     ping sweep, ARP, mDNS, SSDP, vendor lookup, device types
visualnetwork/scan.py         port scan, banners, findings, nmap
visualnetwork/catalog.py      program and organisation matching, verdicts
visualnetwork/catalog_data.py Field Guide text for programs and organisations
visualnetwork/knowledge.py    port reference and glossary
visualnetwork/lookups.py      code signatures, parent processes, RDAP
visualnetwork/ai.py           local model assistant
visualnetwork/history.py      event log and bandwidth sampler
visualnetwork/pihole.py       Pi-hole v5 and v6 client
visualnetwork/paths.py        file locations from source and when packaged
visualnetwork/demo.py         sample network for --demo
static/                       the views, shared panels and styles
scripts/gen_field_guide.py    writes docs/FIELD-GUIDE.md
scripts/screenshots.mjs       README screenshots and animation (headless Chrome)
scripts/make_gif.py           assembles the animation frames into a GIF
```

## Limits

- The Windows exe is not code-signed, so it needs the first-launch steps above. Some antivirus tools flag PyInstaller builds.
- Discovery sweeps one /24. On a larger subnet it sweeps the /24 around this computer.
- Only local AI model servers are supported.
- Windows is tested on Windows 11 in English.

Screenshots and the animation use the built-in demo network (`run.py --demo`).

## License

MIT. See [LICENSE](LICENSE).

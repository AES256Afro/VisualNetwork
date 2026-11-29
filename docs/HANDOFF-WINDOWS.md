# Handoff: make VisualNetwork work on Windows and ship a Windows build

You are picking this up on a Windows PC. The app was built and tested on macOS; the Windows code paths were written from the documented output formats of Windows tools but have never run on Windows. Your job is to make every feature work on Windows, package it as `VisualNetwork.exe`, and publish the zip as a GitHub release asset.

Read `README.md` first, then this file, then the code it points to.

## What the app is

A local network visualizer, learning tool and basic vulnerability scanner. A Python stdlib HTTP server (bound to 127.0.0.1) collects data and serves five HTML views from `static/`. `app.py` shows the same server in a native window through pywebview; `build.py` packages it with PyInstaller.

- Repo: https://github.com/AES256Afro/VisualNetwork (public). Current release: v0.4.0 (adds the local AI assistant; v0.3.0 added the Field Guide), macOS Apple Silicon only. This branch has `main` merged in up to v0.4.0.
- Version string: `visualnetwork/__init__.py`.
- No test suite. Verification is by running the app (see the checklist at the end).

### Backend modules

| File | Does | Windows-specific parts |
|---|---|---|
| `visualnetwork/local.py` | interfaces, listening sockets, connections + owning process (psutil), gateway, firewall state, background reverse DNS | `run()`, `default_gateway()` (`route print`), `firewall_state()` (`netsh`) |
| `visualnetwork/discover.py` | ping sweep, ARP table, mDNS, SSDP/UPnP, IEEE OUI vendor lookup, device classification | `ping -n 1 -w 600`, `arp -a` parsing (`aa-bb-cc-dd-ee-ff` form) |
| `visualnetwork/scan.py` | TCP connect scan of 45 ports, banners, risk findings, optional nmap | `nmap` via subprocess with `CREATE_NO_WINDOW` |
| `visualnetwork/history.py` | 3 s sampler: connection/port/device events, throughput series | none |
| `visualnetwork/server.py` | HTTP API, jobs, device memory, snapshot assembly | none |
| `visualnetwork/paths.py` | file locations; packaged builds use `%APPDATA%\VisualNetwork` | `win32` branch |
| `visualnetwork/pihole.py` | Pi-hole v5/v6 client | none |
| `visualnetwork/catalog.py` | Field Guide engine: matches programs by name and executable path, names servers, gives every socket a verdict | `SYSTEM_PATHS["win"]` (system-name impostor check), `SHELL_NAMES`, `TEMP_PATHS` Windows patterns |
| `visualnetwork/catalog_data.py` | Field Guide text: 257 programs (including Windows system processes and apps) and 86 organisations | Windows entries were written from documentation, never matched against a real Windows process list |
| `visualnetwork/lookups.py` | code signature, parent processes, command line; RDAP owner lookups | `signature()` Windows branch runs `Get-AuthenticodeSignature` through PowerShell; RDAP falls back to `curl` |
| `visualnetwork/ai.py` | AI assistant: finds LM Studio (:1234), Ollama (:11434) or llama.cpp (:8080), packs facts per question, streams answers | none expected; the streaming response path (`_ai_chat` in server.py) has only run on macOS |
| `app.py` | pywebview window; redirects output to a log file when packaged | pywebview uses Edge WebView2 + pythonnet on Windows |
| `build.py`, `VisualNetwork.spec` | PyInstaller build and zip | Windows branch of `build.py` |

### API (used by all views)

`GET /api/snapshot` (everything; every connection and listening socket carries `cat`, `org`, `org_via`, `story` and `assess`), `GET /api/history?since=<unix time>` (events + throughput), `GET /api/learn`, `GET /api/config`, `GET /api/catalog`, `GET /api/procinfo?pid=<pid>` (signature, parents, command line). POSTs need header `X-VisualNetwork: 1`: `/api/discover`, `/api/scan` (`{"targets": [ip, ...]}`), `/api/nmap` (`{"ip": ...}`), `/api/ack` (`{"ips": [...]}` or `{}`), `/api/config`, `/api/whois` (`{"ip": ...}`, RDAP), `/api/whois_unknown` (job), `/api/ai/chat` (`{"context": {"type": "process|remote|device|port|network", "id": ...}, "messages": [...]}`, answers as server-sent events). Also `GET /api/ai/status` (detected model servers and the active model). Requests must use a localhost `Host` header (DNS-rebinding guard), so test with `curl -H "Host: 127.0.0.1:8765" http://127.0.0.1:8765/api/snapshot`.

### Views

`static/index.html` (launcher), `constellation.html`, `console.html`, `orbit.html` + `orbit.js`, `pulse.html` + `pulse.js`, `flow.html`, and `guide.html` (Field Guide: Right now / Field guide / Warning signs, Markdown export). Shared code, the detail panels (process, server, port, device) and the AI drawer and settings dialog are in `static/common.js` / `common.css`. They should need no Windows changes; check them anyway. `controlBlock()` in common.js already shows a `New-NetFirewallRule` command on Windows; check it fills in the real program path.

## Setup on Windows

1. Install **Python 3.13 (64-bit) from python.org**, with "Add to PATH". Use 3.13 rather than 3.14: pywebview on Windows depends on pythonnet, which may not support 3.14 yet. If 3.14 works with pythonnet when you try it, that is fine too; note which you used.
2. Make sure the Microsoft Edge WebView2 Runtime is installed (it ships with Windows 11; on Windows 10 install it from Microsoft if `app.py` falls back to the old IE engine or fails).
3. In PowerShell:

```powershell
git clone -b windows https://github.com/AES256Afro/VisualNetwork.git
cd VisualNetwork
py -3.13 -m venv .venv
.venv\Scripts\pip install -r requirements.txt pyinstaller pillow
.venv\Scripts\python run.py --demo     # sample data, opens the browser
.venv\Scripts\python run.py            # live data
.venv\Scripts\python app.py            # native window
```

Windows Defender Firewall will ask whether to allow Python to communicate. Allow it on **private** networks: mDNS and SSDP replies arrive as inbound UDP and are dropped otherwise (ping and ARP still work, so devices appear without names).

## Known Windows risks to check and fix

1. **Output decoding (likely bug).** `local.run()` uses `subprocess.run(..., text=True)` with the strict default decoder. Windows tools print in the OEM code page; on a non-English system a byte that does not decode raises inside `run()`, which returns `""` and silently empties the ARP table, gateway and ping results. Add `errors="replace"` (and consider `encoding="oem"` on Windows) to `run()` and to the nmap call in `scan.py`.
2. **Gateway parsing.** `default_gateway()` takes the third column of the first `0.0.0.0 0.0.0.0` row from `route print -4 0.0.0.0`. With a VPN that row can say `On-link`. Only accept a value that is an IPv4 address, and prefer the row with the lowest metric whose interface address is on the primary LAN. Compare with `Get-NetRoute -DestinationPrefix 0.0.0.0/0`.
3. **Firewall state.** `firewall_state()` matches `State ON/OFF` in English `netsh` output; localized Windows prints other words and the app then reports "unknown". Prefer PowerShell: `Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json` (run through `run()` with `powershell -NoProfile -Command ...`), fall back to netsh.
4. **ARP parsing.** `arp -a` on Windows lists one block per interface, uses `aa-bb-cc-dd-ee-ff`, and includes `static` multicast/broadcast rows. The regex and filters in `discover.arp_table()` should already handle this; confirm against real output, including on a machine with a VPN or Hyper-V adapter.
5. **Ping.** `discover.ping()` treats output containing `TTL=` as alive. "Destination host unreachable" replies have no TTL, which is correct; confirm. 64 concurrent `ping.exe` children must not flash console windows (`CREATE_NO_WINDOW` is set in `run()`).
6. **Multicast.** `discover._mcast_socket()` binds to the LAN IP and sets `IP_MULTICAST_IF`. Check that mDNS (`mdns_browse`) and SSDP (`ssdp_discover`) get answers on Windows. Windows runs its own mDNS responder on UDP 5353; the app queries from an ephemeral port, which should not conflict.
7. **Processes.** `psutil.net_connections()` works without admin on Windows, but names of some system PIDs raise AccessDenied and show as `?`. Run once as Administrator to compare. The UI tells macOS users to use `sudo`; on Windows the equivalent text should say "Run as administrator". Search `static/` and `visualnetwork/` for `sudo` and make the wording platform-aware (`/api/snapshot` includes `host.os`).
8. **Reverse DNS.** Lookups run on daemon threads with a deadline (see `local._rdns_worker`, `discover.resolve_names`). Confirm a discovery finishes in under ~20 s and the app quits promptly.
9. **Windows-specific ports.** 5040, 5357, 7680 and 2869 are already in `visualnetwork/knowledge.py`. Add any other port a normal Windows PC listens on that shows as "Unknown" in the Field Guide, with one sentence on what it is. Keep the existing tone and risk scale.
10. **Field Guide matching on Windows.** Run this in the repo (not elevated, then elevated) and add or fix `catalog_data.py` entries until nothing common is left unmatched:

    ```powershell
    .venv\Scripts\python -c "from visualnetwork import local, catalog; s=local.sockets(); seen={(c['process'],c.get('exe') or '') for c in s['connections']+s['listening']}; [print('UNMATCHED', n, e) for n,e in sorted(seen) if not catalog.match_process(n,e)]"
    ```

    Windows process names include `.exe` (`svchost.exe`, `msedge.exe`); check the entries list both forms where needed. Entries for apps should match by executable path (`exe_patterns` with escaped backslashes, for example `r"\\Microsoft\\Edge\\Application\\"`). After changing the catalog, run `python scripts/gen_field_guide.py` to regenerate `docs/FIELD-GUIDE.md`.
11. **No false impostor flags.** System entries (`"system": True, "platforms": ["win"]`) are flagged as dangerous when the program runs outside `C:\Windows\`. Open the Field Guide's "Right now" tab and confirm that `svchost.exe`, `lsass.exe`, `services.exe`, `System` (PID 4, no path) and Defender are not flagged. Programs that legitimately live elsewhere (WindowsApps packages, `C:\Program Files\Windows Defender\`, `C:\ProgramData\Microsoft\Windows Defender\Platform\`) must either have `system` set to False or get their folder added to `SYSTEM_PATHS["win"]` in `catalog.py`.
12. **Signatures.** Click a few programs and check "Who made it": Microsoft binaries should read "Signed by Microsoft Windows" or "Microsoft Corporation", Chrome "Google LLC", unsigned tools "Not signed". `Get-AuthenticodeSignature` is slow on first call; if the panel takes more than a few seconds, cache harder or run it in the background. Also check `process_info()` gives parents and command line without admin, and degrades cleanly for protected processes.
13. **RDAP.** "Look up the owner" in a server panel should return an organisation (it uses Python's TLS first, then `curl.exe`, which ships with Windows 10 and 11). Results are cached in `%APPDATA%\VisualNetwork\rdap.json` when packaged.
14. **AI assistant.** Install LM Studio for Windows (or Ollama), load a small model (Gemma 4 E4B or a Qwen 3.5 4B is enough) and start its server. Then:
    - `GET /api/ai/status` lists the server and marks the loaded model.
    - **Ask AI** in a process panel streams an answer into the drawer word by word, in the browser version and in the packaged exe's WebView2 window. If the answer arrives all at once at the end, something is buffering the server-sent events (Windows Defender network inspection, a proxy, or the socket); `_ai_chat` flushes after every event.
    - Closing the drawer mid-answer stops the request without errors in the log (`BrokenPipeError` / `ConnectionResetError` are caught; Windows can also raise `ConnectionAbortedError`; add it if it shows up).
    - The request sends `reasoning_effort: "none"` so reasoning models answer directly; if a server rejects it with HTTP 400, `stream_chat` retries without it. Check this with whichever server you use.

## Packaging

`.venv\Scripts\python build.py` runs PyInstaller with `VisualNetwork.spec` and then zips `dist\VisualNetwork\`.

- Change the Windows zip name in `build.py` to include the architecture, matching macOS: `VisualNetwork-<version>-windows-x64.zip` (`platform.machine()` returns `AMD64`; map it to `x64`).
- The spec uses `assets/icon.png`; PyInstaller converts it to `.ico` through Pillow. If that fails, generate `assets/icon.ico` (multi-size 16 to 256) with Pillow, commit it, and point the spec's Windows build at it.
- `console=False` makes a windowed exe, so `sys.stderr` is `None`; `app.py` then writes output to `%APPDATA%\VisualNetwork\visualnetwork.log`. Check that file after a run.
- Optional: add Windows version info (company, product name, version) through PyInstaller's `version=` file so Explorer shows proper details.
- The exe is unsigned. SmartScreen will say "Windows protected your PC"; users click "More info", then "Run anyway". Some antivirus tools flag PyInstaller builds; the onedir build (what the spec makes) is flagged less often than onefile. Do not switch to onefile.
- Do not set `uac_admin=True`: the app should start without an elevation prompt.

## Ground rules

- The repo is public. Do not commit real LAN data, MAC addresses, hostnames, usernames or `config.json` / `data/devices.json` (both gitignored). Demo data uses generic names; keep it that way.
- Match the existing style. Comments only where a decision is not obvious, explaining why. No new dependencies unless a fix needs one; say why in the commit.
- UI and docs text: plain and specific, no em dashes.
- Every change must keep macOS working. Guard Windows code with `IS_WIN` / `sys.platform == "win32"` and leave the macOS branches alone.
- Work on the `windows` branch (this file lives on it), not `main`. Commit as you go, push the branch, and open a pull request into `main` with what changed and what you tested. Commit with the GitHub noreply address, not a personal email.

## Done when

Check each item yourself on Windows and list the results in the PR.

1. `run.py --demo`: all five views load in Edge or Chrome with no console errors; the view switcher links work.
2. `run.py` (live, not elevated): listening ports show process names; connections show remote hosts and organisations; the gateway is the router's IP (not `On-link`); the firewall state is known; discovery finds the LAN devices with MAC addresses and vendors, and mDNS/UPnP names where devices announce them.
3. A port scan of the router from the UI completes and produces findings.
4. Pulse fills with events and throughput; Console's Activity tab shows connection events.
5. `app.py` opens a window that renders the launcher and every view; closing the window ends the process within a few seconds.
6. `build.py` produces `dist\VisualNetwork\VisualNetwork.exe` and `dist\VisualNetwork-<version>-windows-x64.zip`. Double-clicking the exe from a fresh unzip opens the window with no console window and no flashing consoles during a discovery; data lands in `%APPDATA%\VisualNetwork`; the log has no tracebacks.
7. Repeat 2 and 6 as Administrator and note any differences.
8. Field Guide: the "Right now" tab names every program using the network (the UNMATCHED check above prints nothing common), shows correct signatures, flags nothing as dangerous on a clean PC, and "Export report" downloads a Markdown file.
9. AI assistant: with a local model server running, Ask AI streams an answer in the browser and in the packaged exe, AI settings lists the models, and with no server running the drawer shows the "start your model server" message instead of an error.

## Releasing

After the PR is merged by the owner:

1. Bump `visualnetwork/__init__.py` to `0.4.1` (or `0.5.0` if behaviour changed noticeably), commit on `main`, rebuild with `build.py`.
2. `gh release create v0.4.1 dist\VisualNetwork-0.4.1-windows-x64.zip --target main --title "VisualNetwork 0.4.1" --notes-file <notes>`. Notes: what changed for Windows, install steps (unzip anywhere, run `VisualNetwork.exe`, SmartScreen "More info" then "Run anyway", allow the firewall prompt on private networks), and known limits.
3. Tell the owner the release is up, so the macOS build can be rebuilt at the same version and attached to the same release from the Mac.

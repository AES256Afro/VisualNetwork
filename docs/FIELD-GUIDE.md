# VisualNetwork field guide

What the programs, servers and ports that VisualNetwork shows are, why they use the network, and what would be a red flag. The app shows the same text when you click something; this file is generated from it by `scripts/gen_field_guide.py`.

Contents: [How verdicts work](#how-verdicts-work) · [Programs](#programs) · [Organisations](#organisations) · [Ports](#ports) · [Concepts](#concepts)

## How verdicts work

| Verdict | Meaning |
|---|---|
| Looks normal | A known program talking to the kind of service it normally uses. |
| Worth a look | Unusual or not identified. Usually fine. |
| Check you set this up | Could be legitimate (remote access, tunnels, exposed servers). Confirm you installed it. |
| Looks dangerous | Matches a pattern commonly used by malware or attackers. |

Signals that raise a verdict: a system process name running from outside the system folders; a program running from Downloads, a temp folder or the Trash; remote-access, tunnel and peer-to-peer software; command shells holding internet connections; connections to the remote ports below; an unidentified server on an uncommon port; a program talking to organisations it does not normally use; risky services reachable from other devices.

### Remote ports that stand out

| Port | Verdict | Why |
|---|---|---|
| 21 | caution | FTP sends passwords in clear text. |
| 23 | danger | Telnet to the internet sends logins in clear text and is almost never legitimate today. |
| 25 | caution | Sending mail directly on port 25 from a desktop program is typical of spam bots; mail apps use 465 or 587. |
| 135 | danger | Windows RPC to the internet should never happen. |
| 139 | danger | NetBIOS file sharing to the internet should never happen. |
| 445 | danger | SMB (Windows file sharing) to the internet is blocked by most ISPs and is how worms like WannaCry spread. |
| 1337 | caution | Port 1337 is a 'leet' port often picked by hand-written backdoors and test servers. |
| 2323 | danger | Port 2323 is an alternate Telnet port scanned and used by IoT botnets such as Mirai. |
| 3333 | caution | Port 3333 is common for crypto-mining pools (Stratum protocol). |
| 3389 | caution | Outgoing Remote Desktop: fine if you are connecting to a server you manage. |
| 4444 | danger | Port 4444 is the default for Metasploit reverse shells and some crypto-mining pools. |
| 5555 | caution | Port 5555 to the internet is unusual: Android debug (ADB) or a mining pool. |
| 5900 | caution | Outgoing VNC screen sharing: fine if you are controlling a machine you manage. |
| 6666 | caution | Ports 6665-6669 are IRC, used by old botnets for command and control. |
| 6667 | caution | Port 6667 is IRC, used by old botnets for command and control. |
| 6697 | info | Port 6697 is IRC over TLS: chat, but also a known botnet channel. |
| 6881 | info | BitTorrent. |
| 7777 | info | Port 7777 is used by some games and by some mining pools. |
| 8333 | info | Port 8333 is the Bitcoin network. Expected only if you run a Bitcoin node or wallet. |
| 9001 | caution | Port 9001 is the usual Tor relay port. Tor hides where traffic goes; fine if you run Tor Browser. |
| 9030 | caution | Port 9030 is a Tor directory port. |
| 9050 | caution | Port 9050 is the Tor SOCKS proxy. |
| 9150 | caution | Port 9150 is Tor Browser's SOCKS proxy. |
| 14433 | danger | Port 14433 is a Monero mining pool port (TLS). |
| 14444 | danger | Port 14444 is a Monero mining pool port. |
| 30303 | info | Port 30303 is the Ethereum network. |
| 31337 | danger | Port 31337 ('eleet') is a classic backdoor port. |

## Programs

### Operating system

_Part of the operating system. Stopping it usually breaks a feature; leave it running unless the path looks wrong._

**AirPlay (sending)** (Apple · macOS)
Process names: `AirPlayXPCHelper`, `AirPlayUIAgent`  
Sends audio and video to AirPlay speakers and TVs.  
Network: TCP and UDP 7000 and higher ports to the receiver on your LAN.  

**airportd / WiFiAgent** (Apple · macOS)
Process names: `airportd`, `WiFiAgent`, `wifivelocityd`, `wifianalyticsd`  
Wi-Fi management and the Wi-Fi menu.  
Network: Wi-Fi association; no internet traffic of its own.  

**akd (Apple Account authentication)** (Apple · macOS)
Process names: `akd`, `accountsd`, `AuthKitUIService`  
Signs this Mac in to your Apple Account.  
Network: HTTPS to Apple.  
Normally talks to: Apple  

**AMPLibraryAgent** (Apple · macOS)
Process names: `AMPLibraryAgent`, `AMPArtworkAgent`, `AMPDeviceDiscoveryAgent`, `itunescloudd`  
Syncs the Music and TV libraries.  
Network: HTTPS to Apple.  
Normally talks to: Apple  

**App Store services** (Apple · macOS)
Process names: `storedownloadd`, `commerce`, `appstoreagent`, `storeaccountd`, `App Store`  
App Store downloads (storedownloadd) and purchases (commerce, appstoreagent).  
Network: HTTPS to Apple.  
Normally talks to: Apple, Akamai  

**Apple Push Notification service (apsd)** (Apple · macOS)
Process names: `apsd`  
Keeps one connection open to Apple so apps and iCloud can push notifications to this Mac.  
Network: TLS to Apple's push servers on 5223 (or 443) at 17.x.x.x addresses.  
Normally talks to: Apple  

**avahi-daemon** (Avahi project · Linux)
Process names: `avahi-daemon`  
mDNS / Bonjour for Linux.  
Network: UDP 5353 multicast on the LAN.  

**bird (iCloud Drive)** (Apple · macOS)
Process names: `bird`  
The iCloud Drive sync daemon.  
Network: HTTPS to Apple's iCloud servers.  
Normally talks to: Apple  

**Calendar and Contacts sync** (Apple · macOS)
Process names: `CalendarAgent`, `AddressBookSourceSync`, `ContactsAgent`, `remindd`  
Syncs calendars and contacts with iCloud, Google or Exchange.  
Network: CalDAV/CardDAV over HTTPS to your accounts.  

**cloudd (CloudKit)** (Apple · macOS)
Process names: `cloudd`  
Syncs data for apps that use iCloud (CloudKit).  
Network: HTTPS to Apple's iCloud servers.  
Normally talks to: Apple  

**CompatTelRunner.exe (telemetry)** (Microsoft · Windows)
Process names: `CompatTelRunner.exe`, `DiagTrack`  
Collects compatibility and diagnostic data.  
Network: Sends diagnostic data to Microsoft.  
Normally talks to: Microsoft  
Stop or allow: Settings > Privacy & security > Diagnostics & feedback: set diagnostic data to Required only.  

**configd** (Apple · macOS)
Process names: `configd`  
Network configuration: interfaces, DHCP, routes.  
Network: DHCP (UDP 67/68) with your router.  

**Continuity Camera** (Apple · macOS)
Process names: `ContinuityCaptureAgent`  
Uses your iPhone as this Mac's webcam.  
Network: Direct connection to your iPhone.  

**Control Center (AirPlay Receiver)** (Apple · macOS)
Process names: `ControlCenter`  
The macOS Control Center process. It also hosts AirPlay Receiver, which lets other devices play to this Mac.  
Network: Listens on TCP 5000 and 7000 for AirPlay when AirPlay Receiver is on.  
Stop or allow: System Settings > General > AirDrop & Handoff > AirPlay Receiver: turn it off, or set it to 'Current User'.  

**CUPS printing** (Apple / OpenPrinting · macOS, Linux)
Process names: `cupsd`, `cups-browsed`  
The print system.  
Network: Talks to printers (IPP on 631, raw on 9100); listens on 631, normally only on localhost unless printer sharing is on.  

**dasd** (Apple · macOS)
Process names: `dasd`  
Schedules background work.  
Network: None of its own.  

**dasHost.exe (Device Association)** (Microsoft · Windows)
Process names: `dasHost.exe`  
Discovers and pairs network devices (printers, media players, TVs) using SSDP and WS-Discovery.  
Network: UDP 1900 and 3702 multicast on the LAN.  

**explorer.exe (Windows shell)** (Microsoft · Windows)
Process names: `explorer.exe`  
The desktop, taskbar and File Explorer.  
Network: Connections to mapped network drives and shared folders.  

**FaceTime (avconferenced)** (Apple · macOS)
Process names: `avconferenced`, `FaceTime`, `callservicesd`, `CommCenter`  
Audio and video calls (FaceTime, and calls relayed from your iPhone).  
Network: Apple's servers plus UDP media directly to the other party or Apple relays (STUN/TURN on 3478-3497, 16384-16387).  
Normally talks to: Apple  

**Find My** (Apple · macOS)
Process names: `findmydeviced`, `searchpartyd`, `FindMy`, `Find My`  
Find My Mac and Find My network services (findmydeviced, searchpartyd).  
Network: HTTPS to Apple.  
Normally talks to: Apple  

**geod (Maps)** (Apple · macOS)
Process names: `geod`  
Map tiles and place data for Maps and widgets.  
Network: HTTPS to Apple.  
Normally talks to: Apple  

**Hyper-V** (Microsoft · Windows)
Process names: `vmms.exe`, `vmcompute.exe`, `vmwp.exe`  
Windows' virtual machine platform. vmms.exe manages virtual machines; WSL 2, Docker Desktop and Windows Sandbox run on it too.  
Network: Listens for VM console connections (2179) and on dynamic RPC ports. Its virtual switches add the vEthernet adapters in the interface list.  

**iCloud Photos** (Apple · macOS)
Process names: `photolibraryd`, `cloudphotod`, `photoanalysisd`  
Photo library and iCloud Photos sync.  
Network: HTTPS to Apple.  
Normally talks to: Apple  

**iCloud Private Relay (networkserviceproxy)** (Apple · macOS)
Process names: `networkserviceproxy`  
Sends Safari and some app traffic through two relays (Apple, then a partner such as Akamai, Cloudflare or Fastly) so no single party sees who you are and where you go.  
Network: QUIC and HTTPS to Apple's mask servers.  
Normally talks to: Apple, Akamai, Cloudflare, Fastly  

**identityservicesd** (Apple · macOS)
Process names: `identityservicesd`  
Apple Account services behind iMessage, FaceTime and Continuity (device registration and keys).  
Network: HTTPS to Apple.  
Normally talks to: Apple  

**kernel_task** (Apple · macOS)
Process names: `kernel_task`  
The macOS kernel. Network file systems (SMB, NFS, AFP) mounted from a NAS or another computer show up under it.  
Network: Connections to file servers you have mounted (445 for SMB).  

**launchd** (Apple · macOS)
Process names: `launchd`  
The first process on macOS; starts every other service. It holds listening sockets for services that start on demand (Remote Login on 22, Screen Sharing on 5900, and others), then hands the connection to the real service.  
Network: Listens on behalf of on-demand services; does not make outgoing connections itself.  

**locationd** (Apple · macOS)
Process names: `locationd`  
Location Services.  
Network: Looks up nearby Wi-Fi networks with Apple to estimate location.  
Normally talks to: Apple  

**lsass.exe (Local Security Authority)** (Microsoft · Windows)
Process names: `lsass.exe`  
Handles sign-in and authentication. On a work PC it talks to domain controllers (Kerberos 88, LDAP 389).  
Network: A dynamic RPC listener is normal. Internet connections are not.  
Red flag: Credential-stealing malware targets lsass. A copy outside C:\Windows\System32 is malware.  

**mDNSResponder (Bonjour and DNS)** (Apple · macOS)
Process names: `mDNSResponder`, `mDNSResponderHelper`  
macOS's DNS resolver and Bonjour (multicast DNS) service. Every app's name lookups go through it.  
Network: UDP 5353 multicast on the LAN for Bonjour, and DNS (53, or encrypted DNS if configured) to your router, Pi-hole or DNS provider.  

**Messages (imagent)** (Apple · macOS)
Process names: `imagent`, `Messages`, `IMDPersistenceAgent`  
iMessage and SMS relay.  
Network: Connections to Apple's iMessage servers.  
Normally talks to: Apple  

**mobileassetd** (Apple · macOS)
Process names: `mobileassetd`  
Downloads system assets: fonts, dictation and Siri models, voices, linguistic data.  
Network: HTTPS to Apple's CDN.  
Normally talks to: Apple, Akamai  

**nesessionmanager** (Apple · macOS)
Process names: `nesessionmanager`, `nehelper`, `neagent`  
Manages VPN and network extension sessions.  
Network: None of its own; VPN apps' tunnels are set up through it.  

**netbiosd** (Apple · macOS)
Process names: `netbiosd`  
NetBIOS name service for Windows file sharing browsing.  
Network: UDP 137 and 138 on the LAN.  

**NetworkManager** (GNOME project · Linux)
Process names: `NetworkManager`, `nm-dispatcher`, `dhclient`, `dhcpcd`, `systemd-networkd`  
Manages network connections.  
Network: DHCP and connectivity checks.  

**nsurlsessiond** (Apple · macOS)
Process names: `nsurlsessiond`  
Runs background downloads and uploads for apps and the system (iCloud, App Store, updates, podcasts).  
Network: HTTPS to whichever service the requesting app uses.  

**parsecd (Siri Suggestions)** (Apple · macOS)
Process names: `parsecd`  
Provides Siri Suggestions and Spotlight web results.  
Network: Sends search queries to Apple when suggestions are on.  
Normally talks to: Apple  
Stop or allow: System Settings > Spotlight: turn off 'Help Apple improve Search' and Siri Suggestions to reduce this.  

**rapportd (Continuity)** (Apple · macOS)
Process names: `rapportd`  
Lets your Apple devices find and talk to each other: Handoff, Universal Clipboard, Apple TV and iPhone remote features, Continuity.  
Network: Listens on a random TCP port and UDP 3722 for other Apple devices on the same network, usually ones signed in to your Apple Account.  

**remoted** (Apple · macOS)
Process names: `remoted`, `remotepairingd`, `usbmuxd`  
Talks to connected iPhones, iPads and Apple Watches (Finder sync, Xcode).  
Network: Link-local IPv6 connections to devices over USB or Wi-Fi.  

**rtcreportingd** (Apple · macOS)
Process names: `rtcreportingd`, `analyticsd`, `SubmitDiagInfo`  
Sends call and streaming quality reports to Apple.  
Network: HTTPS to Apple.  
Normally talks to: Apple  

**SgrmBroker.exe (System Guard)** (Microsoft · Windows)
Process names: `SgrmBroker.exe`  
System Guard runtime monitor.  
Network: Rare reporting to Microsoft.  

**sharingd** (Apple · macOS)
Process names: `sharingd`  
AirDrop, Handoff and other sharing features.  
Network: Peer-to-peer Wi-Fi (AWDL) and Bluetooth with nearby Apple devices; UDP for discovery.  

**Siri** (Apple · macOS)
Process names: `assistantd`, `siriknowledged`, `Siri`, `siriactionsd`, `SiriNCService`  
Siri and its knowledge services (assistantd, siriknowledged).  
Network: HTTPS to Apple when you use Siri or Siri Suggestions.  
Normally talks to: Apple  

**SmartScreen** (Microsoft · Windows)
Process names: `smartscreen.exe`  
Checks downloaded files and apps against Microsoft's reputation service.  
Network: HTTPS to Microsoft.  
Normally talks to: Microsoft  

**softwareupdated** (Apple · macOS)
Process names: `softwareupdated`, `softwareupdate`, `SoftwareUpdateNotificationManager`  
Checks for and downloads macOS updates.  
Network: HTTPS to Apple and its CDN partners.  
Normally talks to: Apple, Akamai  

**spoolsv.exe (Print Spooler)** (Microsoft · Windows)
Process names: `spoolsv.exe`  
Manages printing.  
Network: Dynamic RPC listener; talks to network printers.  
Stop or allow: If you never print, disable the Print Spooler service (it has had serious vulnerabilities such as PrintNightmare).  

**Spotlight** (Apple · macOS)
Process names: `corespotlightd`, `Spotlight`, `mds`, `mds_stores`  
Search (corespotlightd, Spotlight).  
Network: Web suggestions through parsecd when enabled.  

**svchost.exe (Windows services)** (Microsoft · Windows)
Process names: `svchost.exe`  
A shared host for Windows services. Each copy runs one or more services (DNS client, Windows Update, Delivery Optimization, network discovery, RDP and many more). To see which, run: tasklist /svc /fi "PID eq <pid>"  
Network: Common listeners: 135 (RPC), 5040 (Connected Devices Platform), 7680 (Delivery Optimization), 1900/2869 (SSDP/UPnP discovery), 5353/5355 (mDNS/LLMNR), 3389 (Remote Desktop when enabled). Outgoing: Windows Update, telemetry, time sync.  

**symptomsd** (Apple · macOS)
Process names: `symptomsd`, `symptomsd-diag`  
Network diagnostics: tracks connection quality and per-app data usage.  
Network: Occasional connectivity checks.  

**syspolicyd (Gatekeeper)** (Apple · macOS)
Process names: `syspolicyd`, `XProtect`, `XProtectRemediator`, `XProtectPluginService`  
Gatekeeper: checks that apps are signed and notarized.  
Network: HTTPS to Apple to check notarization tickets.  
Normally talks to: Apple  

**System (Windows kernel)** (Microsoft · Windows)
Process names: `System`  
The Windows kernel (PID 4). Kernel-mode network services show up under it: the SMB file server (445), NetBIOS (139) and HTTP.sys (80, 5357 and others used by Windows services).  
Network: Listens for file sharing and HTTP.sys services; connects to file servers you have mapped.  

**systemd-resolved** (systemd · Linux)
Process names: `systemd-resolved`  
Linux DNS resolver.  
Network: Stub listener on 127.0.0.53:53; forwards queries to your DNS servers; can do LLMNR (5355) and mDNS.  

**Time sync** (various · Linux)
Process names: `chronyd`, `systemd-timesyncd`  
Keeps the clock right (chronyd, systemd-timesyncd, ntpd).  
Network: NTP on UDP 123.  

**timed (time sync)** (Apple · macOS)
Process names: `timed`, `sntp`, `ntpd`  
Keeps the clock right.  
Network: NTP (UDP 123) to time.apple.com.  
Normally talks to: Apple  

**trustd** (Apple · macOS)
Process names: `trustd`, `ocspd`  
Checks certificates: validity, and revocation status with the issuing certificate authority (OCSP).  
Network: HTTP (80) and HTTPS to Apple and to certificate authorities. Plain HTTP is normal here: OCSP responses are signed.  

**Universal Control** (Apple · macOS)
Process names: `UniversalControl`  
Uses one Mac's keyboard and mouse on your other Mac or iPad.  
Network: Direct connections to your nearby Apple devices.  

**usernoted** (Apple · macOS)
Process names: `usernoted`  
Delivers notifications.  
Network: None of its own.  

**Windows app brokers** (Microsoft · Windows)
Process names: `backgroundTaskHost.exe`, `RuntimeBroker.exe`, `ApplicationFrameHost.exe`  
backgroundTaskHost, RuntimeBroker and similar processes that run Store app tasks and permissions.  
Network: Connections made on behalf of Store apps and widgets.  

**Windows core process** (Microsoft · Windows)
Process names: `services.exe`, `wininit.exe`, `csrss.exe`, `winlogon.exe`, `smss.exe`, `taskhostw.exe`  
services.exe (service manager), wininit.exe (startup) and similar core processes. A listener on a high dynamic RPC port is normal.  
Network: Dynamic RPC endpoint (49664 to 49670 range). They should not connect to the internet.  
Red flag: These names are popular disguises for malware. A copy outside C:\Windows\System32, or one talking to the internet, is a red flag.  

**Windows Search / Start menu** (Microsoft · Windows)
Process names: `SearchHost.exe`, `SearchApp.exe`, `SearchUI.exe`, `StartMenuExperienceHost.exe`  
Start menu search and its web results (SearchHost, SearchApp).  
Network: Sends queries to Bing for web results.  
Normally talks to: Microsoft  

**wlanext.exe** (Microsoft · Windows)
Process names: `wlanext.exe`  
Wi-Fi extensibility framework.  
Network: Wi-Fi management only.  

**WmiPrvSE.exe (WMI)** (Microsoft · Windows)
Process names: `WmiPrvSE.exe`  
Windows Management Instrumentation provider host.  
Network: Remote WMI uses RPC (135 plus dynamic ports).  
Red flag: Remote WMI connections from unknown machines can indicate lateral movement by an intruder.  

**WUDFHost.exe (user-mode drivers)** (Microsoft · Windows)
Process names: `WUDFHost.exe`  
Hosts user-mode drivers, including some network and WSD printer drivers.  
Network: LAN traffic to devices.  

### Web browser

_Browsers open many connections to every site and service a page uses. Close tabs or use the browser's own content blocking to reduce them._

**Arc** (The Browser Company · macOS, Windows, Linux)
Process names: `Arc`  
A Chromium-based browser.  
Network: HTTPS and QUIC to sites you visit, plus Arc's sync and update services.  

**Brave** (Brave Software · macOS, Windows, Linux)
Process names: `Brave Browser`, `brave.exe`, `brave`  
A Chromium-based browser with built-in ad and tracker blocking.  
Network: HTTPS and QUIC to sites you visit, plus Brave's own services (updates, blocklists, optional Rewards and VPN).  

**Chromium** (Chromium project · macOS, Windows, Linux)
Process names: `Chromium`, `chromium`, `chromium-browser`, `chrome-headless-shell`  
The open-source browser Chrome is built from. Also used by tools that drive a headless browser (Playwright, Puppeteer).  
Network: HTTPS to sites it loads.  

**Firefox** (Mozilla · macOS, Windows, Linux)
Process names: `firefox`, `firefox.exe`, `Firefox`, `plugin-container`, `plugin-container.exe`  
Mozilla's web browser. 'plugin-container' processes are its content and media helpers.  
Network: HTTPS and QUIC to sites you visit, plus Mozilla services (updates, Sync, Safe Browsing lists, telemetry if enabled).  

**Google Chrome** (Google · macOS, Windows, Linux)
Process names: `Google Chrome`, `chrome`, `chrome.exe`  
Google's web browser. Chrome splits into many helper processes (Renderer, GPU, Plugin, Aperitif, and others); the network helper makes the connections for every tab and extension.  
Network: HTTPS (TCP 443 and QUIC on UDP 443) to every site you visit and the services those pages load, TCP 5228 to Google for push messages, and mDNS on UDP 5353 to find Chromecast and other cast devices.  
Red flag: Unknown extensions can make connections in the background. Check chrome://extensions if traffic continues with no tabs open.  

**Microsoft Edge** (Microsoft · macOS, Windows, Linux)
Process names: `msedge.exe`, `Microsoft Edge`  
Microsoft's Chromium-based browser, preinstalled on Windows.  
Network: HTTPS and QUIC to sites you visit, plus Microsoft services (sync, SmartScreen, Bing, news on the new tab page).  

**Microsoft Edge WebView2** (Microsoft · Windows)
Process names: `msedgewebview2.exe`  
The web engine other Windows apps embed to show web content (Teams, the new Outlook, Widgets, many installers). Its connections belong to whichever app started it.  
Network: HTTPS to whatever the host app loads.  

**Opera** (Opera · macOS, Windows, Linux)
Process names: `opera.exe`, `Opera`, `opera`  
A Chromium-based browser. Its built-in 'VPN' is a browser proxy run by Opera.  
Network: HTTPS and QUIC to sites you visit, Opera's services, and its proxy servers when the built-in VPN is on.  

**Safari** (Apple · macOS)
Process names: `Safari`  
Apple's browser. Page loading is done by com.apple.WebKit.Networking, so most Safari traffic shows under that name instead.  
Network: HTTPS to sites you visit; with iCloud Private Relay on, browsing goes through Apple's relay partners instead of directly.  

**Vivaldi** (Vivaldi Technologies · macOS, Windows, Linux)
Process names: `Vivaldi`, `vivaldi.exe`  
A Chromium-based browser.  
Network: HTTPS and QUIC to sites you visit, plus Vivaldi sync and updates.  

**WebKit networking (Safari and apps)** (Apple · macOS)
Process names: `com.apple.WebKit.Networking`  
The network process of WebKit. It loads web content for Safari and for every app that embeds web views (Mail previews, App Store, Music, many third-party apps).  
Network: HTTPS to whatever page or service the embedding app loads. To see which app, check the connections' timing against what you have open.  

**Zen Browser** (Zen · macOS, Windows, Linux)
Process names: `zen`, `zen.exe`  
A Firefox-based browser focused on vertical tabs and workspaces.  
Network: HTTPS and QUIC to sites you visit, plus update checks.  

### AI tool

_Talks to its vendor's API to answer prompts. Quit the app to stop it._

**AnythingLLM** (Mintplex Labs · macOS, Windows, Linux)
Process names: `AnythingLLM`, `AnythingLLM.exe`  
A desktop app for chatting with documents using local or cloud models.  
Network: Talks to the model providers you configure and may run a local API server.  

**ChatGPT (desktop app)** (OpenAI · macOS, Windows, Linux)
Process names: `ChatGPT`, `ChatGPT.exe`  
OpenAI's ChatGPT app.  
Network: HTTPS to OpenAI (served through Cloudflare).  
Normally talks to: OpenAI, Cloudflare  

**Cherry Studio** (Cherry Studio · macOS, Windows, Linux)
Process names: `Cherry Studio`, `Cherry Studio.exe`  
A desktop chat client that connects to many AI model providers.  
Network: HTTPS to the providers you configure.  

**Claude (desktop app)** (Anthropic · macOS, Windows, Linux)
Process names: `Claude Helper`, `Claude Helper (Renderer)`, `Claude Helper (GPU)`, `Claude Helper (Plugin)`, `claude.exe`  
Anthropic's Claude app for macOS and Windows, built on Electron. 'Claude Helper' processes are its renderer and network helpers.  
Network: HTTPS to Anthropic for chats, plus update checks and error reporting. Helpers may answer mDNS on UDP 5353 (Electron does this for local discovery).  
Normally talks to: Anthropic, Cloudflare, Google, Amazon  

**Claude Code** (Anthropic · macOS, Windows, Linux)
Process names: `claude`  
Anthropic's coding agent. The command-line install names its executable after its version number (for example 2.1.330); the copy bundled with the Claude desktop app lives under Application Support/Claude/claude-code.  
Network: HTTPS to Anthropic's API (160.79.104.0/23) for every request. Local listening ports are for its own tools, IDE integration and MCP servers, bound to localhost.  
Normally talks to: Anthropic  

**Claude Code (npm install)** (Anthropic · macOS, Windows, Linux)
Process names: `claude`  
A process named 'claude' that is not in a known Claude install folder: most likely Claude Code installed with npm and running on Node.js.  
Network: HTTPS to Anthropic's API.  
Normally talks to: Anthropic  
Red flag: If you have not installed Claude Code, check the path and command line below: a program can name itself anything.  

**Codex CLI** (OpenAI · macOS, Windows, Linux)
Process names: `codex`, `codex.exe`  
OpenAI's coding agent for the terminal.  
Network: HTTPS to OpenAI's API.  
Normally talks to: OpenAI, Cloudflare  

**Cursor** (Anysphere · macOS, Windows, Linux)
Process names: `Cursor`, `Cursor.exe`  
An AI code editor based on VS Code. 'Cursor Helper' processes run extensions and language servers.  
Network: HTTPS to Cursor's servers for AI features, plus extension marketplace and update checks. Extensions may open local ports.  

**Gemini** (Google (or other) · macOS, Windows, Linux)
Process names: `Gemini`  
An app named Gemini. Google's Gemini assistant uses this name; so do some third-party apps. Check the signer below.  
Network: HTTPS to the vendor's AI service.  
Normally talks to: Google  

**GitHub Copilot language server** (GitHub · macOS, Windows, Linux)
Process names: `copilot-language-server`, `copilot-language-server.exe`  
The background service the Copilot extension runs inside your editor.  
Network: HTTPS to GitHub's Copilot API.  
Normally talks to: GitHub, Microsoft  

**llama.cpp server** (llama.cpp project · macOS, Windows, Linux)
Process names: `llama-server`, `llama-server.exe`  
The inference server from llama.cpp. LM Studio and other tools start it to run a model.  
Network: Listens on a localhost port for requests from the app that started it. It does not need the internet.  
Red flag: A llama-server bound to 0.0.0.0 lets anyone on the network run prompts on your machine.  

**LM Studio** (LM Studio (Element Labs) · macOS, Windows, Linux)
Process names: `LM Studio`, `LM Studio.exe`  
A desktop app for downloading and running language models locally.  
Network: Downloads models from Hugging Face and its own catalog. Its OpenAI-compatible API server listens on port 1234 by default (localhost unless you turned on 'serve on local network').  
Normally talks to: LM Studio, Hugging Face, Cloudflare, Amazon AWS  

**LM Studio LM Link connector** (LM Studio · macOS, Windows, Linux · worth knowing)
Process names: `lmlink-connector`, `lmlink-connector.exe`  
A component of LM Studio's LM Link feature, which connects LM Studio on your devices so you can use a model running on another machine.  
Network: Outgoing HTTPS to LM Studio's service and a listening port for connections from your other devices.  
Normally talks to: LM Studio  
Red flag: It listens on all interfaces. If you do not use LM Link, turn it off in LM Studio's settings.  

**Microsoft Copilot** (Microsoft · Windows)
Process names: `copilotapp.exe`, `Copilot.exe`, `M365Copilot.exe`  
Microsoft's Copilot assistant app for Windows.  
Network: HTTPS to Microsoft and Bing.  
Normally talks to: Microsoft  

**Ollama** (Ollama · macOS, Windows, Linux)
Process names: `ollama`, `Ollama`, `ollama.exe`, `ollama app.exe`  
Runs open-weight language models on this computer.  
Network: Serves its API on 127.0.0.1:11434 (only this computer, unless OLLAMA_HOST was changed). Downloads models from registry.ollama.ai.  
Normally talks to: Ollama, Cloudflare  
Red flag: If port 11434 is reachable from other devices (bound to 0.0.0.0), anyone on the network can use your models.  

**OpenCode** (SST · macOS, Windows, Linux)
Process names: `opencode`, `opencode.exe`, `OpenCode`  
An open-source coding agent for the terminal that can use many model providers.  
Network: HTTPS to whichever model provider you configured (Anthropic, OpenAI, others) and to local model servers.  

**Unsloth** (Unsloth AI · macOS, Windows, Linux)
Process names: `Unsloth`  
A tool for fine-tuning and running open-weight models.  
Network: Downloads models and datasets, mostly from Hugging Face.  
Normally talks to: Hugging Face  

### Developer tool

_Started by you or a project you are working on. Stop the dev server or close the project to end it._

**Android Debug Bridge** (Google · macOS, Windows, Linux · worth knowing)
Process names: `adb`, `adb.exe`  
Talks to Android phones, emulators and Android TVs for development.  
Network: The adb server listens on 127.0.0.1:5037. 'adb connect' reaches devices over the network on port 5555.  

**Android emulator** (Google · macOS, Windows, Linux)
Process names: `qemu-system-aarch64`, `qemu-system-x86_64`, `emulator`, `emulator.exe`  
The Android Studio emulator (a QEMU virtual machine).  
Network: Network traffic of the emulated phone, plus local console ports 5554-5585.  

**Bun** (Oven · macOS, Windows, Linux · worth knowing)
Process names: `bun`, `bun.exe`  
A JavaScript runtime and package manager.  
Network: Same as Node.js: depends on the script; package installs go to the npm registry.  

**Cargo / rustc** (Rust project · macOS, Windows, Linux)
Process names: `cargo`, `cargo.exe`, `rustc`, `rust-analyzer`  
Rust's build tool and compiler.  
Network: Downloads crates from crates.io (served by a CDN).  

**Colima / Lima** (Lima project · macOS, Linux)
Process names: `colima`, `limactl`, `lima`, `ssh-forwarder`  
Runs Linux virtual machines (often for Docker) on macOS.  
Network: Forwards container ports to localhost; the VM reaches the internet through it.  

**Deno** (Deno Land · macOS, Windows, Linux · worth knowing)
Process names: `deno`, `deno.exe`  
A JavaScript and TypeScript runtime with explicit network permissions.  
Network: Only what the script was allowed with --allow-net.  

**docker CLI** (Docker · macOS, Windows, Linux)
Process names: `docker`, `docker.exe`  
The docker command-line client.  
Network: Talks to the Docker daemon over a local socket; 'docker login/pull/push' reach registries.  

**Docker Desktop** (Docker · macOS, Windows, Linux)
Process names: `Docker Desktop`, `Docker Desktop.exe`, `com.docker.backend.exe`, `vpnkit`, `vpnkit-bridge`  
Runs containers in a small Linux virtual machine. com.docker.backend is its main service.  
Network: Ports published with 'docker run -p' or docker compose show up as listening on com.docker.backend: the real listener is the container. Image pulls go to Docker Hub or your registry.  
Normally talks to: Docker, Cloudflare, Amazon AWS  
Red flag: A published port bound to 0.0.0.0 makes that container reachable from the whole network.  

**esbuild** (esbuild · macOS, Windows, Linux)
Process names: `esbuild`, `esbuild.exe`  
A JavaScript bundler. Vite and other build tools start it in the background.  
Network: Talks to its parent over pipes; its serve mode listens on a local port.  

**Git** (Git project · macOS, Windows, Linux)
Process names: `git`, `git.exe`, `git-remote-https`, `git-remote-http`, `git-remote-https.exe`, `git-upload-pack`  
Version control. 'git-remote-https' is the part that talks to servers when you fetch, pull or push.  
Network: HTTPS (443) or SSH (22) to your Git host: GitHub, GitLab, Bitbucket or your own server.  
Normally talks to: GitHub  

**GitHub CLI** (GitHub · macOS, Windows, Linux)
Process names: `gh`, `gh.exe`  
GitHub's command-line tool.  
Network: HTTPS to api.github.com.  
Normally talks to: GitHub  

**Go toolchain** (Google · macOS, Windows, Linux)
Process names: `go`, `go.exe`, `gopls`  
The Go compiler and tools.  
Network: Downloads modules through proxy.golang.org (Google) unless GOPROXY is changed.  
Normally talks to: Google  

**iOS Simulator** (Apple · macOS)
Process names: `Simulator`, `launchd_sim`  
Runs iPhone and iPad apps on the Mac. Apps in the simulator share the Mac's network.  
Network: Whatever the simulated app connects to.  

**Java** (Oracle / OpenJDK · macOS, Windows, Linux · worth knowing)
Process names: `java`, `java.exe`, `javaw.exe`  
The Java runtime. IDEs, build tools (Gradle, Maven), Minecraft and some servers run as 'java'.  
Network: Depends on the program. Check the command line for the .jar or main class.  

**JetBrains IDE** (JetBrains · macOS, Windows, Linux)
Process names: `idea`, `pycharm`, `webstorm`, `goland`, `clion`, `rider`  
An IDE from JetBrains (IntelliJ IDEA, PyCharm, WebStorm, GoLand, Rider, CLion and others) or Android Studio.  
Network: Plugin marketplace, license checks and updates; the IDE also listens on a localhost port (63342 range) for its built-in web server.  
Normally talks to: JetBrains  

**Jupyter** (Project Jupyter · macOS, Windows, Linux)
Process names: `jupyter`, `jupyter-lab`, `jupyter-notebook`  
Notebook server (runs as python with jupyter in the command line).  
Network: Listens on 8888 by default.  
Red flag: A Jupyter server without a token, reachable from other devices, lets anyone run code on this computer.  

**Node.js** (OpenJS Foundation · macOS, Windows, Linux · worth knowing)
Process names: `node`, `node.exe`, `nodejs`  
The JavaScript runtime. Dev servers (Vite, Next.js), command-line tools (npm, wrangler, some AI CLIs) and background tools run as 'node'.  
Network: Depends entirely on the script. Dev servers listen on ports like 3000, 5173 or 8080; CLIs connect to package registries and APIs. Open 'Who made it' below to see the command line.  
Red flag: A node process you did not start that connects to unknown servers. Check its command line and parent process.  

**npm / npx / pnpm / yarn** (Package managers · macOS, Windows, Linux)
Process names: `npm`, `npx`, `pnpm`, `yarn`, `npm.cmd`, `pnpm.exe`  
JavaScript package managers.  
Network: HTTPS to the npm registry (registry.npmjs.org, served by Cloudflare) or a mirror.  
Normally talks to: npm, Cloudflare, GitHub  
Red flag: Install scripts run arbitrary code. A package that opens connections after install deserves a look.  

**OrbStack** (Orbital Labs · macOS)
Process names: `OrbStack`  
A Docker and Linux VM manager for macOS.  
Network: Published container ports appear on its processes; image pulls go to registries.  

**Python** (Python Software Foundation · macOS, Windows, Linux · worth knowing)
Process names: `Python`, `python`, `pythonw.exe`  
The Python interpreter. Many tools run as 'python': web servers (uvicorn, gunicorn, Flask, Django, Jupyter on 8888), scripts, AI tools, and this app when run from source.  
Network: Depends entirely on the script. Open 'Who made it' below to see the command line and which script is running.  
Red flag: A Python process you did not start, or one running a script from a temporary folder, that talks to unknown servers.  

**Ruby** (Ruby · macOS, Windows, Linux · worth knowing)
Process names: `ruby`, `ruby.exe`  
The Ruby interpreter (Rails servers listen on 3000 by default).  
Network: Depends on the script.  

**Unity Hub** (Unity · macOS, Windows, Linux)
Process names: `Unity Hub`, `Unity Hub.exe`, `Unity`  
Manages Unity editor installs and projects.  
Network: HTTPS to Unity for sign-in, licensing and downloads.  

**Visual Studio Code** (Microsoft · macOS, Windows, Linux)
Process names: `Code`, `Code.exe`, `code`  
Microsoft's code editor. 'Code Helper' processes run extensions, language servers and terminals.  
Network: Extension marketplace, update checks and settings sync to Microsoft, plus whatever extensions do. Remote and port-forwarding features open more connections.  
Normally talks to: Microsoft, GitHub  

**workerd (Cloudflare Workers runtime)** (Cloudflare · macOS, Windows, Linux)
Process names: `workerd`, `workerd.exe`  
Cloudflare's open-source Workers runtime. 'wrangler dev' starts it to run a Worker on this computer.  
Network: Listens on localhost ports (8787 is wrangler's default) and talks to the wrangler (Node.js) process that started it. Requests your Worker makes go out from here.  
Normally talks to: Cloudflare  

**WSL (Windows Subsystem for Linux)** (Microsoft · Windows)
Process names: `wslrelay.exe`, `wslhost.exe`, `vmmem`, `vmmemWSL`, `wsl.exe`  
Runs Linux on Windows. vmmem is the Linux VM's memory and CPU; wslrelay forwards Linux ports to Windows localhost.  
Network: Ports opened by Linux programs show up on wslrelay.exe.  

**Xcode** (Apple · macOS)
Process names: `Xcode`, `XCBBuildService`, `SourceKitService`  
Apple's IDE and its build services.  
Network: Downloads platforms and documentation from Apple; talks to connected devices and simulators.  
Normally talks to: Apple  

### Local server

_Accepts connections. If it listens on all interfaces, other devices can reach it; bind it to 127.0.0.1 if only this computer needs it._

**Apache httpd** (Apache Software Foundation · macOS, Windows, Linux)
Process names: `httpd`, `apache2`, `httpd.exe`  
A web server.  
Network: Listens on 80 and 443 by default.  

**Caddy** (Caddy · macOS, Windows, Linux)
Process names: `caddy`, `caddy.exe`  
A web server that gets HTTPS certificates automatically.  
Network: Listens on 80 and 443; contacts Let's Encrypt or ZeroSSL for certificates.  
Normally talks to: Let's Encrypt  

**dnsmasq** (dnsmasq · macOS, Windows, Linux)
Process names: `dnsmasq`, `pihole-FTL`  
Small DNS and DHCP server (also used by Pi-hole's FTL).  
Network: Listens on 53 (DNS) and 67 (DHCP).  

**Docker Engine** (Docker · macOS, Windows, Linux)
Process names: `dockerd`, `docker-proxy`, `containerd`, `containerd-shim`, `containerd-shim-runc-v2`  
The Docker daemon on Linux. docker-proxy forwards published ports to containers.  
Network: Listens on published container ports; pulls images from registries. The API socket should never be exposed as TCP 2375.  
Normally talks to: Docker, Cloudflare, Amazon AWS  

**MongoDB** (MongoDB · macOS, Windows, Linux)
Process names: `mongod`, `mongod.exe`  
A document database.  
Network: Listens on 27017.  
Red flag: MongoDB reachable from other devices without authentication is a classic data leak.  

**MySQL / MariaDB** (Oracle / MariaDB · macOS, Windows, Linux)
Process names: `mysqld`, `mysqld.exe`, `mariadbd`  
A database server.  
Network: Listens on 3306.  
Red flag: Port 3306 reachable from other devices with weak passwords is a common breach.  

**nginx** (F5 / nginx · macOS, Windows, Linux)
Process names: `nginx`, `nginx.exe`  
A web server and reverse proxy.  
Network: Listens on the ports in its config, usually 80 and 443.  

**PostgreSQL** (PostgreSQL · macOS, Windows, Linux)
Process names: `postgres`, `postgres.exe`, `postmaster`  
A database server.  
Network: Listens on 5432. Should be bound to localhost unless other machines need it.  
Red flag: Port 5432 reachable from other devices with weak passwords is a common breach.  

**Redis** (Redis · macOS, Windows, Linux)
Process names: `redis-server`, `redis-server.exe`, `valkey-server`  
An in-memory database.  
Network: Listens on 6379. Has no password by default.  
Red flag: Redis reachable from other devices without a password can be taken over in seconds.  

**rpcbind** (various · Linux)
Process names: `rpcbind`, `portmap`  
Maps RPC programs (NFS) to ports.  
Network: Listens on 111.  
Red flag: Should not be reachable from the internet.  

**SMB file sharing server** (Apple / Samba · macOS, Linux · worth knowing)
Process names: `smbd`, `nmbd`  
Shares folders over SMB: Apple's server on macOS (File Sharing), Samba (smbd/nmbd) on Linux.  
Network: Listens on TCP 445.  
Stop or allow: macOS: System Settings > General > Sharing > File Sharing. Linux: systemctl disable --now smbd nmbd.  

**SSH server (Remote Login)** (OpenSSH · macOS, Windows, Linux · worth knowing)
Process names: `sshd`, `sshd-session`, `sshd.exe`  
Accepts SSH logins to this computer. On macOS this is Remote Login.  
Network: Listens on TCP 22.  
Red flag: Logins from addresses you do not recognise. Prefer key-based logins and disable passwords.  
Stop or allow: macOS: System Settings > General > Sharing > Remote Login. Windows: Services > OpenSSH SSH Server. Linux: systemctl disable --now ssh.  

### Cloud sync

_Keeps files in sync with its cloud. Pause syncing from its menu bar icon, or quit it._

**Box Drive** (Box · macOS, Windows, Linux)
Process names: `Box`, `Box.exe`, `Box Helper`  
Box file sync.  
Network: HTTPS to Box.  

**Dropbox** (Dropbox · macOS, Windows, Linux)
Process names: `Dropbox`, `Dropbox.exe`, `DropboxMacUpdate`  
Dropbox file sync.  
Network: HTTPS to Dropbox (162.125.0.0/16).  
Normally talks to: Dropbox  

**Google Drive for desktop** (Google · macOS, Windows, Linux)
Process names: `Google Drive`, `GoogleDriveFS.exe`, `GoogleDriveFS`  
Google's file sync.  
Network: HTTPS to Google.  
Normally talks to: Google  

**iCloud for Windows** (Apple · Windows)
Process names: `APSDaemon.exe`, `iCloud.exe`, `iCloudDrive.exe`, `iCloudCKKS.exe`, `iCloudHome.exe`, `iCloudServices.exe`  
Apple's iCloud app for Windows: iCloud Drive, Photos, Passwords and Apple push notifications (APSDaemon).  
Network: HTTPS to Apple; APSDaemon keeps a long-lived connection to Apple's push service on 5223 or 443.  
Normally talks to: Apple, Akamai  

**OneDrive** (Microsoft · macOS, Windows, Linux)
Process names: `OneDrive`, `OneDrive.exe`, `OneDrive File Provider`, `OneDrive Sync Service`  
Microsoft's file sync.  
Network: HTTPS to Microsoft's OneDrive and SharePoint servers.  
Normally talks to: Microsoft, Akamai  

**pCloud Drive** (pCloud · macOS, Windows, Linux)
Process names: `pCloud Drive`, `pCloud.exe`  
pCloud file sync.  
Network: HTTPS to pCloud.  

**Proton Drive** (Proton · macOS, Windows, Linux)
Process names: `Proton Drive`, `Proton Drive.exe`  
Proton's encrypted file sync.  
Network: HTTPS to Proton.  
Normally talks to: Proton  

### Remote access

_Lets someone view or control this computer from elsewhere. Fine if you set it up; if you did not, quit it, uninstall it and change your passwords._

**AnyDesk** (AnyDesk Software · macOS, Windows, Linux · check you set it up)
Process names: `AnyDesk`, `AnyDesk.exe`, `anydesk`  
Remote control and support software.  
Network: Outgoing to AnyDesk's relay servers (443, 80, 6568); listens on 7070 for direct connections.  
Normally talks to: AnyDesk  
Red flag: Tech-support scammers ask victims to install remote access tools like this one. If someone phoned or messaged you and asked you to install it, disconnect from the internet, uninstall it and change your passwords.  

**Apple Remote Desktop agent (ARDAgent)** (Apple · macOS · check you set it up)
Process names: `ARDAgent`  
The agent behind macOS Remote Management: lets an Apple Remote Desktop admin observe and control this Mac.  
Network: Listens on 3283 (TCP and UDP) for Remote Desktop admins; screen control itself uses 5900.  
Red flag: If you do not manage this Mac with Apple Remote Desktop, nobody should need this on.  
Stop or allow: System Settings > General > Sharing > Remote Management: turn it off.  

**Chrome Remote Desktop host** (Google · macOS, Windows, Linux · check you set it up)
Process names: `remoting_me2me_host`, `remoting_host.exe`, `remote_assistance_host`, `remote_assistance_host.exe`, `remoting_native_messaging_host`  
The host side of Chrome Remote Desktop: it lets someone signed in to your Google account (or given a one-time code) see and control this computer.  
Network: Keeps an outgoing HTTPS connection to Google to wait for sessions; the session itself uses WebRTC, often peer to peer over UDP.  
Normally talks to: Google  
Red flag: Tech-support scammers ask victims to install remote access tools like this one. If someone phoned or messaged you and asked you to install it, disconnect from the internet, uninstall it and change your passwords.  
Stop or allow: Turn it off at remotedesktop.google.com/access, or uninstall the host. On macOS also check Privacy & Security > Screen Recording and Accessibility.  

**ConnectWise ScreenConnect** (ConnectWise · macOS, Windows, Linux · check you set it up)
Process names: `ScreenConnect.ClientService.exe`, `ScreenConnect.WindowsClient.exe`, `connectwisecontrol-client`  
Remote support software used by IT providers.  
Network: Outgoing connection to the support provider's ScreenConnect server (often port 8041 or 443).  
Red flag: Heavily abused by scammers and ransomware groups. Unless your IT provider installed it, remove it.  

**Jump Desktop** (Phase Five Systems · macOS, Windows, Linux · check you set it up)
Process names: `Jump Desktop`, `Jump Desktop Connect`, `JumpConnect.exe`  
Remote desktop client and host (Jump Desktop Connect).  
Network: Outgoing to Jump's service; peer connections for sessions.  

**LogMeIn / GoTo** (GoTo · macOS, Windows, Linux · check you set it up)
Process names: `LogMeIn.exe`, `LMIGuardianSvc.exe`, `LogMeIn`, `GoTo Resolve`, `GoToAssist`  
Remote access software.  
Network: Outgoing to GoTo's servers.  
Red flag: Tech-support scammers ask victims to install remote access tools like this one. If someone phoned or messaged you and asked you to install it, disconnect from the internet, uninstall it and change your passwords.  

**NoMachine** (NoMachine · macOS, Windows, Linux · check you set it up)
Process names: `nxnode.bin`, `nxrunner`, `nxserver.bin`, `nxd`, `nxplayer`, `nxplayer.bin`  
A remote desktop app. nxserver/nxd accept connections, nxnode runs the session, nxrunner/nxplayer are client and helper parts.  
Network: Accepts NX connections on TCP 4000 by default (4080/4443 for the web client). Other localhost ports connect its own components.  
Normally talks to: NoMachine  
Red flag: Tech-support scammers ask victims to install remote access tools like this one. If someone phoned or messaged you and asked you to install it, disconnect from the internet, uninstall it and change your passwords.  
Stop or allow: Stop or disable the server from the NoMachine menu (Server status > Stop / Shut down), or uninstall NoMachine.  

**Parsec** (Unity · macOS, Windows, Linux · check you set it up)
Process names: `parsecd.exe`, `Parsec`, `pservice.exe`  
Low-latency remote desktop for gaming and creative work.  
Network: Outgoing HTTPS to Parsec plus peer-to-peer UDP for the stream.  

**Quick Assist** (Microsoft · Windows · check you set it up)
Process names: `QuickAssist.exe`, `quickassist.exe`  
Windows' built-in remote help tool.  
Network: Connects through Microsoft's service while a session is active.  
Red flag: Scammers ask people to open Quick Assist and read out the code. Only use it with someone you know.  

**Remote Desktop client** (Microsoft · macOS, Windows, Linux)
Process names: `mstsc.exe`, `msrdc.exe`, `Windows App`, `Microsoft Remote Desktop`, `msrdc`  
Connects out to other computers with Remote Desktop (mstsc, Windows App, Microsoft Remote Desktop).  
Network: Outgoing RDP on 3389 or through an RD Gateway on 443.  

**RustDesk** (RustDesk · macOS, Windows, Linux · check you set it up)
Process names: `RustDesk`, `rustdesk`, `rustdesk.exe`  
Open-source remote desktop software.  
Network: Talks to a RustDesk ID/relay server (public or self-hosted, ports 21115-21119) and peers directly when possible.  
Red flag: Tech-support scammers ask victims to install remote access tools like this one. If someone phoned or messaged you and asked you to install it, disconnect from the internet, uninstall it and change your passwords.  

**Screen Sharing (client)** (Apple · macOS)
Process names: `Screen Sharing`  
macOS app for viewing other Macs' screens.  
Network: Outgoing VNC (5900) or high-performance screen sharing to the Mac you are viewing.  

**Screen Sharing server** (Apple · macOS · check you set it up)
Process names: `screensharingd`, `ScreensharingAgent`  
macOS Screen Sharing: lets others see and control this Mac.  
Network: Listens on 5900 (VNC protocol) while Screen Sharing is on.  
Stop or allow: System Settings > General > Sharing > Screen Sharing: turn it off when not needed.  

**Screens** (Edovia · macOS · worth knowing)
Process names: `Screens 5`, `Screens`, `Screens Connect`  
VNC client (Screens) and host helper (Screens Connect).  
Network: VNC to the machines you control; Screens Connect helps reach this Mac from outside.  

**Splashtop** (Splashtop · macOS, Windows, Linux · check you set it up)
Process names: `Splashtop Streamer`, `SRService.exe`, `SRServer.exe`, `SRManager.exe`, `Splashtop Business`  
Remote access software (the Streamer is the host side).  
Network: Outgoing to Splashtop's relay; direct LAN connections when possible.  
Red flag: Tech-support scammers ask victims to install remote access tools like this one. If someone phoned or messaged you and asked you to install it, disconnect from the internet, uninstall it and change your passwords.  

**TeamViewer** (TeamViewer · macOS, Windows, Linux · check you set it up)
Process names: `TeamViewer`, `TeamViewer.exe`, `TeamViewer_Service.exe`, `TeamViewer_Desktop`, `TeamViewer_Service`, `TeamViewer_Desktop.exe`  
Remote control and support software.  
Network: Outgoing to TeamViewer's servers on 5938 (falls back to 443/80); also listens on 5938 for direct LAN connections.  
Normally talks to: TeamViewer  
Red flag: Tech-support scammers ask victims to install remote access tools like this one. If someone phoned or messaged you and asked you to install it, disconnect from the internet, uninstall it and change your passwords.  

**VNC server** (various · macOS, Windows, Linux · check you set it up)
Process names: `vncserver`, `Xvnc`, `x11vnc`, `vncserver-x11`, `vncserver.exe`, `winvnc.exe`  
A VNC screen-sharing server (RealVNC, TightVNC, TigerVNC, x11vnc, UltraVNC).  
Network: Listens on 5900 (display :0) and up.  
Red flag: VNC often has weak passwords and some servers send the screen unencrypted. Never expose 5900 to the internet.  

**Zoho Assist** (Zoho · macOS, Windows, Linux · check you set it up)
Process names: `ZohoURS.exe`, `ZohoMeeting.exe`, `Zoho Assist`  
Remote support software.  
Network: Outgoing to Zoho's servers.  
Red flag: Tech-support scammers ask victims to install remote access tools like this one. If someone phoned or messaged you and asked you to install it, disconnect from the internet, uninstall it and change your passwords.  

### VPN / private network

_Carries traffic through an encrypted tunnel. Disconnect from its menu to stop it._

**Cisco Secure Client (AnyConnect)** (Cisco · macOS, Windows, Linux)
Process names: `vpnagentd`, `vpnagent.exe`, `Cisco Secure Client`, `Cisco AnyConnect Secure Mobility Client`, `vpnui.exe`, `csc_ui.exe`  
A corporate VPN client.  
Network: TLS and DTLS (UDP 443) to your organisation's VPN gateway.  

**Cloudflare WARP** (Cloudflare · macOS, Windows, Linux)
Process names: `Cloudflare WARP`, `warp-svc`, `warp-svc.exe`, `Cloudflare WARP.exe`  
Cloudflare's VPN and Zero Trust client (1.1.1.1 app).  
Network: Encrypted tunnel to Cloudflare (WireGuard or MASQUE).  
Normally talks to: Cloudflare  

**ExpressVPN** (ExpressVPN · macOS, Windows, Linux)
Process names: `ExpressVPN`, `expressvpnd`, `ExpressVPN.exe`, `expressvpnd.exe`  
ExpressVPN's app.  
Network: Encrypted tunnel to ExpressVPN servers.  

**GlobalProtect** (Palo Alto Networks · macOS, Windows, Linux)
Process names: `GlobalProtect`, `PanGPS`, `PanGPA`, `PanGPS.exe`, `PanGPA.exe`  
A corporate VPN client.  
Network: TLS and IPsec to your organisation's gateway.  

**Mullvad VPN** (Mullvad · macOS, Windows, Linux)
Process names: `Mullvad VPN`, `mullvad-daemon`, `mullvad-daemon.exe`  
Mullvad's VPN app.  
Network: WireGuard tunnel to Mullvad servers.  
Normally talks to: Mullvad  

**NordVPN** (Nord Security · macOS, Windows, Linux)
Process names: `NordVPN`, `nordvpnd`, `NordVPN.exe`, `nordvpn-service.exe`  
NordVPN's app and daemon.  
Network: Encrypted tunnel to NordVPN servers.  
Normally talks to: NordVPN  

**OpenVPN** (OpenVPN · macOS, Windows, Linux)
Process names: `openvpn`, `openvpn.exe`, `OpenVPN Connect`, `openvpnserv.exe`, `ovpnagent`  
The OpenVPN client.  
Network: UDP or TCP 1194 (or 443) to your VPN server.  

**Proton VPN** (Proton · macOS, Windows, Linux)
Process names: `ProtonVPN`, `Proton VPN`, `ProtonVPN.exe`, `ProtonVPNService.exe`, `ProtonVPN.WireGuardService.exe`  
Proton's VPN app.  
Network: Encrypted tunnel to Proton VPN servers (WireGuard over UDP, or OpenVPN); while connected, other apps' traffic leaves through it.  
Normally talks to: Proton  

**Tailscale** (Tailscale · macOS, Windows, Linux)
Process names: `Tailscale`, `tailscaled`, `tailscale`, `tailscaled.exe`, `tailscale-ipn.exe`, `tailscale.exe`  
A WireGuard-based private network between your devices. 'Tailscale' is the app; tailscaled is the daemon on Windows, Linux and the open-source macOS build.  
Network: HTTPS to Tailscale's coordination server, UDP to your peers (41641 by default) or to DERP relays.  

**Tailscale network extension (IPNExtension)** (Tailscale · macOS)
Process names: `IPNExtension`, `io.tailscale.ipn.macsys.network-extension`  
The part of Tailscale for macOS that actually runs the VPN (a WireGuard engine inside a system network extension). 'IPNExtension' is its internal name.  
Network: HTTPS to Tailscale's coordination server, encrypted WireGuard (UDP) directly to your other devices when possible, and DERP relays over HTTPS when a direct path fails. Addresses in 100.64.0.0/10 are your tailnet devices. Its listening ports carry peer traffic and features such as Taildrop and Tailscale SSH or Serve.  
Red flag: Tailscale Funnel publishes a local service to the whole internet. Check 'tailscale funnel status' if you did not mean to.  

**WireGuard** (WireGuard project · macOS, Windows, Linux)
Process names: `WireGuard`, `wireguard-go`, `wireguard.exe`  
The WireGuard VPN client.  
Network: UDP to your WireGuard server (51820 is common).  

### Tunnel

_Publishes a service on this computer to the internet through the vendor's servers. Anyone with the address may reach it._

**bore** (bore project · macOS, Windows, Linux · check you set it up)
Process names: `bore`, `bore.exe`  
A minimal TCP tunnel to a public server.  
Network: Outgoing connection to bore.pub or your own server.  

**cloudflared (Cloudflare Tunnel)** (Cloudflare · macOS, Windows, Linux · check you set it up)
Process names: `cloudflared`, `cloudflared.exe`  
Cloudflare's connector. As a tunnel it publishes services on this computer at a public hostname through Cloudflare, with no open port on your router. It can also run as a DNS-over-HTTPS proxy or an Access client.  
Network: Outgoing connections to Cloudflare's edge on port 7844 (tunnels). Its metrics server listens on localhost 20241-20245.  
Normally talks to: Cloudflare  
Red flag: Check which local services the tunnel publishes (cloudflared tunnel list / the Zero Trust dashboard). A tunnel you did not create is a backdoor.  
Stop or allow: Stop it with 'cloudflared service uninstall' or by stopping the process; delete unused tunnels in the Cloudflare dashboard.  

**frp (fast reverse proxy)** (frp project · macOS, Windows, Linux · check you set it up)
Process names: `frpc`, `frps`, `frpc.exe`, `frps.exe`  
Open-source reverse proxy for exposing local services. frpc is the client, frps the server.  
Network: frpc connects out to an frps server (7000 by default) that publishes your ports.  
Red flag: Widely used by intruders to tunnel into networks. Unexpected frpc is a red flag.  

**ngrok** (ngrok · macOS, Windows, Linux · check you set it up)
Process names: `ngrok`, `ngrok.exe`  
Publishes a local port on a public ngrok URL.  
Network: Outgoing TLS to ngrok's servers; its local inspector listens on 127.0.0.1:4040.  
Red flag: Attackers use ngrok to expose a compromised machine. If you did not start it, it is a serious warning sign.  

**zrok** (NetFoundry · macOS, Windows, Linux · check you set it up)
Process names: `zrok`, `zrok.exe`  
An open-source sharing and tunnel tool built on OpenZiti.  
Network: Outgoing connections to the zrok service that publishes your share.  

### Chat and calls

_Keeps a connection open for messages and calls. Quit it to stop._

**Discord** (Discord · macOS, Windows, Linux)
Process names: `Discord`, `Discord.exe`, `discord`  
Voice, video and text chat. Discord is an Electron app with several helper processes.  
Network: HTTPS and WebSocket to Discord (behind Cloudflare), voice and video over UDP to Discord's voice servers, and a local RPC server on 127.0.0.1 ports 6463-6472 that games and websites use for Rich Presence and invites.  
Normally talks to: Discord, Cloudflare, Google Cloud, Google  

**Legcord** (Legcord project · macOS, Windows, Linux)
Process names: `Legcord`  
A third-party Discord client.  
Network: Same servers as Discord.  
Normally talks to: Discord, Cloudflare  

**Messenger** (Meta · macOS, Windows, Linux)
Process names: `Messenger`, `Messenger.exe`  
Facebook Messenger desktop.  
Network: Connections to Meta.  
Normally talks to: Meta  

**Microsoft Teams** (Microsoft · macOS, Windows, Linux)
Process names: `ms-teams.exe`, `MSTeams`, `Microsoft Teams`, `Teams.exe`, `ms-teams`  
Microsoft's chat and meetings app.  
Network: HTTPS to Microsoft 365, media over UDP 3478-3481 and to Microsoft's media relays.  
Normally talks to: Microsoft  

**Signal** (Signal Foundation · macOS, Windows, Linux)
Process names: `Signal`, `Signal.exe`, `signal-desktop`  
Signal desktop.  
Network: HTTPS and WebSocket to Signal's servers; calls via relays.  
Normally talks to: Signal, Amazon AWS, Google Cloud  

**Skype** (Microsoft · macOS, Windows, Linux)
Process names: `Skype`, `Skype.exe`  
Microsoft's calling app (retired in 2025).  
Network: Connections to Microsoft.  
Normally talks to: Microsoft  

**Slack** (Salesforce · macOS, Windows, Linux)
Process names: `Slack`, `slack.exe`, `slack`  
Team chat.  
Network: HTTPS and WebSocket to Slack; calls (huddles) use UDP.  
Normally talks to: Slack, Amazon AWS, Amazon, Cloudflare  

**Telegram** (Telegram · macOS, Windows, Linux)
Process names: `Telegram`, `Telegram.exe`, `telegram-desktop`  
Telegram desktop.  
Network: Connects to Telegram's data centres (443 and others).  
Normally talks to: Telegram  

**Webex** (Cisco · macOS, Windows, Linux)
Process names: `Webex`, `CiscoCollabHost`, `CiscoCollabHost.exe`, `webexmta.exe`  
Cisco's meeting app.  
Network: TLS to Webex plus UDP media.  

**WhatsApp** (Meta · macOS, Windows, Linux)
Process names: `WhatsApp`, `WhatsApp.exe`  
WhatsApp desktop.  
Network: Encrypted connection to WhatsApp (Meta) servers; calls over UDP.  
Normally talks to: Meta  

**Zoom** (Zoom · macOS, Windows, Linux)
Process names: `zoom.us`, `Zoom.exe`, `CptHost`, `CptHost.exe`, `ZoomOpener`, `zoom`  
Video meetings. CptHost is Zoom's screen-share helper.  
Network: TLS to Zoom (443, 8801-8802), and UDP 8801-8810 for audio and video.  
Normally talks to: Zoom, Amazon AWS, Oracle Cloud  

### Media

_Streams or syncs media. Quit it to stop._

**Apple Music / TV / Podcasts** (Apple · macOS)
Process names: `Music`, `TV`, `Podcasts`, `podcasts`  
Apple's media apps.  
Network: Streaming and library sync with Apple.  
Normally talks to: Apple, Akamai  

**CapCut** (ByteDance · macOS, Windows, Linux)
Process names: `CapCut`, `CapCut.exe`  
Video editor.  
Network: Templates, assets and cloud features from ByteDance.  
Normally talks to: ByteDance  

**Plex Media Server** (Plex · macOS, Windows, Linux)
Process names: `Plex Media Server`, `Plex Media Server.exe`, `PlexScriptHost`, `Plex Tuner Service`  
Serves your media library to Plex apps.  
Network: Listens on 32400; registers with plex.tv; announces on the LAN (GDM on UDP 32410-32414).  

**Spotify** (Spotify · macOS, Windows, Linux)
Process names: `Spotify`, `Spotify.exe`  
Music streaming.  
Network: HTTPS to Spotify (hosted on Google Cloud) and audio CDNs; announces itself on the LAN (mDNS, UDP 57621) for Spotify Connect.  
Normally talks to: Spotify, Google Cloud, Google, Akamai, Fastly  

**Stremio** (Stremio · macOS, Windows, Linux · worth knowing)
Process names: `Stremio`, `stremio.exe`, `stremio-runtime.exe`, `stremio-shell-ng.exe`  
Media center app. Add-ons find streams; its runtime runs a local streaming server.  
Network: Listens on 127.0.0.1:11470 for its streaming server; connects to add-on servers and, for torrent streams, to many peers.  
Red flag: Torrent-based add-ons connect to many strangers' computers and share what you watch with them.  

**VLC** (VideoLAN · macOS, Windows, Linux)
Process names: `VLC`, `vlc`, `vlc.exe`  
Media player.  
Network: Network streams you open, update checks, and optional album art lookups.  

### Games

_Game store, launcher or game. Uses peer-to-peer connections for downloads, voice and multiplayer._

**Battle.net** (Blizzard · macOS, Windows, Linux)
Process names: `Battle.net`, `Battle.net.exe`, `Battle.net Helper`  
Blizzard's launcher. 'Agent' handles downloads and updates.  
Network: HTTPS to Blizzard and download CDNs; games connect to Blizzard's game servers.  
Normally talks to: Blizzard, Akamai  

**CurseForge** (Overwolf · macOS, Windows, Linux)
Process names: `CurseForge`, `CurseForge.exe`, `Curse.Agent.Host.exe`  
Mod manager for games such as Minecraft and World of Warcraft.  
Network: HTTPS to CurseForge and mod download CDNs.  

**EA app** (Electronic Arts · macOS, Windows, Linux)
Process names: `EADesktop.exe`, `EABackgroundService.exe`, `EA app`, `Origin`  
EA's launcher.  
Network: HTTPS to EA.  
Normally talks to: Electronic Arts  

**Epic Games Launcher** (Epic Games · macOS, Windows, Linux)
Process names: `EpicGamesLauncher`, `EpicGamesLauncher.exe`, `EpicWebHelper.exe`, `Epic Games Launcher`  
Epic's store and launcher.  
Network: HTTPS to Epic and download CDNs.  
Normally talks to: Epic Games, Akamai, Cloudflare, Fastly  

**Game installed through Steam** (various · macOS, Windows, Linux)
A game in a Steam library folder (steamapps\common).  
Network: Game servers, matchmaking and voice; ports depend on the game. Many also talk to Steam for sign-in and achievements.  
Normally talks to: Valve  

**Minecraft** (Mojang (Microsoft) · macOS, Windows, Linux)
Process names: `Minecraft`, `MinecraftLauncher.exe`  
Minecraft Java Edition runs on Java; the launcher handles sign-in and updates.  
Network: Game servers usually use TCP 25565; LAN worlds announce on UDP 4445.  
Normally talks to: Microsoft  

**Riot Client and Vanguard** (Riot Games · macOS, Windows, Linux)
Process names: `RiotClientServices.exe`, `Riot Client`, `RiotClientServices`, `vgc.exe`, `vgtray.exe`  
Riot's launcher and its Vanguard anti-cheat (vgc). Vanguard's kernel driver runs from boot.  
Network: HTTPS to Riot; games connect to Riot's servers.  
Normally talks to: Riot Games  

**Steam** (Valve · macOS, Windows, Linux)
Process names: `steam_osx`, `Steam Helper`, `steamwebhelper`, `steamwebhelper.exe`, `steam.exe`, `steam`  
Valve's game store and launcher. steam_osx (macOS) or steam.exe is the client; 'Steam Helper' and steamwebhelper render its interface.  
Network: HTTPS to Valve, game downloads from Valve's and partner CDNs, and TCP/UDP 27036 for Remote Play and game transfers to your other computers on the LAN. Games connect to their own servers, usually in the 27015-27050 range.  

**Steam Link** (Valve · macOS, Windows, Linux)
Process names: `Steam Link`  
Streams games from a PC running Steam.  
Network: Finds your gaming PC on the LAN (UDP 27036) and streams over UDP 27031-27036.  
Normally talks to: Valve  

**Ubisoft Connect** (Ubisoft · Windows)
Process names: `UbisoftConnect.exe`, `upc.exe`, `UplayWebCore.exe`  
Ubisoft's launcher.  
Network: HTTPS to Ubisoft.  

**World of Warcraft** (Blizzard · macOS, Windows, Linux)
Process names: `World of Warcraft`, `Wow.exe`, `WowClassic.exe`  
Blizzard's MMO.  
Network: TCP and UDP to Blizzard's game servers.  
Normally talks to: Blizzard  

### Productivity

_Syncs documents or settings with its vendor._

**Alfred** (Running with Crayons · macOS)
Process names: `Alfred`, `Alfred 5`, `Alfred Preferences`  
A launcher for macOS.  
Network: Mostly local; workflows can make their own connections.  

**Cross Device Service** (Microsoft · Windows)
Process names: `CrossDeviceService.exe`, `CrossDeviceResume.exe`  
Windows component that links this PC with your phone and other PCs signed in to the same Microsoft account (Phone Link, shared clipboard, mobile camera).  
Network: HTTPS to Microsoft; LAN and Bluetooth connections to paired devices.  
Normally talks to: Microsoft  
Stop or allow: Settings > Bluetooth & devices > Mobile devices: turn off 'Allow this PC to access your mobile devices'.  

**Dictation app** (various · macOS, Windows, Linux)
Process names: `superwhisper`, `MacWhisper`, `VoiceInk`, `Wispr Flow`  
A speech-to-text app (Superwhisper, MacWhisper, VoiceInk, Wispr Flow and similar).  
Network: Downloads speech models; sends audio to a cloud service only if you picked a cloud model.  

**Grammarly Desktop** (Grammarly (Superhuman) · macOS, Windows, Linux)
Process names: `Grammarly Desktop`, `Grammarly`, `app_inkwell`, `GrammarlyForWindows.exe`  
Writing assistant that checks text as you type in other apps. app_inkwell and other helpers inside its bundle run its interface.  
Network: Sends text you write to Grammarly's servers for checking (HTTPS). Its helpers use localhost ports to talk to each other.  
Normally talks to: Grammarly, Amazon AWS, Amazon, Cloudflare  
Red flag: It can read what you type in most apps (it needs Accessibility permission). Turn it off for sensitive apps in its settings.  

**KDE Connect / GSConnect** (KDE · Linux)
Process names: `kdeconnectd`, `kdeconnect-app`  
Connects a phone to the desktop.  
Network: UDP and TCP 1714-1764 on the LAN.  

**Mail** (Apple · macOS)
Process names: `Mail`  
Apple Mail.  
Network: IMAP (993), SMTP (465/587) to your mail providers; Mail Privacy Protection loads remote images through Apple's relays.  

**Microsoft Office** (Microsoft · macOS, Windows, Linux)
Process names: `Microsoft Word`, `Microsoft Excel`, `Microsoft PowerPoint`, `Microsoft Outlook`, `Microsoft OneNote`, `WINWORD.EXE`  
Word, Excel, PowerPoint, Outlook and OneNote.  
Network: HTTPS to Microsoft 365 for sign-in, cloud files, add-ins and mail.  
Normally talks to: Microsoft  

**Notion** (Notion Labs · macOS, Windows, Linux)
Process names: `Notion`, `Notion.exe`  
Notes, docs and databases.  
Network: HTTPS to Notion (behind Cloudflare).  
Normally talks to: Notion, Cloudflare, Amazon AWS  

**Obsidian** (Dynalist · macOS, Windows, Linux)
Process names: `Obsidian`, `Obsidian.exe`  
A note-taking app that stores Markdown files locally. Helper processes run its interface and plugins.  
Network: Update checks, community plugin downloads (from GitHub), and Obsidian Sync or Publish if you subscribe. A localhost port on a helper usually comes from a plugin (for example a local REST API).  
Normally talks to: Obsidian, GitHub, Fastly, Cloudflare  

**Phone Link** (Microsoft · Windows)
Process names: `PhoneExperienceHost.exe`, `PhoneExperienceHost`, `YourPhone.exe`  
Connects an Android phone or iPhone to Windows.  
Network: Bluetooth and Microsoft's cloud.  
Normally talks to: Microsoft  

**Plaud** (Plaud · macOS, Windows, Linux)
Process names: `Plaud`  
Companion app for Plaud voice recorders.  
Network: Syncs recordings and transcripts with Plaud's cloud.  

**Proton Mail** (Proton · macOS, Windows, Linux)
Process names: `Proton Mail`, `Proton Mail.exe`  
Proton's encrypted mail app.  
Network: HTTPS to Proton.  
Normally talks to: Proton  

**Proton Mail Bridge** (Proton · Windows)
Process names: `bridge.exe`, `bridge-gui.exe`, `proton-bridge.exe`  
Lets desktop mail apps such as Outlook and Thunderbird read Proton Mail by decrypting it on this computer.  
Network: Listens on 127.0.0.1 for IMAP (1143) and SMTP (1025) from your mail app; HTTPS to Proton.  
Normally talks to: Proton  
Red flag: It should listen on 127.0.0.1 only. A listener on all interfaces lets other devices try your mailbox password.  

**Raycast** (Raycast · macOS)
Process names: `Raycast`  
A launcher for macOS.  
Network: Sync, AI features and extension store over HTTPS.  

### Security tool

_Antivirus, firewall, password manager or similar. Expect update and sync traffic._

**1Password** (AgileBits · macOS, Windows, Linux)
Process names: `1Password`, `1Password.exe`, `1Password-BrowserSupport`, `1Password-BrowserSupport.exe`  
Password manager.  
Network: HTTPS to 1Password's servers for sync.  

**AdGuard** (AdGuard · macOS, Windows, Linux)
Process names: `AdGuard`, `AdGuard.exe`, `AdguardSvc.exe`, `com.adguard.mac.adguard.network-extension`  
Ad and tracker blocker. It filters other apps' traffic, so their connections may show under AdGuard's name.  
Network: Filter list updates, and proxied traffic for the apps it filters.  

**Bitdefender** (Bitdefender · macOS, Windows, Linux)
Process names: `bdservicehost.exe`, `BDAgent`, `bdagent.exe`  
Antivirus.  
Network: Updates and cloud lookups.  

**Bitwarden** (Bitwarden · macOS, Windows, Linux)
Process names: `Bitwarden`, `Bitwarden.exe`  
Password manager.  
Network: HTTPS to Bitwarden or your self-hosted server.  

**CrowdStrike Falcon** (CrowdStrike · macOS, Windows, Linux)
Process names: `falcond`, `com.crowdstrike.falcon.Agent`, `CSFalconService.exe`, `CSFalconContainer.exe`  
Endpoint protection sensor, usually installed by an employer.  
Network: Constant TLS connection to CrowdStrike's cloud.  

**Little Snitch** (Objective Development · macOS)
Process names: `Little Snitch Agent`, `Little Snitch Network Monitor`, `Little Snitch`, `at.obdev.littlesnitch.networkextension`  
An outbound firewall for macOS. Its network extension sees every connection, so some traffic may be attributed to it.  
Network: Rule and blocklist updates over HTTPS.  

**LuLu** (Objective-See · macOS)
Process names: `LuLu`, `com.objective-see.lulu.extension`  
A free, open-source outbound firewall for macOS.  
Network: Update checks.  

**Malwarebytes** (Malwarebytes · macOS, Windows, Linux)
Process names: `Malwarebytes`, `MBAMService.exe`, `RTProtectionDaemon`, `mbam.exe`  
Anti-malware scanner.  
Network: Definition updates and licensing over HTTPS.  

**Microsoft Defender Antivirus** (Microsoft · Windows)
Process names: `MsMpEng.exe`, `NisSrv.exe`, `MpDefenderCoreService.exe`, `MsSense.exe`, `SenseCncProxy.exe`  
Windows' built-in antivirus engine (MsMpEng) and network inspection service (NisSrv).  
Network: Cloud protection lookups and definition updates from Microsoft.  
Normally talks to: Microsoft  

**Objective-See tool** (Objective-See · macOS)
Process names: `BlockBlock`, `BlockBlock Helper`, `OverSight`, `KnockKnock`, `TaskExplorer`, `ReiKey`  
One of Patrick Wardle's free macOS security tools (BlockBlock, OverSight, KnockKnock, TaskExplorer, ReiKey).  
Network: Update checks.  

**Proton Pass** (Proton · macOS, Windows, Linux)
Process names: `Proton Pass`, `Proton Pass.exe`  
Proton's password manager.  
Network: HTTPS to Proton.  
Normally talks to: Proton  

**SentinelOne** (SentinelOne · macOS, Windows, Linux)
Process names: `SentinelAgent`, `sentineld`, `SentinelAgent.exe`, `SentinelServiceHost.exe`  
Endpoint protection agent, usually installed by an employer.  
Network: TLS to the SentinelOne management console.  

**Sophos** (Sophos · macOS, Windows, Linux)
Process names: `SophosScanD`, `SophosWebIntelligence`, `SophosUI`  
Endpoint protection.  
Network: Updates and cloud lookups.  

**VisualNetwork** (this project · macOS, Windows, Linux)
Process names: `VisualNetwork`, `VisualNetwork.exe`  
This app. It reads this computer's connections and listening ports, and sweeps your LAN to find devices.  
Network: The ping sweep, ARP reads, Bonjour (mDNS, UDP 5353) and UPnP (SSDP, UDP 1900) queries, and any port scans you start come from it. Its own web server listens on 127.0.0.1 only. Outgoing: the IEEE vendor list download, and RDAP owner lookups when you ask for them.  

### Keyboard/mouse sharing

_Shares one keyboard and mouse across computers on the LAN. Anyone who can reach its port could send keystrokes if it is misconfigured._

**Deskflow / Barrier / Input Leap** (open source · macOS, Windows, Linux · worth knowing)
Process names: `deskflow`, `deskflow-server`, `deskflow-client`, `barrier`, `barriers`, `barrierc`  
Open-source keyboard and mouse sharing (Deskflow is the upstream of Synergy; Barrier and Input Leap are older forks).  
Network: Server listens on TCP 24800.  

**Synergy** (Symless · macOS, Windows, Linux · worth knowing)
Process names: `synergy-service`, `synergy-core`, `Synergy`, `synergy`, `synergys`, `synergyc`  
Shares one keyboard and mouse across several computers. 'synergy-core' moves the input, 'synergy-service' runs in the background and manages it, 'Synergy' is the settings app.  
Network: The server listens on TCP 24800 by default for client computers; other local ports connect its own parts. Synergy 3 can also sign in to Symless online.  
Red flag: Turn on TLS in Synergy's settings, and keep its port off untrusted networks: whoever connects can send keystrokes.  

### Peer to peer

_Connects directly to many strangers' computers. Expected for file sharing apps; unexpected elsewhere._

**aria2** (aria2 project · macOS, Windows, Linux · worth knowing)
Process names: `aria2c`, `aria2c.exe`  
Command-line downloader (HTTP, FTP, BitTorrent).  
Network: Whatever it was told to download.  

**Deluge** (Deluge project · macOS, Windows, Linux · worth knowing)
Process names: `deluge`, `deluged`, `deluge-gtk`  
BitTorrent client.  
Network: Peers and trackers.  

**qBittorrent** (qBittorrent project · macOS, Windows, Linux · worth knowing)
Process names: `qbittorrent`, `qBittorrent`, `qbittorrent.exe`, `qbittorrent-nox`  
BitTorrent client.  
Network: Connects to many peers' home connections and trackers; listens on a random port for incoming peers.  
Red flag: Everyone in a swarm sees your IP address. Downloading copyrighted material can lead to ISP notices.  

**Soulseek / Nicotine+** (Soulseek · macOS, Windows, Linux · worth knowing)
Process names: `SoulseekQt`, `SoulseekQt.exe`, `nicotine`  
Peer-to-peer music sharing.  
Network: Soulseek server plus direct peer connections.  

**Transmission** (Transmission project · macOS, Windows, Linux · worth knowing)
Process names: `Transmission`, `transmission-daemon`, `transmission-qt`, `transmission-gtk`  
BitTorrent client.  
Network: Peers and trackers; listens on 51413 by default.  

**uTorrent / BitTorrent** (Rainberry · macOS, Windows, Linux · check you set it up)
Process names: `uTorrent.exe`, `BitTorrent.exe`, `utweb.exe`, `uTorrent Web`  
BitTorrent clients.  
Network: Peers and trackers.  
Red flag: These clients have shipped bundled adware and crypto-mining offers. Check what else got installed.  

### Shell or scripting

_A command interpreter. A shell holding a connection to an internet server is how reverse shells work; fine if you ran a script that downloads something._

**AppleScript (osascript)** (Apple · macOS · worth knowing)
Process names: `osascript`  
Runs AppleScript and JavaScript for Automation.  
Network: Should rarely hold network connections.  
Red flag: macOS malware uses osascript to fake password prompts and run downloaded code.  

**bitsadmin** (Microsoft · Windows · check you set it up)
Process names: `bitsadmin.exe`  
Controls background transfers (BITS).  
Network: Normally none; BITS jobs can download malware.  
Red flag: A built-in Windows program that malware abuses to download or run code ('living off the land'). It should almost never hold a connection to an internet server.  

**certutil** (Microsoft · Windows · check you set it up)
Process names: `certutil.exe`  
Certificate utility.  
Network: Normally none; attackers use '-urlcache' to download files.  
Red flag: A built-in Windows program that malware abuses to download or run code ('living off the land'). It should almost never hold a connection to an internet server.  

**Command Prompt** (Microsoft · Windows · worth knowing)
Process names: `cmd.exe`  
Windows' classic shell.  
Network: Should not hold connections itself.  

**mshta** (Microsoft · Windows · check you set it up)
Process names: `mshta.exe`  
Runs HTML Application (.hta) files.  
Network: Should not connect to the internet.  
Red flag: A built-in Windows program that malware abuses to download or run code ('living off the land'). It should almost never hold a connection to an internet server.  

**Perl** (Perl · macOS, Windows, Linux · worth knowing)
Process names: `perl`, `perl5`, `perl.exe`  
The Perl interpreter.  
Network: Depends on the script.  

**PowerShell** (Microsoft · macOS, Windows, Linux · worth knowing)
Process names: `powershell.exe`, `pwsh.exe`, `pwsh`, `powershell_ise.exe`  
Windows' scripting shell.  
Network: Whatever the script downloads or connects to.  
Red flag: Hidden PowerShell windows downloading code (Invoke-WebRequest, DownloadString, -EncodedCommand) are a common malware stage.  

**regsvr32** (Microsoft · Windows · check you set it up)
Process names: `regsvr32.exe`  
Registers DLLs.  
Network: Normally none.  
Red flag: A built-in Windows program that malware abuses to download or run code ('living off the land'). It should almost never hold a connection to an internet server.  

**rundll32** (Microsoft · Windows · check you set it up)
Process names: `rundll32.exe`  
Runs a function inside a DLL.  
Network: Normally none.  
Red flag: A built-in Windows program that malware abuses to download or run code ('living off the land'). It should almost never hold a connection to an internet server.  

**Unix shell** (various · macOS, Windows, Linux · worth knowing)
Process names: `bash`, `zsh`, `sh`, `dash`, `fish`, `ksh`  
A command shell (bash, zsh, sh, fish).  
Network: Shells rarely open connections themselves; programs they start do. A shell holding a socket usually means /dev/tcp redirection.  
Red flag: A shell with a connection to an internet server is the signature of a reverse shell.  

**Windows Script Host** (Microsoft · Windows · check you set it up)
Process names: `wscript.exe`, `cscript.exe`  
Runs .vbs and .js scripts (wscript/cscript).  
Network: Should not normally connect to the internet.  
Red flag: A built-in Windows program that malware abuses to download or run code ('living off the land'). It should almost never hold a connection to an internet server.  

### Network tool

_A general-purpose network program. What it does depends entirely on how it was started; check its command line._

**Burp Suite** (PortSwigger · macOS, Windows, Linux · worth knowing)
Process names: `Burp Suite`, `BurpSuite`, `burpsuite`  
A web security testing proxy.  
Network: Its proxy listens on 127.0.0.1:8080 by default; it connects to whatever sites you test.  

**curl / wget** (curl project / GNU · macOS, Windows, Linux)
Process names: `curl`, `curl.exe`, `wget`, `wget2`, `wget.exe`  
Command-line downloaders.  
Network: Whatever URL they were given.  
Red flag: 'curl ... | sh' runs a downloaded script. Fine for installers you chose; suspicious if you did not run it.  

**FTP client** (various · macOS, Windows, Linux · worth knowing)
Process names: `ftp`, `ftp.exe`, `lftp`  
Old file transfer client.  
Network: TCP 21 plus data ports; unencrypted.  

**iperf / speedtest** (various · macOS, Windows, Linux)
Process names: `iperf3`, `iperf`, `speedtest`, `speedtest.exe`  
Network speed testing tools.  
Network: Connects to a test server.  

**Maltego** (Maltego Technologies · macOS, Windows, Linux)
Process names: `Maltego`  
An investigation (OSINT) tool that queries many online data sources.  
Network: HTTPS to Maltego's servers and to the data sources your transforms use.  

**netcat / ncat** (various · macOS, Windows, Linux · check you set it up)
Process names: `nc`, `ncat`, `netcat`, `nc.exe`, `ncat.exe`, `nc.openbsd`  
A raw TCP/UDP tool that can connect anywhere or listen on any port.  
Network: Depends on the command line.  
Red flag: Attackers use netcat for reverse shells ('nc -e /bin/sh host port'). Check the command line and the parent process.  

**nmap** (Nmap project · macOS, Windows, Linux · worth knowing)
Process names: `nmap`, `nmap.exe`, `zenmap`  
A network scanner.  
Network: Probes hosts and ports it was told to scan.  

**rsync** (rsync project · macOS, Windows, Linux)
Process names: `rsync`, `rsync.exe`  
File synchronisation.  
Network: Usually over SSH (22), or the rsync daemon on 873.  

**socat** (socat project · macOS, Windows, Linux · check you set it up)
Process names: `socat`, `socat.exe`  
A powerful relay between any two connections or files.  
Network: Depends on the command line.  
Red flag: Used for port forwarding and reverse shells. Check what it relays.  

**SSH client** (OpenSSH · macOS, Windows, Linux)
Process names: `ssh`, `ssh.exe`, `scp`, `sftp`, `ssh-agent`, `autossh`  
The OpenSSH client: logs in to other machines, copies files (scp/sftp) and forwards ports.  
Network: TCP 22 (or another port) to the server you connected to. With -L/-R/-D it also forwards ports, which shows up as extra listeners.  
Red flag: An ssh process you did not start, especially one with -R (remote forward), can be a reverse tunnel.  

**tcpdump / Wireshark** (various · macOS, Windows, Linux · worth knowing)
Process names: `tcpdump`, `dumpcap`, `Wireshark`, `Wireshark.exe`, `dumpcap.exe`, `tshark`  
Packet capture tools.  
Network: They read traffic; capture needs admin rights.  

**telnet client** (various · macOS, Windows, Linux · worth knowing)
Process names: `telnet`, `telnet.exe`  
Old unencrypted remote login client.  
Network: TCP 23, or any port for testing.  
Red flag: Anything typed over Telnet, including passwords, crosses the network in clear text.  

### Updater

_Checks for and downloads updates._

**ASUS utilities (Armoury Crate, DriverHub, ROG Live Service)** (ASUS · Windows · worth knowing)
Process names: `ArmourySocketServer.exe`, `asus_framework.exe`, `AcPowerNotification.exe`, `ArmouryCrate.Service.exe`, `ArmouryCrate.UserSessionHelper.exe`, `ASUS MB Manager.exe`  
Motherboard and laptop software from ASUS: Armoury Crate (lighting, fans, device control), DriverHub and update checkers.  
Network: HTTPS to ASUS for driver and firmware updates. Armoury Crate and DriverHub run small local servers on 127.0.0.1 for their own windows.  
Red flag: ASUS DriverHub and Armoury Crate have had bugs that let a website run code on the PC (2025). Keep them updated, or uninstall what you do not use.  
Stop or allow: Uninstall from Settings > Apps. Turn off the Armoury Crate download option in the BIOS so it does not reinstall.  

**Google Updater** (Google · macOS, Windows, Linux)
Process names: `GoogleUpdater`, `GoogleSoftwareUpdateAgent`, `GoogleUpdate.exe`, `updater.exe`  
Keeps Chrome and other Google apps up to date.  
Network: HTTPS to Google.  
Normally talks to: Google  

**Microsoft AutoUpdate** (Microsoft · macOS, Windows, Linux)
Process names: `Microsoft AutoUpdate`, `Microsoft Update Assistant`, `OfficeClickToRun.exe`, `MicrosoftEdgeUpdate.exe`  
Updates Microsoft apps on macOS; OfficeClickToRun does it on Windows.  
Network: HTTPS to Microsoft's update CDN.  
Normally talks to: Microsoft, Akamai  

**Package manager** (various · Linux)
Process names: `packagekitd`, `apt`, `apt-get`, `http`, `https`, `dnf`  
System package updates (PackageKit, apt, dnf).  
Network: HTTPS or HTTP to distribution mirrors.  

**snapd** (Canonical · Linux)
Process names: `snapd`, `snap`  
Installs and updates snap packages.  
Network: HTTPS to Canonical's Snap Store.  
Normally talks to: Canonical, Akamai  

### Application

_A regular application._

**Cryptocurrency miner** (various · macOS, Windows, Linux · dangerous if unexpected)
Process names: `xmrig`, `xmrig.exe`, `xmr-stak`, `minerd`, `cpuminer`, `lolMiner`  
Software that mines cryptocurrency (xmrig, xmr-stak, cpuminer, lolMiner, T-Rex, PhoenixMiner, NBMiner, ethminer).  
Network: Connects to a mining pool, often on ports 3333, 4444, 5555, 7777 or 14444.  
Red flag: If you did not install a miner, something else did: miners are the most common payload of compromised machines and pirated software.  
Stop or allow: Kill the process, find what launches it (Login Items, LaunchAgents, Task Scheduler, startup folder), remove it, and run a malware scan.  

**Muse** (unknown · macOS, Windows, Linux)
Process names: `Muse`  
An app named Muse. Several unrelated products use this name; check the signer below to see which one this is.  
Network: HTTPS to its vendor.  

## Organisations

| Organisation | Kind | What their servers are | Address ranges |
|---|---|---|---|
| Akamai | cdn | One of the largest CDNs: delivers downloads and media for Apple, Microsoft, game stores and many others. | 23.32.0.0/11, 104.64.0.0/10, 2.16.0.0/13, 184.24.0.0/13 |
| Amazon | other | Amazon's own services: shopping, Alexa, Fire TV, Kindle, Prime Video. |  |
| Amazon AWS | cloud | Amazon Web Services and the CloudFront CDN. Thousands of companies run their apps here, so the owner of the service could be almost anyone. | 13.224.0.0/14, 13.32.0.0/15 |
| Anker Eufy | other | Eufy cameras and Anker devices' cloud. |  |
| Anthropic | ai | Maker of Claude. Its API answers requests from Claude apps and Claude Code. | 160.79.104.0/23 |
| AnyDesk | other | AnyDesk's relay servers for remote sessions. |  |
| Apple | apple | Apple owns all of 17.0.0.0/8: iCloud, push notifications, App Store, software updates, Siri, Maps. | 17.0.0.0/8 |
| Arlo | other | Arlo cameras' cloud. |  |
| Blizzard | gaming | Battle.net and Blizzard games. |  |
| Brave | other | Brave browser services (updates, blocklists, Rewards). |  |
| ByteDance | social | TikTok and CapCut (ByteDance). |  |
| Canonical | cloud | Ubuntu package archives and the Snap Store. | 91.189.88.0/21 |
| Censys | other | Censys scans the whole internet for research and security. Seeing it means something of yours answered from the internet. |  |
| Cloudflare | cdn | A CDN and security network in front of millions of websites and APIs (OpenAI, Discord, npm and many more). The address tells you the site uses Cloudflare, not which site it is. | 173.245.48.0/20, 103.21.244.0/22, 103.22.200.0/22, 103.31.4.0/22, 141.101.64.0/18, 108.162.192.0/18, 190.93.240.0/20, 188.114.96.0/20, 197.234.240.0/22, 198.41.128.0/17, 162.158.0.0/15, 104.16.0.0/13, 104.24.0.0/14, 172.64.0.0/13, 131.0.72.0/22 |
| Cloudflare DNS | registry | Cloudflare's public DNS resolver (1.1.1.1 and 1.0.0.1). | 1.1.1.1/32, 1.0.0.1/32 |
| DigiCert | registry | A certificate authority. Certificate status checks (OCSP, often plain HTTP on 80) go here. |  |
| DigitalOcean | hosting | Rented virtual servers. Used by startups and hobbyists, and also by scanners and attackers: the owner could be anyone. | 159.89.0.0/16, 167.99.0.0/16, 138.68.0.0/16, 165.227.0.0/16, 206.189.0.0/16, 134.209.0.0/16, 142.93.0.0/16, 157.245.0.0/16, 161.35.0.0/16, 164.90.0.0/16, 143.198.0.0/16, 146.190.0.0/16, 137.184.0.0/16, 68.183.0.0/16, 178.62.0.0/16, 188.166.0.0/16, 128.199.0.0/16, 104.248.0.0/16, 46.101.0.0/16, 139.59.0.0/16, 64.225.0.0/16 |
| Discord | social | Discord chat and voice. Its web traffic goes through Cloudflare and voice servers run on Google Cloud and others. |  |
| Docker | cloud | Docker Hub and Docker's services (image pulls, sign-in). |  |
| Dropbox | cloud | Dropbox file sync. | 162.125.0.0/16 |
| Electronic Arts | gaming | EA app and EA games. |  |
| Epic Games | gaming | Epic Games Store and Fortnite. |  |
| Espressif | other | Espressif makes the Wi-Fi chips inside many smart devices. Devices usually talk to their brand's cloud, not Espressif. |  |
| Fastly | cdn | A CDN used by GitHub (raw content), Reddit, PyPI, Spotify and others. The address does not tell you which site. | 151.101.0.0/16 |
| Fly.io | hosting | App hosting platform. Could be any customer's app. |  |
| GitHub | cloud | GitHub: git hosting, its API, Copilot, Actions and Pages. | 140.82.112.0/20, 192.30.252.0/22, 185.199.108.0/22, 143.55.64.0/20 |
| Google | google | Google services: Search, YouTube, Gmail, Chrome sync, push messaging (port 5228), ads and analytics. | 142.250.0.0/15, 172.217.0.0/16, 216.58.192.0/19, 74.125.0.0/16, 64.233.160.0/19, 209.85.128.0/17, 173.194.0.0/16, 108.177.0.0/17, 172.253.0.0/16, 66.102.0.0/20, 66.249.64.0/19 |
| Google Cloud | cloud | Google's cloud hosting. Servers here can belong to any company that rents them (Spotify and Discord, for example). | 34.64.0.0/10, 35.184.0.0/13, 35.192.0.0/12, 35.208.0.0/12, 35.224.0.0/12, 35.240.0.0/13 |
| Google Nest | google | Google's smart home cloud (Nest thermostats, cameras, speakers). |  |
| Google Public DNS | registry | Google's public DNS resolver (8.8.8.8 and 8.8.4.4). | 8.8.8.8/32, 8.8.4.4/32 |
| Grammarly | cloud | Grammarly's checking service. |  |
| Hetzner | hosting | German hosting company with cheap dedicated and cloud servers. The owner could be anyone. | 5.9.0.0/16, 78.46.0.0/15, 88.198.0.0/16, 88.99.0.0/16, 95.216.0.0/16, 116.202.0.0/16, 116.203.0.0/16, 135.181.0.0/16, 136.243.0.0/16, 138.201.0.0/16, 144.76.0.0/16, 148.251.0.0/16, 159.69.0.0/16, 162.55.0.0/16, 167.235.0.0/16, 168.119.0.0/16, 176.9.0.0/16, 178.63.0.0/16, 195.201.0.0/16, 49.12.0.0/16, 49.13.0.0/16, 65.108.0.0/16, 65.109.0.0/16, 46.4.0.0/16, 5.161.0.0/16 |
| Home internet (ISP) | isp | Someone's home or mobile internet connection. Peer-to-peer apps (games, calls, Tailscale direct paths, torrents) connect to other people's home connections. |  |
| Hugging Face | ai | Hosts open-weight AI models and datasets; model downloads come from here. |  |
| JetBrains | cloud | JetBrains IDE updates, plugins and licensing. |  |
| Let's Encrypt | registry | The free certificate authority. Browsers and trustd check certificate status here (OCSP). |  |
| Linode | hosting | Linode (Akamai Cloud) virtual servers. Could be any customer's server. |  |
| LM Studio | ai | LM Studio's model catalog and online services. |  |
| Meta | social | Facebook, Instagram, WhatsApp and Messenger. | 157.240.0.0/16, 31.13.24.0/21, 31.13.64.0/18, 69.171.224.0/19, 173.252.64.0/18, 129.134.0.0/16, 179.60.192.0/22 |
| Microsoft | microsoft | Microsoft services: Windows Update, Microsoft 365, Outlook, Teams, OneDrive, Bing, telemetry. | 13.107.0.0/16, 52.96.0.0/14, 204.79.197.0/24 |
| Microsoft Azure | cloud | Microsoft's cloud. Hosts Microsoft services and any company's apps. | 13.64.0.0/11, 40.64.0.0/10 |
| Mozilla | other | Firefox updates, Sync, add-ons and telemetry. |  |
| Mullvad | vpn | Mullvad VPN servers. |  |
| Netflix | streaming | Netflix and its Open Connect video servers (some sit inside your ISP's network). | 23.246.0.0/18, 45.57.0.0/17, 198.38.96.0/19, 198.45.48.0/20, 108.175.32.0/20 |
| Netlify | hosting | Hosting for websites. Could be any customer's site. |  |
| Nintendo | gaming | Nintendo Switch online services. |  |
| NoMachine | other | NoMachine's website and update servers. |  |
| NordVPN | vpn | NordVPN servers. |  |
| Notion | cloud | Notion's servers. |  |
| npm | cloud | The npm package registry (served through Cloudflare). |  |
| Obsidian | cloud | Obsidian's update, Sync and Publish servers. |  |
| Ollama | ai | Ollama's model registry, where 'ollama pull' downloads models. |  |
| OpenAI | ai | Maker of ChatGPT and the OpenAI API. Its services sit behind Cloudflare, so connections often look like Cloudflare. |  |
| Oracle Cloud | cloud | Oracle's cloud (also hosts parts of Zoom and TikTok). |  |
| OVHcloud | hosting | French hosting company, one of the largest in Europe. The owner could be anyone. | 5.135.0.0/16, 5.196.0.0/16, 37.59.0.0/16, 37.187.0.0/16, 46.105.0.0/16, 51.38.0.0/16, 51.68.0.0/16, 51.75.0.0/16, 51.77.0.0/16, 51.83.0.0/16, 51.89.0.0/16, 51.91.0.0/16, 51.178.0.0/16, 51.195.0.0/16, 51.210.0.0/16, 54.36.0.0/16, 54.37.0.0/16, 54.38.0.0/16, 91.121.0.0/16, 92.222.0.0/16, 137.74.0.0/16, 141.94.0.0/16, 141.95.0.0/16, 145.239.0.0/16, 147.135.0.0/16, 149.56.0.0/16, 149.202.0.0/16, 151.80.0.0/16, 158.69.0.0/16, 164.132.0.0/16, 167.114.0.0/16, 176.31.0.0/16, 178.32.0.0/15, 188.165.0.0/16, 217.182.0.0/16 |
| Philips Hue | other | Philips Hue (Signify) bridge and app cloud. |  |
| Proton | vpn | Proton (Mail, VPN, Drive, Pass). | 185.70.40.0/22 |
| Python Software Foundation | cloud | python.org and PyPI package downloads (served by Fastly). |  |
| Quad9 | registry | Quad9's public DNS resolver, which blocks known malicious domains. | 9.9.9.9/32, 149.112.112.112/32 |
| Reddit | social | Reddit (served through Fastly). |  |
| Ring | other | Amazon's Ring doorbells and cameras phone home here. |  |
| Riot Games | gaming | League of Legends, Valorant and the Riot Client. | 104.160.128.0/19 |
| Roku | streaming | Roku players and TVs phone home here. |  |
| Samsung | other | Samsung phones, TVs and SmartThings. |  |
| Sectigo | registry | A certificate authority. Certificate status checks go here. |  |
| Shodan | other | Shodan scans the whole internet and indexes what it finds. Seeing it means something of yours answered from the internet. |  |
| Signal | social | Signal's messaging servers. |  |
| Slack | social | Slack team chat (runs on AWS). |  |
| Sonos | other | Sonos speakers' cloud and updates. |  |
| Sony PlayStation | gaming | PlayStation Network. |  |
| Spotify | streaming | Spotify music streaming (hosted on Google Cloud, so it often shows as Google Cloud). |  |
| Tailscale | vpn | Tailscale's coordination and DERP relay servers. Your actual devices on the tailnet use 100.64.0.0/10 addresses. |  |
| TeamViewer | other | TeamViewer's routing servers for remote sessions. |  |
| Telegram | social | Telegram's data centres. | 91.105.192.0/23, 91.108.4.0/22, 91.108.8.0/22, 91.108.12.0/22, 91.108.16.0/22, 91.108.20.0/22, 91.108.56.0/22, 95.161.64.0/20, 149.154.160.0/20, 185.76.151.0/24 |
| TP-Link | other | TP-Link routers and Kasa/Tapo smart plugs and cameras. |  |
| Tuya | other | Tuya's IoT cloud, used by many cheap smart plugs, bulbs and cameras sold under other brands. |  |
| Twitch | streaming | Twitch live streaming (owned by Amazon). |  |
| Ubiquiti | other | UniFi and Ubiquiti network gear cloud. |  |
| Valve | gaming | Steam: store, downloads, chat and game servers. | 162.254.192.0/21, 208.64.200.0/22, 155.133.224.0/19, 146.66.152.0/21 |
| Vercel | hosting | Hosting for websites and web apps (Next.js). Could be any customer's site. | 76.76.21.0/24 |
| Vultr | hosting | Rented virtual servers. The owner could be anyone. |  |
| Wikimedia | other | Wikipedia and other Wikimedia sites. | 208.80.152.0/22, 91.198.174.0/24, 185.15.56.0/22, 198.35.26.0/23 |
| Wyze | other | Wyze cameras and plugs phone home here. |  |
| X (Twitter) | social | X, formerly Twitter. | 104.244.40.0/21 |
| Xbox Live | gaming | Microsoft's Xbox network for games and the Xbox app. |  |
| Zoom | social | Zoom meetings. | 170.114.0.0/16 |

## Ports

| Port | Service | What it is | Why it matters |
|---|---|---|---|
| 20 | FTP data | Data channel for classic FTP transfers. |  |
| 21 | FTP | File Transfer Protocol. Sends usernames and passwords in plain text. | Anyone on the network path can read FTP logins. Use SFTP (port 22) instead. |
| 22 | SSH | Secure Shell: encrypted remote login and file copy (sftp/scp). | Fine when key-based. Password logins on SSH get brute-forced if exposed to the internet. |
| 23 | Telnet | Unencrypted remote login from the 1970s. Common on cheap routers and IoT gear. | Telnet sends everything in clear text and is a favourite target of IoT botnets such as Mirai. |
| 25 | SMTP | Mail transfer between mail servers. |  |
| 53 | DNS | Domain Name System: turns names like example.com into IP addresses. Pi-hole listens here. | An open DNS resolver reachable from the internet can be abused for amplification attacks. |
| 67 | DHCP server | Hands out IP addresses on the LAN. Usually the router. |  |
| 68 | DHCP client | Your machine asking for an IP address. |  |
| 69 | TFTP | Trivial File Transfer Protocol: no login at all. Used to boot or update network gear and phones. | Anyone on the LAN can read or write files on a TFTP server. |
| 80 | HTTP | Unencrypted web. On LAN devices this is usually an admin page. | Admin pages over plain HTTP send the login in clear text on the LAN. |
| 88 | Kerberos | Authentication protocol used by Active Directory and macOS. |  |
| 110 | POP3 | Old mailbox download protocol, plain text. |  |
| 111 | RPCbind | Maps RPC services (NFS) to ports. | Often leaks which file shares exist. |
| 123 | NTP | Network Time Protocol: keeps clocks in sync. |  |
| 135 | MS RPC | Windows RPC endpoint mapper. | Should never be reachable from outside the LAN. |
| 137 | NetBIOS name | Legacy Windows name service. | Leaks machine and workgroup names. |
| 138 | NetBIOS datagram | Legacy Windows browsing. |  |
| 139 | NetBIOS session | SMB over NetBIOS (old Windows file sharing). | Old SMB versions have remote-code-execution bugs. |
| 143 | IMAP | Mailbox access, plain text. |  |
| 161 | SNMP | Device monitoring. Default community string is often 'public'. | SNMP with default strings exposes the device's full config. |
| 162 | SNMP trap | Alerts sent by network devices to a monitoring system. |  |
| 389 | LDAP | Directory lookups (users, groups). |  |
| 443 | HTTPS | Encrypted web. The bulk of internet traffic. |  |
| 445 | SMB | Windows / macOS file sharing. | SMBv1 was the entry point for WannaCry. Keep SMB off the internet and SMBv1 disabled. |
| 464 | Kerberos password | Password changes for Kerberos / Active Directory. |  |
| 465 | SMTPS | Mail submission over TLS. |  |
| 500 | IKE | VPN key exchange (IPsec). |  |
| 514 | Syslog | Log messages from routers, NAS boxes and servers sent to a log collector. Plain text, no authentication. |  |
| 548 | AFP | Apple Filing Protocol, the old macOS file sharing. |  |
| 554 | RTSP | Video streaming control. Almost always an IP camera or NVR. | Many cameras ship with default RTSP passwords, or none, letting anyone on the LAN watch the feed. |
| 587 | SMTP submission | Mail clients sending mail. |  |
| 631 | IPP | Internet Printing Protocol (CUPS / AirPrint). |  |
| 636 | LDAPS | LDAP over TLS: encrypted directory lookups. |  |
| 853 | DNS over TLS | Encrypted DNS. |  |
| 873 | rsync | rsync daemon for file copies and backups (Synology and other NAS boxes use it). | An rsync daemon without a password exposes its shared folders. |
| 993 | IMAPS | IMAP over TLS. |  |
| 995 | POP3S | POP3 over TLS. |  |
| 1080 | SOCKS proxy | Generic proxy. | An open proxy lets others route traffic through you. |
| 1194 | OpenVPN | OpenVPN server. |  |
| 1234 | LM Studio | LM Studio's local model server (OpenAI-compatible API). | If bound to all interfaces, anyone on the LAN can use your models. |
| 1337 | Leet port | No standard service. Picked by hand-written servers, games and test tools, and by some backdoors. |  |
| 1400 | Sonos | Sonos speaker control API. |  |
| 1433 | MS SQL | Microsoft SQL Server. | Databases should not listen on the LAN unless needed. |
| 1883 | MQTT | Lightweight IoT messaging (Home Assistant, Tasmota, sensors). | MQTT without auth lets anyone on the LAN read sensors and switch devices. |
| 1900 | SSDP / UPnP | Device discovery. Routers use UPnP to open ports automatically. | UPnP lets any program on the LAN open holes in your router's firewall. |
| 2049 | NFS | Unix file sharing. |  |
| 2179 | Hyper-V VMConnect | Hyper-V console connections to virtual machines (vmms.exe). | Only needed if you manage this PC's virtual machines from another computer. |
| 2323 | Telnet (alternate) | A second Telnet port found on cheap IoT gear. | Scanned constantly by IoT botnets such as Mirai. |
| 2375 | Docker API (plain) | Docker's remote control API without TLS. | Anyone who reaches it gets root on the host. Never expose it. |
| 2376 | Docker API (TLS) | Docker's remote control API with TLS client certificates. |  |
| 2869 | SSDP events | Windows UPnP event notifications (Network Discovery). |  |
| 3000 | Dev server | Common port for Node/React/Grafana dev servers. | Dev servers bound to 0.0.0.0 are reachable by every device on the network. |
| 3268 | AD Global Catalog | Active Directory forest-wide directory lookups. |  |
| 3283 | Apple Remote Desktop | macOS Remote Management (ARD) agent. | Lets an admin view and control this Mac. Turn off Remote Management if you do not use it. |
| 3306 | MySQL | MySQL / MariaDB database. | Databases should not listen on the LAN unless needed. |
| 3389 | RDP | Windows Remote Desktop. | RDP exposed to the internet is one of the top ransomware entry points. |
| 3478 | STUN / TURN | Helps calls and games find a path through NAT. Used by FaceTime, Zoom, Discord, WebRTC. |  |
| 3689 | DAAP | iTunes / Music library sharing. |  |
| 3702 | WS-Discovery | Windows and printer device discovery on the LAN. | Has been abused for DDoS amplification when reachable from the internet. |
| 4000 | NoMachine | NoMachine remote desktop server. | Lets someone view and control this computer. Fine if you set it up. |
| 4070 | Spotify Connect | Spotify device control. |  |
| 4200 | Dev server | Angular development server. |  |
| 4444 | Metasploit / mining | No standard service. The default port for Metasploit reverse shells and some mining pools. | A connection to or from port 4444 deserves a close look. |
| 4500 | IPsec NAT-T | VPN traffic (IPsec through NAT). |  |
| 5000 | UPnP / AirPlay / Flask | macOS AirPlay Receiver (ControlCenter) or a Python dev server. |  |
| 5001 | Synology / dev | Synology DSM over HTTPS, or a dev server. |  |
| 5040 | Windows CDP | Windows Connected Devices Platform service (Nearby sharing, Phone Link). |  |
| 5050 | Windows CDP (UDP) | UDP side of the Windows Connected Devices Platform service: finds nearby PCs and phones for Nearby sharing and Phone Link. |  |
| 5173 | Vite dev server | Vite front-end development server. | Dev servers bound to all interfaces are reachable by every device on the network. |
| 5174 | Vite dev server | A second Vite dev server (Vite picks the next free port). |  |
| 5223 | Apple Push | Apple Push Notification service: how iPhones and Macs get notifications. |  |
| 5228 | Google push (FCM) | Firebase Cloud Messaging: how Android, Chrome and Google apps get push messages. |  |
| 5353 | mDNS / Bonjour | Multicast DNS: how Apple, Chromecast and printers announce themselves. |  |
| 5355 | LLMNR | Windows local name resolution. | LLMNR replies can be spoofed to steal Windows hashes. |
| 5357 | WSDAPI | Web Services for Devices: Windows network discovery and printers. |  |
| 5432 | PostgreSQL | PostgreSQL database. | Databases should not listen on the LAN unless needed. |
| 5555 | ADB | Android Debug Bridge over network (Android TVs, Fire sticks). | Open ADB gives full shell access to the Android device with no password. |
| 5672 | AMQP / RabbitMQ | Message queue. | Should not listen on the LAN unless needed. |
| 5683 | CoAP | Constrained Application Protocol used by some IoT devices (similar to HTTP over UDP). | Exposed CoAP has been used for DDoS amplification. |
| 5900 | VNC | Screen sharing (macOS Screen Sharing uses this). | VNC often has weak or no passwords. Never expose to the internet. |
| 5938 | TeamViewer | TeamViewer remote control. | Common in tech-support scams. Fine if you set it up. |
| 5985 | WinRM | Windows Remote Management over HTTP (PowerShell remoting). | Gives remote command execution to anyone with valid credentials. |
| 5986 | WinRM (TLS) | Windows Remote Management over HTTPS. |  |
| 6006 | TensorBoard | Machine-learning training dashboard. |  |
| 6379 | Redis | In-memory database. | Redis has no auth by default; exposed Redis is trivially taken over. |
| 6443 | Kubernetes API | Kubernetes control plane. |  |
| 6463 | Discord RPC | Discord's local RPC port, used by games and websites to show what you are playing. |  |
| 6668 | Tuya | Local control port of Tuya-based smart plugs and bulbs. | Tuya local protocol uses a per-device key; the devices also phone home to Tuya's cloud. |
| 6881 | BitTorrent | BitTorrent peer connections (6881-6889). |  |
| 7000 | AirPlay | AirPlay receiver (macOS ControlCenter, Apple TV). |  |
| 7001 | NoMachine / WebLogic | NoMachine's internal port, or an Oracle WebLogic server. |  |
| 7070 | AnyDesk | AnyDesk remote desktop direct connections. | Common in tech-support scams. Fine if you set it up. |
| 7547 | TR-069 | ISP remote management of your router. | Has had mass-exploited bugs. |
| 7680 | Delivery Optimization | Windows Update peer-to-peer sharing between PCs. |  |
| 8000 | HTTP alt | Alternate web / dev server port. |  |
| 8008 | Chromecast HTTP | Google Cast device API. |  |
| 8009 | Chromecast / AJP | Google Cast control, or Tomcat AJP. |  |
| 8080 | HTTP proxy / alt | Alternate web port, proxies, admin consoles. |  |
| 8123 | Home Assistant | Home Assistant web UI. |  |
| 8291 | MikroTik Winbox | MikroTik router management. | Old RouterOS versions had a critical Winbox bug; keep it off the internet. |
| 8333 | Bitcoin | Bitcoin peer-to-peer network. |  |
| 8443 | HTTPS alt | Alternate HTTPS port, often admin consoles (UniFi, etc). |  |
| 8554 | RTSP (alternate) | Video streaming, usually a camera. |  |
| 8787 | Wrangler dev | Cloudflare Workers local dev server (wrangler dev). |  |
| 8788 | Wrangler dev | Cloudflare Pages / Workers local dev server. |  |
| 8883 | MQTT over TLS | Encrypted MQTT. |  |
| 8888 | HTTP alt | Jupyter and other dev tools. | Jupyter without a token gives code execution. |
| 9000 | HTTP alt | Portainer, SonarQube, PHP-FPM. |  |
| 9001 | Tor relay | Default Tor relay port (also used by some admin panels). |  |
| 9050 | Tor SOCKS | Tor's local proxy. A program using it is hiding where its traffic goes. |  |
| 9100 | Raw printing | JetDirect raw print port. | Anyone on the LAN can send jobs or reconfigure the printer. |
| 9150 | Tor Browser | Tor Browser's local proxy. |  |
| 9200 | Elasticsearch | Search database. | No auth by default on older versions. |
| 9229 | Node inspector | Node.js debugger. | Anyone who reaches it can run code inside the process. Keep it on localhost. |
| 9999 | TP-Link Kasa | Local control port of TP-Link Kasa smart plugs (also used by various admin panels). | Older Kasa firmware accepts commands with no authentication. |
| 10000 | Webmin | Webmin server admin panel (also used by some backup tools). |  |
| 10250 | Kubelet | Kubernetes node agent API. | An unauthenticated kubelet gives code execution on the node. |
| 11211 | Memcached | Cache server. | No auth; used for huge DDoS amplification when exposed. |
| 11434 | Ollama | Ollama's local model server. | If bound to all interfaces, anyone on the LAN can use your models. |
| 14444 | Mining pool | Monero mining pool port. | Unexpected mining traffic usually means a cryptojacker. |
| 20241 | cloudflared metrics | cloudflared's local metrics server (20241-20245). |  |
| 20242 | cloudflared metrics | cloudflared's local metrics server (20241-20245). |  |
| 24800 | Synergy / Barrier | Keyboard and mouse sharing between computers. | Without TLS, keystrokes cross the LAN readable. Turn on TLS in its settings. |
| 24802 | Synergy | Synergy 3 service port. |  |
| 24803 | Synergy | Synergy 3 local service port. |  |
| 25001 | NoMachine | NoMachine session port. |  |
| 27017 | MongoDB | MongoDB database. | Older versions have no auth by default. |
| 27036 | Steam | Steam In-Home Streaming and local game transfers between your computers. |  |
| 30303 | Ethereum | Ethereum peer-to-peer network. |  |
| 31337 | Eleet | No standard service. A classic backdoor port. |  |
| 32400 | Plex | Plex Media Server. |  |
| 34567 | DVR / XMEye | Control port of cheap DVR and NVR camera recorders (XMEye / Xiongmai). | These recorders have had many critical bugs and default passwords. Never expose them to the internet. |
| 37777 | Dahua DVR | Control port of Dahua camera recorders. | Keep off the internet; several authentication bypasses have been published. |
| 41641 | Tailscale | Tailscale's WireGuard UDP port for direct device-to-device tunnels. |  |
| 49152 | UPnP device | Dynamic UPnP control port on routers and smart devices. |  |
| 51820 | WireGuard | WireGuard VPN. |  |
| 55443 | Yeelight | Local control of Yeelight smart bulbs. |  |
| 62078 | iPhone sync | iOS lockdownd (Wi-Fi sync with a Mac). |  |

## Concepts

**LISTEN**: A program is waiting for incoming connections on this port. Listening on 0.0.0.0 or :: means every network interface (other devices can reach it); 127.0.0.1 or ::1 means only this computer.  
**ESTABLISHED**: An open, active connection between this computer and another machine.  
**TIME WAIT**: A connection that just closed. The OS keeps it briefly so late packets are not misread.  
**CLOSE WAIT**: The other side closed the connection, and the local program has not closed its end yet.  
**SYN SENT**: This computer is trying to open a connection and is waiting for an answer.  
**ARP**: Address Resolution Protocol: how devices on the same LAN learn each other's hardware (MAC) address. The ARP table is the list of neighbours this computer has talked to recently.  
**MAC**: Hardware address of a network card. The first half (OUI) identifies the manufacturer.  
**RANDOM MAC**: A locally administered MAC (second hex digit 2, 6, A or E). Phones and laptops use these as 'private Wi-Fi addresses', so the vendor cannot be looked up.  
**mDNS**: Multicast DNS (Bonjour). Devices announce names and services such as _airplay._tcp or _googlecast._tcp on the LAN without a DNS server.  
**SSDP**: Simple Service Discovery Protocol (UPnP). Smart TVs, routers and media boxes answer it with their make and model.  
**GATEWAY**: The router. All traffic leaving the LAN goes through it.  
**PIHOLE**: Pi-hole is a DNS server that blocks ad and tracker domains. Because every device asks it for names, it sees which device talks to which domain.  

"""Port reference used by the UI's "learn" panels and by the risk rules.

Each entry: name, what it is, and (when relevant) why it matters for security.
risk: 0 = normal, 1 = worth knowing, 2 = should not be exposed on a LAN, 3 = dangerous.
"""

PORTS = {
    20: ("FTP data", "Data channel for classic FTP transfers.", "", 2),
    21: ("FTP", "File Transfer Protocol. Sends usernames and passwords in plain text.",
         "Anyone on the network path can read FTP logins. Use SFTP (port 22) instead.", 2),
    22: ("SSH", "Secure Shell: encrypted remote login and file copy (sftp/scp).",
         "Fine when key-based. Password logins on SSH get brute-forced if exposed to the internet.", 1),
    23: ("Telnet", "Unencrypted remote login from the 1970s. Common on cheap routers and IoT gear.",
         "Telnet sends everything in clear text and is a favourite target of IoT botnets such as Mirai.", 3),
    25: ("SMTP", "Mail transfer between mail servers.", "", 1),
    53: ("DNS", "Domain Name System: turns names like example.com into IP addresses. Pi-hole listens here.",
         "An open DNS resolver reachable from the internet can be abused for amplification attacks.", 1),
    67: ("DHCP server", "Hands out IP addresses on the LAN. Usually the router.", "", 0),
    68: ("DHCP client", "Your machine asking for an IP address.", "", 0),
    80: ("HTTP", "Unencrypted web. On LAN devices this is usually an admin page.",
         "Admin pages over plain HTTP send the login in clear text on the LAN.", 1),
    88: ("Kerberos", "Authentication protocol used by Active Directory and macOS.", "", 0),
    110: ("POP3", "Old mailbox download protocol, plain text.", "", 2),
    111: ("RPCbind", "Maps RPC services (NFS) to ports.", "Often leaks which file shares exist.", 2),
    123: ("NTP", "Network Time Protocol: keeps clocks in sync.", "", 0),
    135: ("MS RPC", "Windows RPC endpoint mapper.", "Should never be reachable from outside the LAN.", 2),
    137: ("NetBIOS name", "Legacy Windows name service.", "Leaks machine and workgroup names.", 1),
    138: ("NetBIOS datagram", "Legacy Windows browsing.", "", 1),
    139: ("NetBIOS session", "SMB over NetBIOS (old Windows file sharing).", "Old SMB versions have remote-code-execution bugs.", 2),
    143: ("IMAP", "Mailbox access, plain text.", "", 1),
    161: ("SNMP", "Device monitoring. Default community string is often 'public'.",
         "SNMP with default strings exposes the device's full config.", 2),
    389: ("LDAP", "Directory lookups (users, groups).", "", 1),
    443: ("HTTPS", "Encrypted web. The bulk of internet traffic.", "", 0),
    445: ("SMB", "Windows / macOS file sharing.",
         "SMBv1 was the entry point for WannaCry. Keep SMB off the internet and SMBv1 disabled.", 2),
    465: ("SMTPS", "Mail submission over TLS.", "", 0),
    500: ("IKE", "VPN key exchange (IPsec).", "", 0),
    548: ("AFP", "Apple Filing Protocol, the old macOS file sharing.", "", 1),
    554: ("RTSP", "Video streaming control. Almost always an IP camera or NVR.",
         "Many cameras ship with default RTSP passwords, or none, letting anyone on the LAN watch the feed.", 2),
    587: ("SMTP submission", "Mail clients sending mail.", "", 0),
    631: ("IPP", "Internet Printing Protocol (CUPS / AirPrint).", "", 1),
    853: ("DNS over TLS", "Encrypted DNS.", "", 0),
    993: ("IMAPS", "IMAP over TLS.", "", 0),
    995: ("POP3S", "POP3 over TLS.", "", 0),
    1080: ("SOCKS proxy", "Generic proxy.", "An open proxy lets others route traffic through you.", 2),
    1194: ("OpenVPN", "OpenVPN server.", "", 0),
    1400: ("Sonos", "Sonos speaker control API.", "", 0),
    1433: ("MS SQL", "Microsoft SQL Server.", "Databases should not listen on the LAN unless needed.", 2),
    1883: ("MQTT", "Lightweight IoT messaging (Home Assistant, Tasmota, sensors).",
         "MQTT without auth lets anyone on the LAN read sensors and switch devices.", 2),
    1900: ("SSDP / UPnP", "Device discovery. Routers use UPnP to open ports automatically.",
         "UPnP lets any program on the LAN open holes in your router's firewall.", 2),
    2049: ("NFS", "Unix file sharing.", "", 2),
    3000: ("Dev server", "Common port for Node/React/Grafana dev servers.",
           "Dev servers bound to 0.0.0.0 are reachable by every device on the network.", 1),
    3306: ("MySQL", "MySQL / MariaDB database.", "Databases should not listen on the LAN unless needed.", 2),
    3283: ("Apple Remote Desktop", "macOS Remote Management (ARD) agent.", "Lets an admin view and control this Mac. Turn off Remote Management if you do not use it.", 1),
    3389: ("RDP", "Windows Remote Desktop.",
           "RDP exposed to the internet is one of the top ransomware entry points.", 3),
    3689: ("DAAP", "iTunes / Music library sharing.", "", 0),
    4070: ("Spotify Connect", "Spotify device control.", "", 0),
    5000: ("UPnP / AirPlay / Flask", "macOS AirPlay Receiver (ControlCenter) or a Python dev server.", "", 1),
    5001: ("Synology / dev", "Synology DSM over HTTPS, or a dev server.", "", 1),
    5353: ("mDNS / Bonjour", "Multicast DNS: how Apple, Chromecast and printers announce themselves.", "", 0),
    5355: ("LLMNR", "Windows local name resolution.", "LLMNR replies can be spoofed to steal Windows hashes.", 1),
    5432: ("PostgreSQL", "PostgreSQL database.", "Databases should not listen on the LAN unless needed.", 2),
    5555: ("ADB", "Android Debug Bridge over network (Android TVs, Fire sticks).",
           "Open ADB gives full shell access to the Android device with no password.", 3),
    5900: ("VNC", "Screen sharing (macOS Screen Sharing uses this).",
           "VNC often has weak or no passwords. Never expose to the internet.", 2),
    6379: ("Redis", "In-memory database.", "Redis has no auth by default; exposed Redis is trivially taken over.", 3),
    6443: ("Kubernetes API", "Kubernetes control plane.", "", 2),
    6668: ("Tuya", "Local control port of Tuya-based smart plugs and bulbs.", "Tuya local protocol uses a per-device key; the devices also phone home to Tuya's cloud.", 1),
    7000: ("AirPlay", "AirPlay receiver (macOS ControlCenter, Apple TV).", "", 0),
    7547: ("TR-069", "ISP remote management of your router.", "Has had mass-exploited bugs.", 2),
    8000: ("HTTP alt", "Alternate web / dev server port.", "", 1),
    8008: ("Chromecast HTTP", "Google Cast device API.", "", 1),
    8009: ("Chromecast / AJP", "Google Cast control, or Tomcat AJP.", "", 1),
    8080: ("HTTP proxy / alt", "Alternate web port, proxies, admin consoles.", "", 1),
    8123: ("Home Assistant", "Home Assistant web UI.", "", 1),
    8443: ("HTTPS alt", "Alternate HTTPS port, often admin consoles (UniFi, etc).", "", 1),
    8883: ("MQTT over TLS", "Encrypted MQTT.", "", 0),
    8888: ("HTTP alt", "Jupyter and other dev tools.", "Jupyter without a token gives code execution.", 2),
    9000: ("HTTP alt", "Portainer, SonarQube, PHP-FPM.", "", 1),
    9100: ("Raw printing", "JetDirect raw print port.", "Anyone on the LAN can send jobs or reconfigure the printer.", 1),
    9200: ("Elasticsearch", "Search database.", "No auth by default on older versions.", 3),
    11211: ("Memcached", "Cache server.", "No auth; used for huge DDoS amplification when exposed.", 3),
    27017: ("MongoDB", "MongoDB database.", "Older versions have no auth by default.", 3),
    32400: ("Plex", "Plex Media Server.", "", 0),
    49152: ("UPnP device", "Dynamic UPnP control port on routers and smart devices.", "", 1),
    62078: ("iPhone sync", "iOS lockdownd (Wi-Fi sync with a Mac).", "", 0),
}

# Ports probed by the LAN scanner. Chosen for home networks: admin pages, IoT, file sharing, databases.
SCAN_PORTS = [21, 22, 23, 25, 53, 80, 111, 135, 139, 443, 445, 548, 554, 631, 1080, 1433, 1883,
              1900, 2049, 3000, 3306, 3389, 5000, 5001, 5432, 5555, 5900, 6379, 7000, 7547, 8000,
              8008, 8009, 8080, 8123, 8443, 8888, 9000, 9100, 9200, 11211, 27017, 32400, 49152, 62078]


def port_info(port):
    p = PORTS.get(port)
    if not p:
        if port >= 49152:
            return {"port": port, "name": "Ephemeral", "about": "Temporary port picked by the OS for an outgoing connection or a dynamic service.", "risk_note": "", "risk": 0}
        return {"port": port, "name": "Unknown", "about": "No well-known service is registered for this port.", "risk_note": "", "risk": 0}
    name, about, note, risk = p
    return {"port": port, "name": name, "about": about, "risk_note": note, "risk": risk}


GLOSSARY = {
    "LISTEN": "A program is waiting for incoming connections on this port. Listening on 0.0.0.0 or :: means every network interface (other devices can reach it); 127.0.0.1 or ::1 means only this computer.",
    "ESTABLISHED": "An open, active connection between this computer and another machine.",
    "TIME_WAIT": "A connection that just closed. The OS keeps it briefly so late packets are not misread.",
    "CLOSE_WAIT": "The other side closed the connection, and the local program has not closed its end yet.",
    "SYN_SENT": "This computer is trying to open a connection and is waiting for an answer.",
    "ARP": "Address Resolution Protocol: how devices on the same LAN learn each other's hardware (MAC) address. The ARP table is the list of neighbours this computer has talked to recently.",
    "MAC": "Hardware address of a network card. The first half (OUI) identifies the manufacturer.",
    "RANDOM_MAC": "A locally administered MAC (second hex digit 2, 6, A or E). Phones and laptops use these as 'private Wi-Fi addresses', so the vendor cannot be looked up.",
    "mDNS": "Multicast DNS (Bonjour). Devices announce names and services such as _airplay._tcp or _googlecast._tcp on the LAN without a DNS server.",
    "SSDP": "Simple Service Discovery Protocol (UPnP). Smart TVs, routers and media boxes answer it with their make and model.",
    "GATEWAY": "The router. All traffic leaving the LAN goes through it.",
    "PIHOLE": "Pi-hole is a DNS server that blocks ad and tracker domains. Because every device asks it for names, it sees which device talks to which domain.",
}

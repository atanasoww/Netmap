"""Information about the machine that runs the scan: interfaces, subnets, default gateway, privileges."""
from __future__ import annotations

import ipaddress
import os
import platform
import re
import socket
import struct
import subprocess

import psutil

IS_WINDOWS = platform.system() == "Windows"
IS_MAC = platform.system() == "Darwin"


def is_admin() -> bool:
    """True when we can send raw packets (needed for ARP/MAC discovery and nmap -O)."""
    if IS_WINDOWS:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


# Virtual / VPN adapters that are not the real home LAN (VMware Workstation VMnet, VirtualBox host-only,
# Hyper-V/WSL vEthernet, Docker, VPN clients). Scanning them only produces fake "devices".
SKIP_IFACE = re.compile(r"^(lo|docker|br-|veth|virbr|vmnet|vboxnet|tun|tap|wg|zt|tailscale|utun)|loopback|vmware|virtualbox|"
                        r"vethernet|hyper-v|wsl|tailscale|zerotier|wireguard|openvpn|tap-windows|npcap loopback|bluetooth", re.I)
VIRTUAL_NIC_MAC = ("00:50:56", "00:0c:29", "00:05:69", "00:1c:14", "0a:00:27", "08:00:27", "00:15:5d", "02:42")
CGNAT = ipaddress.IPv4Network("100.64.0.0/10")  # Tailscale etc.


def local_interfaces() -> list[dict]:
    """Real IPv4 interfaces (LAN / Wi-Fi) that are up."""
    result = []
    stats = psutil.net_if_stats()
    for name, addrs in psutil.net_if_addrs().items():
        st = stats.get(name)
        if (st and not st.isup) or SKIP_IFACE.search(name):
            continue
        mac = None
        ipv4 = []
        for a in addrs:
            if a.family == socket.AF_INET and a.address and not a.address.startswith("127."):
                ipv4.append((a.address, a.netmask))
            elif getattr(psutil, "AF_LINK", None) == a.family or (hasattr(socket, "AF_PACKET") and a.family == socket.AF_PACKET):
                mac = normalize_mac(a.address)
        if mac and mac.startswith(VIRTUAL_NIC_MAC):
            continue
        for ip, mask in ipv4:
            try:
                net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
            except ValueError:
                continue
            if ip.startswith("169.254.") or ipaddress.IPv4Address(ip) in CGNAT:
                continue
            result.append({"name": name, "ip": ip, "mac": mac, "network": str(net)})
    return result


def default_gateway() -> str | None:
    try:
        if IS_WINDOWS:
            return _parse_windows_gateway(
                subprocess.run(["route", "print", "-4"], capture_output=True, text=True, timeout=10,
                               creationflags=0x08000000).stdout,
                subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=10, creationflags=0x08000000).stdout)
        if IS_MAC:
            out = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=10).stdout
            m = re.search(r"gateway:\s*(\S+)", out)
            return m.group(1) if m else None
        best = None
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) > 6 and parts[1] == "00000000" and int(parts[3], 16) & 2 and not SKIP_IFACE.search(parts[0]):
                    metric = int(parts[6])
                    if best is None or metric < best[0]:
                        best = (metric, socket.inet_ntoa(struct.pack("<L", int(parts[2], 16))))
        return best[1] if best else None
    except Exception:
        return None


def _parse_windows_gateway(route_out: str, ipconfig_out: str = "") -> str | None:
    """Lowest-metric 0.0.0.0/0 route. Data lines are the same on every Windows language."""
    routes = re.findall(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+\d+\.\d+\.\d+\.\d+\s+(\d+)",
                        route_out, re.M)
    if routes:
        return min(routes, key=lambda r: int(r[1]))[0]
    # fallback: "Default Gateway . . . : 192.168.1.1" (any language - first IPv4 on a ". . . :" line after the IPv4 address)
    for m in re.finditer(r"(Default Gateway|Gateway|Шлюз)[^:\n]*:\s*(?:[0-9a-f:%.]+\s+)?(\d+\.\d+\.\d+\.\d+)", ipconfig_out, re.I):
        if m.group(2) != "0.0.0.0":
            return m.group(2)
    return None


def arp_table() -> dict[str, str]:
    """IP -> MAC from the OS neighbour cache (works without admin rights)."""
    table: dict[str, str] = {}
    try:
        if not IS_WINDOWS and os.path.exists("/proc/net/arp"):
            with open("/proc/net/arp") as f:
                for line in f.readlines()[1:]:
                    p = line.split()
                    if len(p) >= 4 and p[2] != "0x0" and p[3] != "00:00:00:00:00:00":
                        table[p[0]] = normalize_mac(p[3])
            return table
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=15).stdout
        for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\D+?([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})", out):
            mac = normalize_mac(m.group(2))
            if mac and mac not in ("ff:ff:ff:ff:ff:ff",) and not mac.startswith("01:00:5e"):
                table[m.group(1)] = mac
    except Exception:
        pass
    return table


def normalize_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    parts = re.split(r"[:\-.]", mac.strip())
    if len(parts) == 3:  # cisco style aabb.ccdd.eeff
        joined = "".join(parts)
        parts = [joined[i:i + 2] for i in range(0, 12, 2)]
    if len(parts) != 6:
        return None
    try:
        return ":".join(f"{int(p, 16):02x}" for p in parts)
    except ValueError:
        return None


def is_random_mac(mac: str | None) -> bool:
    """Locally administered bit set -> randomised/private MAC (phones, tablets, Windows Wi-Fi privacy)."""
    if not mac:
        return False
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except ValueError:
        return False


def this_host() -> dict:
    return {"hostname": socket.gethostname(), "os": f"{platform.system()} {platform.release()}", "admin": is_admin()}

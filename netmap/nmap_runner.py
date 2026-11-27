"""Thin wrapper around the nmap binary: discovery (ping/ARP sweep) and deep scan (services, versions, OS)."""
from __future__ import annotations

import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

from .sysinfo import IS_WINDOWS, normalize_mac

_OUI: dict[str, str] | None = None


def find_nmap(explicit: str | None = None) -> str | None:
    if explicit and Path(explicit).exists():
        return explicit
    found = shutil.which("nmap")
    if found:
        return found
    if IS_WINDOWS:
        for p in (r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"):
            if Path(p).exists():
                return p
    return None


def _oui_db(nmap_path: str | None) -> dict[str, str]:
    """Load nmap's MAC vendor database (nmap-mac-prefixes) once."""
    global _OUI
    if _OUI is not None:
        return _OUI
    _OUI = {}
    candidates = ["/usr/share/nmap/nmap-mac-prefixes", "/usr/local/share/nmap/nmap-mac-prefixes",
                  "/opt/homebrew/share/nmap/nmap-mac-prefixes"]
    if nmap_path:
        candidates.insert(0, str(Path(nmap_path).parent / "nmap-mac-prefixes"))
    for c in candidates:
        if os.path.exists(c):
            with open(c, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if line.startswith("#") or len(line) < 8:
                        continue
                    prefix, _, vendor = line.strip().partition(" ")
                    _OUI[prefix.upper()] = vendor
            break
    return _OUI


def vendor_for(mac: str | None, nmap_path: str | None) -> str | None:
    if not mac:
        return None
    db = _oui_db(nmap_path)
    hexmac = mac.replace(":", "").upper()
    for n in (9, 7, 6):  # nmap file has some 28/36-bit prefixes
        v = db.get(hexmac[:n])
        if v:
            return v
    return None


def _run(nmap: str, args: list[str], timeout: int) -> ET.Element:
    cmd = [nmap, *args, "-oX", "-"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          creationflags=0x08000000 if IS_WINDOWS else 0)  # CREATE_NO_WINDOW
    if not proc.stdout.strip():
        raise RuntimeError(f"nmap failed: {proc.stderr.strip()[:500]}")
    return ET.fromstring(proc.stdout)


def discover(nmap: str, targets: list[str], admin: bool, timeout: int = 600) -> list[dict]:
    """Host discovery. As admin on the local segment nmap uses ARP and returns MAC + vendor."""
    # On the local segment nmap always uses ARP (finds everything). Across a router it needs probes:
    # ICMP echo/timestamp + TCP ports that Windows, phones, NAS, IoT etc. tend to leave open.
    # 7680 = Windows Delivery Optimization (often open on Win10/11 even with ping blocked), 62078 = iPhone.
    args = ["-sn", "-T4", "-PS21,22,23,53,80,135,139,443,445,554,3389,5000,5357,7680,8006,8008,8080,8443,9100,49152,62078",
            "-PA80,443,3389"]
    if admin:
        args += ["-PE", "-PP", "-PU53,137,161,1900,5353"]
    root = _run(nmap, args + targets, timeout)
    hosts = []
    for h in root.findall("host"):
        if h.find("status") is not None and h.find("status").get("state") != "up":
            continue
        hosts.append(_parse_host_basic(h))
    return hosts


def _parse_host_basic(h: ET.Element) -> dict:
    d: dict = {"ip": None, "mac": None, "vendor": None, "hostnames": []}
    for a in h.findall("address"):
        if a.get("addrtype") == "ipv4":
            d["ip"] = a.get("addr")
        elif a.get("addrtype") == "mac":
            d["mac"] = normalize_mac(a.get("addr"))
            d["vendor"] = a.get("vendor")
    for hn in h.findall("hostnames/hostname"):
        name = hn.get("name")
        if name and name not in d["hostnames"]:
            d["hostnames"].append(name)
    return d


def deep_scan(nmap: str, ips: list[str], admin: bool, top_ports: int = 200,
              host_timeout: str = "120s", timeout: int = 1800) -> dict[str, dict]:
    """Service/version detection (+ OS fingerprint when admin). Returns ip -> details."""
    args = ["-Pn", "-T4", "-sV", "--version-light", "--top-ports", str(top_ports),
            "--host-timeout", host_timeout, "--script", "banner,http-title,ssl-cert,smb-os-discovery,nbstat"]
    if admin:
        args += ["-O", "--osscan-guess", "-sS"]
    else:
        args += ["-sT"]
    root = _run(nmap, args + ips, timeout)
    out: dict[str, dict] = {}
    for h in root.findall("host"):
        basic = _parse_host_basic(h)
        ip = basic["ip"]
        if not ip:
            continue
        info: dict = {"ports": [], "os": None, "os_accuracy": None, "os_family": None,
                      "uptime": None, "scripts": {}, "mac": basic["mac"], "vendor": basic["vendor"]}
        for p in h.findall("ports/port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = p.find("service")
            entry = {
                "port": int(p.get("portid")),
                "proto": p.get("protocol"),
                "service": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
                "extra": svc.get("extrainfo") if svc is not None else None,
                "cpe": [c.text for c in svc.findall("cpe")] if svc is not None else [],
            }
            for s in p.findall("script"):
                if s.get("id") in ("http-title", "banner"):
                    entry[s.get("id").replace("-", "_")] = (s.get("output") or "").strip()[:200]
                elif s.get("id") == "ssl-cert":
                    entry["ssl_subject"] = (s.get("output") or "").split("\n")[0][:200]
            info["ports"].append(entry)
        best = None
        for m in h.findall("os/osmatch"):
            if best is None or int(m.get("accuracy", 0)) > int(best.get("accuracy", 0)):
                best = m
        if best is not None:
            info["os"] = best.get("name")
            info["os_accuracy"] = int(best.get("accuracy", 0))
            oc = best.find("osclass")
            if oc is not None:
                info["os_family"] = oc.get("osfamily")
                info["os_type"] = oc.get("type")
        up = h.find("uptime")
        if up is not None:
            info["uptime"] = up.get("lastboot")
        for s in h.findall("hostscript/script"):
            info["scripts"][s.get("id")] = (s.get("output") or "").strip()[:1000]
        # smb-os-discovery gives exact Windows build / Samba version
        smb = info["scripts"].get("smb-os-discovery")
        if smb:
            for line in smb.splitlines():
                line = line.strip()
                if line.startswith("OS:"):
                    info["smb_os"] = line[3:].strip()
                elif line.startswith("Computer name:"):
                    info["netbios_name"] = line.split(":", 1)[1].strip()
        out[ip] = info
    return out


def route_chain(nmap: str, admin: bool, target: str = "1.1.1.1") -> list[str]:
    """Private-address routers between us and the internet, nearest first (e.g. pfSense -> ISP router)."""
    import ipaddress
    if not admin:
        return []
    try:
        root = _run(nmap, ["-sn", "-Pn", "-n", "--traceroute", target], 90)
    except Exception:
        return []
    chain = []
    for hop in root.findall("host/trace/hop"):
        ip = hop.get("ipaddr")
        if not ip:
            continue
        a = ipaddress.IPv4Address(ip)
        if not a.is_private or a in ipaddress.IPv4Network("100.64.0.0/10"):
            break
        if ip not in chain:
            chain.append(ip)
    return chain

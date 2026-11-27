"""Passive-ish name/model discovery: mDNS (Bonjour/Google Cast/HomeKit...), SSDP/UPnP, NetBIOS."""
from __future__ import annotations

import random
import re
import socket
import struct
import time
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

# ----------------------------------------------------------------------------- mDNS

INTERESTING_TXT = ("md", "fn", "model", "am", "ty", "vendor", "manufacturer", "product", "rpMd",
                   "deviceid", "mdl", "osxvers", "srcvers", "vers", "version", "fv", "sw", "hw")


def mdns_scan(duration: float = 6.0) -> dict[str, dict]:
    """Returns ip -> {"names": [...], "services": [...], "txt": {...}}. Needs the `zeroconf` package."""
    try:
        from zeroconf import ServiceBrowser, Zeroconf, ZeroconfServiceTypes, IPVersion
    except ImportError:
        return {}
    result: dict[str, dict] = {}
    zc = Zeroconf(ip_version=IPVersion.V4Only)
    try:
        types = set(ZeroconfServiceTypes.find(zc=zc, timeout=min(3.0, duration / 2)))
        types |= {"_googlecast._tcp.local.", "_http._tcp.local.", "_workstation._tcp.local.", "_smb._tcp.local.",
                  "_ssh._tcp.local.", "_hap._tcp.local.", "_airplay._tcp.local.", "_ipp._tcp.local.",
                  "_printer._tcp.local.", "_device-info._tcp.local.", "_spotify-connect._tcp.local.",
                  "_miio._udp.local.", "_aqara._tcp.local.", "_hue._tcp.local.", "_matter._tcp.local.",
                  "_matterc._udp.local.", "_meshcop._udp.local.", "_androidtvremote2._tcp.local."}
        found: list[tuple[str, str]] = []

        class L:
            def add_service(self, zc_, type_, name):
                found.append((type_, name))

            def update_service(self, *a):
                pass

            def remove_service(self, *a):
                pass

        browsers = [ServiceBrowser(zc, t, L()) for t in types]
        time.sleep(max(2.0, duration - 3))
        for b in browsers:
            b.cancel()
        for type_, name in set(found):
            try:
                info = zc.get_service_info(type_, name, timeout=1200)
            except Exception:
                info = None
            if not info:
                continue
            ips = info.parsed_addresses(IPVersion.V4Only) if hasattr(info, "parsed_addresses") else []
            txt = {}
            for k, v in (info.properties or {}).items():
                try:
                    key = k.decode(errors="ignore")
                    if key in INTERESTING_TXT and v:
                        txt[key] = v.decode(errors="ignore")[:120]
                except Exception:
                    pass
            short_type = type_.replace(".local.", "").strip(".")
            inst = name.replace("." + type_, "")
            for ip in ips:
                r = result.setdefault(ip, {"names": [], "services": [], "txt": {}})
                if short_type not in r["services"]:
                    r["services"].append(short_type)
                for n in (inst, (info.server or "").rstrip(".")):
                    n = _clean_mdns_name(n)
                    if n and n not in r["names"]:
                        r["names"].append(n)
                r["txt"].update(txt)
    finally:
        zc.close()
    return result


def _clean_mdns_name(n: str) -> str:
    n = n.strip()
    n = re.sub(r"\._[a-z0-9-]+\._(tcp|udp)\.local\.?$", "", n)
    n = re.sub(r"\.local$", "", n)
    # Google Cast instance names look like "Google-Nest-Mini-1a2b3c..." - keep them, they are informative
    return n


# ----------------------------------------------------------------------------- SSDP / UPnP

def ssdp_scan(duration: float = 4.0) -> dict[str, dict]:
    """ip -> {"server": ..., "friendly_name", "manufacturer", "model", "model_number", "location"}"""
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
           "MX: 2\r\nST: ssdp:all\r\n\r\n").encode()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    sock.settimeout(0.5)
    raw: dict[str, dict] = {}
    try:
        for _ in range(2):
            sock.sendto(msg, ("239.255.255.250", 1900))
        end = time.time() + duration
        while time.time() < end:
            try:
                data, (ip, _) = sock.recvfrom(65507)
            except socket.timeout:
                continue
            headers = {}
            for line in data.decode(errors="ignore").split("\r\n")[1:]:
                k, _, v = line.partition(":")
                if k:
                    headers[k.strip().lower()] = v.strip()
            r = raw.setdefault(ip, {"server": None, "locations": set()})
            r["server"] = r["server"] or headers.get("server")
            if headers.get("location"):
                r["locations"].add(headers["location"])
    except OSError:
        pass
    finally:
        sock.close()

    def fetch(ip_r):
        ip, r = ip_r
        out = {"server": r["server"]}
        for loc in sorted(r["locations"])[:3]:
            try:
                with urllib.request.urlopen(loc, timeout=2.5) as resp:
                    tree = ET.fromstring(resp.read(200_000))
                dev = None
                for el in tree.iter():
                    if el.tag.endswith("device"):
                        dev = el
                        break
                if dev is None:
                    continue

                def g(tag):
                    for el in dev:
                        if el.tag.endswith(tag) and el.text:
                            return el.text.strip()
                    return None
                out.update({k: v for k, v in {
                    "friendly_name": g("friendlyName"), "manufacturer": g("manufacturer"),
                    "model": g("modelName"), "model_number": g("modelNumber"),
                    "model_description": g("modelDescription"), "device_type": g("deviceType"), "location": loc}.items() if v})
                break
            except Exception:
                continue
        return ip, out

    with ThreadPoolExecutor(16) as ex:
        return dict(ex.map(fetch, raw.items()))


# ----------------------------------------------------------------------------- NetBIOS (Windows / Samba names)

def _nbstat_packet(tid: int) -> bytes:
    name = b"*" + b"\x00" * 15
    enc = b"".join(bytes([0x41 + (c >> 4), 0x41 + (c & 0x0F)]) for c in name)
    return struct.pack(">HHHHHH", tid, 0, 1, 0, 0, 0) + b"\x20" + enc + b"\x00" + struct.pack(">HH", 0x21, 1)


def netbios_scan(ips: list[str], duration: float = 2.5) -> dict[str, dict]:
    """ip -> {"name": COMPUTER, "workgroup": WG}"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.3)
    out: dict[str, dict] = {}
    try:
        for ip in ips:
            try:
                sock.sendto(_nbstat_packet(random.randint(1, 65535)), (ip, 137))
            except OSError:
                pass
        end = time.time() + duration
        while time.time() < end:
            try:
                data, (ip, _) = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                continue
            try:
                count = data[56]
                names = []
                for i in range(count):
                    off = 57 + i * 18
                    nm = data[off:off + 15].decode(errors="ignore").strip()
                    suffix = data[off + 15]
                    flags = struct.unpack(">H", data[off + 16:off + 18])[0]
                    names.append((nm, suffix, bool(flags & 0x8000)))
                comp = next((n for n, s, g in names if s == 0x00 and not g), None)
                wg = next((n for n, s, g in names if s == 0x00 and g), None)
                if comp:
                    out[ip] = {"name": comp, "workgroup": wg}
            except Exception:
                continue
    finally:
        sock.close()
    return out


# ----------------------------------------------------------------------------- reverse DNS

def reverse_dns(ips: list[str]) -> dict[str, str]:
    def lookup(ip):
        try:
            return ip, socket.gethostbyaddr(ip)[0]
        except Exception:
            return ip, None
    with ThreadPoolExecutor(32) as ex:
        return {ip: n for ip, n in ex.map(lookup, ips) if n}

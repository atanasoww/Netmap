"""Heuristics: what kind of device is it and how is it probably connected (LAN / Wi-Fi / virtual)."""
from __future__ import annotations

import re

from .sysinfo import is_random_mac

VM_PREFIXES = {
    "bc:24:11": "Proxmox VM", "52:54:00": "QEMU/KVM VM", "00:50:56": "VMware VM", "00:0c:29": "VMware VM",
    "00:05:69": "VMware VM", "00:15:5d": "Hyper-V VM", "08:00:27": "VirtualBox VM", "02:42": "Docker container",
    "00:16:3e": "Xen VM",
}

IOT_VENDORS = r"espressif|tuya|xiaomi|lumi|aqara|shelly|sonoff|itead|eldom|broadlink|yeelight|wiz|signify|philips lighting|" \
              r"ring|wyze|ezviz|hikvision|dahua|imou|tp-link.*tapo|meross|nanoleaf|ecovacs|roborock|dreame|chuango|" \
              r"bouffalo|beken|realtek.*iot|silicon labs|texas instruments|murata|azurewave|amazon technologies|ikea"
PHONE_VENDORS = r"samsung|huawei|honor|oneplus|oppo|vivo|realme|motorola|nokia|htc|zte corporation|xiaomi communications|" \
                r"google|apple|sony mobile|fairphone|nothing"
NET_VENDORS = r"ubiquiti|mikrotik|routerboard|tp-link|netgear|cisco|aruba|ruckus|zyxel|d-link|asus|linksys|tenda|" \
              r"zte|huawei technologies|avm|draytek|fortinet|juniper|cudy|mercusys|totolink|grandstream|engenius|netgate"

ICON = {
    "internet": "🌐", "router": "📡", "switch": "🔀", "ap": "📶", "firewall": "🛡️", "hypervisor": "🖥️",
    "server": "🗄️", "vm": "📦", "nas": "💾", "pc": "🖥️", "laptop": "💻", "phone": "📱", "tablet": "📱",
    "tv": "📺", "speaker": "🔊", "camera": "📷", "printer": "🖨️", "iot": "💡", "console": "🎮", "unknown": "❔",
}


def classify(d: dict, gateway: str | None, pve_node_ips: set[str]) -> tuple[str, str]:
    """Returns (device_type, link_type_guess)."""
    mac = (d.get("mac") or "").lower()
    vendor = (d.get("vendor") or "").lower()
    names = " ".join(d.get("names") or []).lower()
    mdns = d.get("mdns") or {}
    services = " ".join(mdns.get("services") or [])
    txt = " ".join((mdns.get("txt") or {}).values()).lower()
    ssdp = d.get("ssdp") or {}
    ssdp_s = " ".join(str(v) for v in ssdp.values()).lower()
    ports = {p["port"] for p in d.get("ports") or []}
    products = " ".join(f"{p.get('product') or ''} {p.get('http_title') or ''}" for p in d.get("ports") or []).lower()
    os_ = f"{d.get('os') or ''} {d.get('smb_os') or ''}".lower()
    blob = " ".join([vendor, names, services, txt, ssdp_s, products, os_])

    def t():
        if re.search(r"pfsense|opnsense|fortigate|sophos", blob):
            return "firewall"
        if d.get("ip") and d.get("ip") == gateway:
            return "router"
        if d.get("ip") in pve_node_ips or 8006 in ports or "proxmox" in products:
            return "hypervisor"
        if re.search(r"pfsense|opnsense|fortigate|sophos", blob):
            return "firewall"
        if d.get("pve_guest") or any(mac.startswith(p) for p in VM_PREFIXES):
            return "vm"
        if re.search(r"synology|qnap|truenas|asustor|terramaster|diskstation", blob):
            return "nas"
        if re.search(r"camera|ipc|cam\b|chuangmi|isa\.camera|xiaomi.*c[0-9]{3}", blob) or 554 in ports:
            return "camera"
        if "_googlecast" in services:
            if re.search(r"tv|chromecast|shield|hub|display", txt + names):
                return "tv"
            return "speaker"
        if re.search(r"\btv\b|\[tv\]|bravia|webos|tizen|android ?tv|roku|fire ?tv|smarttv|_androidtvremote|qled|oled|"
                     r"samsung.*\b(q\d{2}[a-z]{0,3}|qn\d{2}|qe\d{2}|ue\d{2}|un\d{2}|[abcdt]u\d{4}|ls\d{2})\b|"
                     r"(lg|sony|philips|tcl|hisense|panasonic|sharp|xiaomi).*mediarenderer", blob):
            return "tv"
        if re.search(r"playstation|xbox|nintendo", blob):
            return "console"
        if "_ipp" in services or "_printer" in services or 631 in ports or (9100 in ports and 22 not in ports) or \
                re.search(r"printer|laserjet|officejet|epson|brother|canon", blob):
            return "printer"
        if re.search(r"sonos|_spotify-connect|_raop|homepod|echo|alexa", blob):
            return "speaker"
        if re.search(r"iphone|android|galaxy|pixel|redmi|phone", names):
            return "phone"
        if re.search(r"ipad|tablet|tab[ -]", names):
            return "tablet"
        if re.search(r"macbook|laptop-|thinkpad|elitebook|latitude|notebook|laptop", names):
            return "laptop"
        if re.search(r"lwip|freertos|contiki|esp-?idf|zephyr", os_) or d.get("os_type") == "specialized":
            return "iot"
        if re.search(IOT_VENDORS, vendor) or "_hap" in services or "_miio" in services or "_matter" in services:
            return "iot"
        if re.search(NET_VENDORS, vendor) and (80 in ports or 443 in ports or not ports):
            if "ubiquiti" in vendor or re.search(r"access point|\bap\b|unifi|eap", blob):
                return "ap"
            if re.search(r"switch|sg[0-9]|gs[0-9]|tl-sg|crs", blob):
                return "switch"
            return "ap" if not ports else "switch"
        if re.search(r"windows", os_) or 3389 in ports or (445 in ports and "samba" not in products):
            return "laptop" if "laptop" in names else "pc"
        if re.search(r"desktop-|workstation|imac|mac mini", names):
            return "pc"
        if re.search(r"liteon|lite-on|azurewave|hon hai|foxconn|wistron|quanta|compal|chicony", vendor) and not ports:
            return "laptop"  # typical laptop Wi-Fi/LAN module makers
        if ssdp and "mediarenderer" in ssdp_s:
            return "tv" if re.search(r"samsung|lg|sony|philips|tcl|hisense|panasonic|sharp|vestel", ssdp_s + vendor) else "speaker"
        if d.get("is_self"):
            return "laptop" if re.search(r"laptop|book|notebook", names) else "pc"
        if is_random_mac(mac):
            return "phone"
        if re.search(PHONE_VENDORS, vendor) and not ports and not ssdp:
            return "phone"
        if 22 in ports or re.search(r"linux|debian|ubuntu|nginx|apache|docker", blob):
            return "server"
        return "unknown"

    dtype = t()
    if dtype == "vm":
        link = "virtual"
    elif dtype in ("phone", "tablet", "speaker", "iot", "camera", "laptop") or \
            (is_random_mac(mac) and dtype in ("unknown", "pc", "tv", "console")):
        link = "wifi"
    elif dtype in ("unknown",):
        link = "unknown"
    else:
        link = "lan"
    return dtype, link

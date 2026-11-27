"""Scan orchestration: discovery -> enrichment -> (optional) deep scan -> classification."""
from __future__ import annotations

import ipaddress
import re
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from . import enrich, nmap_runner, proxmox, switches, sysinfo
from .classify import VM_PREFIXES, classify

Progress = Callable[[str, float], None]


def resolve_targets(cfg: dict) -> tuple[list[str], list[dict]]:
    ifaces = sysinfo.local_interfaces()
    targets = list(cfg.get("subnets") or [])
    if not targets:
        for i in ifaces:
            net = ipaddress.IPv4Network(i["network"])
            if net.prefixlen < 22:  # don't sweep a /16 by accident
                net = ipaddress.IPv4Network(f"{i['ip']}/24", strict=False)
            if str(net) not in targets:
                targets.append(str(net))
    return targets, ifaces


def run_scan(cfg: dict, deep: bool = False, only_ips: list[str] | None = None,
             progress: Progress = lambda msg, pct: None) -> dict:
    t0 = time.time()
    admin = sysinfo.is_admin()
    nmap = nmap_runner.find_nmap(cfg.get("nmap_path"))
    if not nmap:
        raise RuntimeError("nmap не е намерен. Инсталирай го (Windows: nmap.org + Npcap, Linux: apt install nmap).")
    targets, ifaces = resolve_targets(cfg)
    if only_ips:
        targets = only_ips
    gateway = sysinfo.default_gateway()
    progress(f"Цели: {', '.join(targets)} | gateway: {gateway} | admin: {admin}", 2)

    # 1. discovery -----------------------------------------------------------------
    progress("Откриване на устройства (nmap ping/ARP sweep)…", 5)
    hosts = {h["ip"]: h for h in nmap_runner.discover(nmap, targets, admin) if h["ip"]}
    arp = sysinfo.arp_table()  # populated by the sweep, fills MACs when we are not admin
    for ip, mac in arp.items():
        if only_ips and ip not in only_ips:
            continue
        if any(ipaddress.IPv4Address(ip) in ipaddress.IPv4Network(t, strict=False) for t in targets if "/" in t or t.count(".") == 3):
            h = hosts.setdefault(ip, {"ip": ip, "mac": None, "vendor": None, "hostnames": []})
            h["mac"] = h["mac"] or mac
    for i in ifaces:  # nmap never reports our own MAC
        if i["ip"] in hosts or not only_ips:
            h = hosts.setdefault(i["ip"], {"ip": i["ip"], "mac": None, "vendor": None, "hostnames": []})
            h["mac"] = h["mac"] or i["mac"]
            h["is_self"] = True
            h["hostnames"] = list(dict.fromkeys(h["hostnames"] + [sysinfo.this_host()["hostname"]]))
            h["self_os"] = sysinfo.this_host()["os"]
    for h in hosts.values():
        if h["mac"] and not h.get("vendor"):
            h["vendor"] = nmap_runner.vendor_for(h["mac"], nmap)
        if h["mac"] and not h.get("vendor"):
            for p, label in VM_PREFIXES.items():
                if h["mac"].startswith(p):
                    h["vendor"] = label
            if not h.get("vendor") and sysinfo.is_random_mac(h["mac"]):
                h["vendor"] = "Random/private MAC"
    if not gateway:  # guess: .1 or .254 of our own subnet
        for i in ifaces:
            base = i["ip"].rsplit(".", 1)[0]
            gateway = next((f"{base}.{x}" for x in (1, 254) if f"{base}.{x}" in hosts), None)
            if gateway:
                progress(f"Gateway не е открит от ОС — приемам {gateway}", 24)
                break
    if gateway and gateway not in hosts and any(
            ipaddress.IPv4Address(gateway) in ipaddress.IPv4Network(t, strict=False) for t in targets if "/" in t):
        hosts[gateway] = {"ip": gateway, "mac": sysinfo.arp_table().get(gateway), "vendor": None, "hostnames": []}
        if hosts[gateway]["mac"]:
            hosts[gateway]["vendor"] = nmap_runner.vendor_for(hosts[gateway]["mac"], nmap)
    # routers on the way to the internet (pfSense -> ISP router ...) - they glue the subnets together
    chain = nmap_runner.route_chain(nmap, admin)
    if not chain and gateway:
        chain = [gateway]
    if chain:
        progress("Път към интернет: " + " → ".join(chain), 24)
    for ip in chain:
        if ip not in hosts:
            mac = arp.get(ip) or sysinfo.arp_table().get(ip)
            hosts[ip] = {"ip": ip, "mac": mac, "vendor": nmap_runner.vendor_for(mac, nmap) if mac else None, "hostnames": []}
    progress(f"Намерени {len(hosts)} активни устройства", 25)

    # 2. enrichment in parallel ----------------------------------------------------
    progress("Имена и модели: mDNS, SSDP/UPnP, NetBIOS…", 30)
    ips = list(hosts)
    with ThreadPoolExecutor(4) as ex:
        f_mdns = ex.submit(enrich.mdns_scan, cfg.get("mdns_seconds", 6))
        f_ssdp = ex.submit(enrich.ssdp_scan, 4)
        f_nb = ex.submit(enrich.netbios_scan, ips)
        f_pve = ex.submit(_safe_pve, cfg.get("proxmox") or {})
        f_sw = ex.submit(poll_switches, [] if only_ips else (cfg.get("switches") or []), progress)
        mdns, ssdp, nb = _res(f_mdns), _res(f_ssdp), _res(f_nb)
        pve_nodes, pve_guests = f_pve.result()
        sw_polls, sw_errors = f_sw.result()
    for ip, h in hosts.items():
        names = list(h.get("hostnames") or [])
        if ip in mdns:
            h["mdns"] = mdns[ip]
            names += mdns[ip]["names"]
        if ip in ssdp:
            h["ssdp"] = ssdp[ip]
            if ssdp[ip].get("friendly_name"):
                names.append(ssdp[ip]["friendly_name"])
        if ip in nb:
            h["netbios"] = nb[ip]
            names.append(nb[ip]["name"])
        h["names"] = list(dict.fromkeys(n for n in names if n))
    progress(f"mDNS: {len(mdns)}, SSDP: {len(ssdp)}, NetBIOS: {len(nb)}, Proxmox гости: {len(pve_guests)}", 45)

    # 3. Proxmox mapping -----------------------------------------------------------
    pve_node_ips = {n["ip"] for n in pve_nodes if n.get("ip")}
    mac_to_guest = {m: g for g in pve_guests for m in g["macs"]}
    ip_to_guest = {ip: g for g in pve_guests for ip in g.get("ips", [])}
    name_to_guest = {g["name"].lower(): g for g in pve_guests if g.get("name")}
    for h in hosts.values():
        g = mac_to_guest.get(h.get("mac") or "") or ip_to_guest.get(h["ip"]) or next(
            (name_to_guest[n.split(".")[0].lower()] for n in h.get("names") or [] if n.split(".")[0].lower() in name_to_guest), None)
        if g:
            h["pve_guest"] = {k: g[k] for k in ("vmid", "name", "node", "type", "ostype")}
            h["names"] = list(dict.fromkeys(h["names"] + [g["name"]]))
        for n in pve_nodes:
            if n.get("ip") == h["ip"]:
                h["pve_node"] = n
                h["names"] = list(dict.fromkeys(h["names"] + [n["name"]]))

    # 4. deep scan -----------------------------------------------------------------
    if deep and ips:
        batch = int(cfg.get("deep_batch", 8))
        done = 0
        for i in range(0, len(ips), batch):
            chunk = ips[i:i + batch]
            progress(f"Дълбоко сканиране (портове, версии, ОС): {done}/{len(ips)}…", 50 + 45 * done / len(ips))
            try:
                res = nmap_runner.deep_scan(nmap, chunk, admin, top_ports=int(cfg.get("top_ports", 200)))
            except Exception as e:  # keep going with the rest
                progress(f"⚠ грешка при {chunk}: {e}", 50 + 45 * done / len(ips))
                res = {}
            for ip, info in res.items():
                h = hosts.get(ip)
                if not h:
                    continue
                mac, vendor = info.pop("mac"), info.pop("vendor")
                h["mac"] = h.get("mac") or mac
                h["vendor"] = h.get("vendor") or vendor
                h.update(info)
                h["deep_scanned"] = time.strftime("%Y-%m-%dT%H:%M:%S")
                if info.get("netbios_name"):
                    h["names"] = list(dict.fromkeys(h["names"] + [info["netbios_name"]]))
            done += len(chunk)

    # 4b. the same router seen on two subnets (pfSense LAN + WAN): identical TLS certificate CN -> one device
    def cert_cn(h):
        for p in h.get("ports") or []:
            m = re.search(r"commonName=([^/\s]+)", p.get("ssl_subject") or "")
            if m:
                return m.group(1)
        return None
    for hop in chain:
        cn = cert_cn(hosts.get(hop, {}))
        if not cn:
            continue
        for ip, h in list(hosts.items()):
            if ip != hop and ip not in chain and cert_cn(h) == cn:
                hosts[hop].setdefault("other_ips", []).append(ip)
                del hosts[ip]
                progress(f"{ip} е същото устройство като {hop} (общ сертификат {cn})", 96)

    # 5. classify --------------------------------------------------------------------
    for h in hosts.values():
        h["type"], h["link"] = classify(h, gateway, pve_node_ips)
        if h.get("pve_guest"):
            node_name = h["pve_guest"]["node"]
            node_ip = next((n["ip"] for n in pve_nodes if n["name"] == node_name), None)
            h["uplink_ip"] = node_ip  # VM hangs off its Proxmox node
        if h.get("is_self") and h["type"] == "unknown":
            h["type"] = "pc"
        if h["ip"] in chain and h["type"] not in ("firewall", "router"):
            h["type"] = "router"

    # 6. managed switches: port / VLAN of every device, silent devices only the switch has seen
    sw_meta = {}
    if sw_polls:
        from .store import node_id_for
        self_macs = {i["mac"] for i in ifaces if i.get("mac")}
        before = len(hosts)
        sw_meta = switches.attach(sw_polls, hosts, set(chain) | ({gateway} if gateway else set()), self_macs,
                                  node_id_for, lambda h: classify(h, gateway, pve_node_ips),
                                  lambda m: nmap_runner.vendor_for(m, nmap) if m else None)
        progress(f"Суичове: {len(sw_polls)}, нови устройства само от суича: {len(hosts) - before}", 98)
    for pl in sw_polls:
        pl["protected"] = (sw_meta.get(pl["host"]) or {}).get("protected", {})

    progress(f"Готово за {time.time() - t0:.0f} s", 100)
    return {"gateway": gateway, "targets": targets, "route_chain": chain,
            "switches": sw_polls, "switch_errors": sw_errors,
            "local_networks": [i["network"] for i in ifaces], "admin": admin, "hosts": list(hosts.values()),
            "pve_nodes": pve_nodes, "duration": round(time.time() - t0, 1), "deep": deep,
            "partial": bool(only_ips)}


def _res(fut):
    try:
        return fut.result() or {}
    except Exception:
        return {}


def _safe_pve(cfg):
    try:
        return proxmox.guests(cfg)
    except Exception:
        return [], []


def poll_switches(sws: list[dict], progress) -> tuple[list[dict], dict]:
    polls, errors = [], {}
    if sws and not switches.tools_available():
        progress("⚠ Липсват SNMP инструментите (net-snmp) — суичовете се пропускат", 30)
        return [], {s.get("host"): "net-snmp липсва" for s in sws}
    for sw in sws:
        if not sw.get("host"):
            continue
        try:
            pl = switches.poll(sw)
            polls.append(pl)
            progress(f"Суич {pl['name']} ({sw['host']}): {len(pl['ports'])} порта, "
                     f"{sum(len(p['macs']) for p in pl['ports'].values())} MAC-а", 40)
        except Exception as e:
            errors[sw["host"]] = str(e)
            progress(f"⚠ Суич {sw['host']}: {e}", 40)
    return polls, errors

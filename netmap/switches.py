"""Managed switches over SNMP (standard MIBs only, so it works across vendors: D-Link, TP-Link, Netgear, Cisco, ...).

Read:  BRIDGE-MIB / Q-BRIDGE-MIB (MAC -> port + VLAN, VLAN membership, PVID), IF-MIB (names, status, speed),
       LLDP-MIB (neighbours), POWER-ETHERNET-MIB (PoE).
Write: port on/off (ifAdminStatus), port description (ifAlias), PoE on/off, access VLAN (PVID + static VLAN table).

Uses the net-snmp command line tools (snmpbulkwalk / snmpget / snmpset), installed in the Docker image.
"""
from __future__ import annotations

import shutil
import subprocess
import time

from .sysinfo import IS_WINDOWS

# ---- OIDs --------------------------------------------------------------------------------------------
SYS_DESCR, SYS_NAME = "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0"
BRIDGE_ADDR = "1.3.6.1.2.1.17.1.1.0"
BASEPORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"
IF_DESCR, IF_TYPE, IF_ADMIN, IF_OPER = "1.3.6.1.2.1.2.2.1.2", "1.3.6.1.2.1.2.2.1.3", "1.3.6.1.2.1.2.2.1.7", "1.3.6.1.2.1.2.2.1.8"
IF_NAME, IF_HSPEED, IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.1", "1.3.6.1.2.1.31.1.1.1.15", "1.3.6.1.2.1.31.1.1.1.18"
D1D_FDB_PORT, D1D_FDB_STATUS = "1.3.6.1.2.1.17.4.3.1.2", "1.3.6.1.2.1.17.4.3.1.3"
D1Q_FDB_PORT, D1Q_FDB_STATUS = "1.3.6.1.2.1.17.7.1.2.2.1.2", "1.3.6.1.2.1.17.7.1.2.2.1.3"
D1Q_VLAN_FDBID = "1.3.6.1.2.1.17.7.1.4.2.1.3"
VLAN_NAME, VLAN_EGRESS, VLAN_UNTAGGED = "1.3.6.1.2.1.17.7.1.4.3.1.1", "1.3.6.1.2.1.17.7.1.4.3.1.2", "1.3.6.1.2.1.17.7.1.4.3.1.4"
PVID = "1.3.6.1.2.1.17.7.1.4.5.1.1"
LLDP_REM = "1.0.8802.1.1.2.1.4.1.1"          # .<col>.<timeMark>.<localPort>.<index>
LLDP_MANADDR = "1.0.8802.1.1.2.1.4.2.1.3"     # .<tm>.<lport>.<idx>.<subtype>.<len>.<addr...>
POE_ADMIN, POE_DETECT = "1.3.6.1.2.1.105.1.1.1.3", "1.3.6.1.2.1.105.1.1.1.6"   # .<group>.<port>


class SnmpError(RuntimeError):
    pass


def tools_available() -> bool:
    return bool(shutil.which("snmpbulkwalk") and shutil.which("snmpset"))


def _target(sw: dict) -> str:
    host = sw["host"].strip()
    return f"udp:{host}" if ":" in host else f"udp:{host}:161"


def _auth(sw: dict, write: bool = False) -> list[str]:
    if str(sw.get("version", "2c")) == "3":
        args = ["-v3", "-u", sw.get("user", "")]
        if sw.get("auth_pass") and sw.get("priv_pass"):
            args += ["-l", "authPriv", "-a", sw.get("auth_proto", "SHA"), "-A", sw["auth_pass"],
                     "-x", sw.get("priv_proto", "AES"), "-X", sw["priv_pass"]]
        elif sw.get("auth_pass"):
            args += ["-l", "authNoPriv", "-a", sw.get("auth_proto", "SHA"), "-A", sw["auth_pass"]]
        else:
            args += ["-l", "noAuthNoPriv"]
        return args
    community = (sw.get("write_community") or sw.get("community")) if write else sw.get("community")
    return ["-v2c", "-c", community or "public"]


def _run(cmd: list[str], timeout: int = 60) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           creationflags=0x08000000 if IS_WINDOWS else 0)
    except FileNotFoundError:
        raise SnmpError("Липсват SNMP инструментите (net-snmp). В Docker образа са включени; на Linux: apt install snmp")
    except subprocess.TimeoutExpired:
        raise SnmpError("SNMP timeout")
    err = (p.stderr or "").strip()
    if p.returncode != 0 and not p.stdout.strip():
        if "Timeout" in err:
            raise SnmpError("Суичът не отговаря (грешен IP/community, SNMP изключен или защитна стена)")
        raise SnmpError(err[:300] or "SNMP грешка")
    if "Timeout" in err and not p.stdout.strip():
        raise SnmpError("Суичът не отговаря")
    return p.stdout


def _parse(out: str) -> list[tuple[str, object]]:
    """Parse `-On -Oq -Ox -Oe -Ot` output. Octet strings come back as bytes (hex), numbers as int."""
    rows: list[tuple[str, object]] = []
    cur_oid, buf = None, None
    for line in out.splitlines():
        if buf is not None:  # continuation of a multi-line hex string
            buf += " " + line.strip()
            if line.rstrip().endswith('"'):
                rows.append((cur_oid, _hex(buf)))
                buf = None
            continue
        if not line.startswith("."):
            continue
        oid, _, val = line[1:].partition(" ")
        val = val.strip()
        if val.startswith('"'):
            if val.endswith('"') and len(val) > 1:
                rows.append((oid, _hex(val)))
            else:
                cur_oid, buf = oid, val
            continue
        if not val or val.startswith(("No Such", "No more", "End of")):
            continue
        try:
            rows.append((oid, int(val)))
        except ValueError:
            rows.append((oid, val))
    return rows


def _hex(v: str) -> bytes:
    v = v.strip().strip('"').strip()
    try:
        return bytes.fromhex(v.replace(" ", ""))
    except ValueError:
        return v.encode()


def _txt(v) -> str:
    if isinstance(v, bytes):
        return v.decode("utf-8", errors="replace").strip("\x00").strip()
    return "" if v is None else str(v)


def walk(sw: dict, base: str) -> dict[str, object]:
    """suffix-after-base -> value"""
    out = _run(["snmpbulkwalk", *_auth(sw), "-m", "", "-On", "-Oq", "-Ox", "-Oe", "-Ot", "-t", "3", "-r", "1",
                "-Cr25", _target(sw), base])
    res = {}
    for oid, val in _parse(out):
        if oid.startswith(base + "."):
            res[oid[len(base) + 1:]] = val
    return res


def get(sw: dict, *oids: str) -> dict[str, object]:
    out = _run(["snmpget", *_auth(sw), "-m", "", "-On", "-Oq", "-Ox", "-Oe", "-Ot", "-t", "3", "-r", "1",
                _target(sw), *oids], timeout=20)
    return dict(_parse(out))


def snmp_set(sw: dict, *items: tuple[str, str, str]):
    """items: (oid, type, value) with net-snmp type letters: i=int, s=string, x=hex, u=unsigned"""
    args = []
    for oid, typ, val in items:
        args += [oid, typ, str(val)]
    out = _run(["snmpset", *_auth(sw, write=True), "-m", "", "-On", "-Oq", "-t", "4", "-r", "1", _target(sw), *args],
               timeout=30)
    if "Error" in out or "notWritable" in out or "noAccess" in out:
        raise SnmpError(out.strip()[:300])


def mac_from_oid(suffix: str) -> str:
    parts = suffix.split(".")[-6:]
    return ":".join(f"{int(x):02x}" for x in parts)


def ports_from_list(b: bytes) -> set[int]:
    """Q-BRIDGE PortList: bit 0x80 of the first octet = port 1."""
    res = set()
    for i, byte in enumerate(b or b""):
        for bit in range(8):
            if byte & (0x80 >> bit):
                res.add(i * 8 + bit + 1)
    return res


def list_from_ports(ports: set[int], length: int) -> str:
    b = bytearray(length)
    for p in ports:
        if 1 <= p <= length * 8:
            b[(p - 1) // 8] |= 0x80 >> ((p - 1) % 8)
    return b.hex()


def _safe(fn, *a):
    try:
        return fn(*a)
    except SnmpError:
        return {}


# ---- read ---------------------------------------------------------------------------------------------
def poll(sw: dict) -> dict:
    """Everything we know about a switch. Raises SnmpError if the switch does not answer at all."""
    sysinfo = get(sw, SYS_NAME, SYS_DESCR, BRIDGE_ADDR)
    name = _txt(sysinfo.get(SYS_NAME)) or sw.get("name") or sw["host"]
    bmac = sysinfo.get(BRIDGE_ADDR)
    bridge_mac = ":".join(f"{x:02x}" for x in bmac) if isinstance(bmac, bytes) and len(bmac) == 6 else None

    bp_if = {int(k): int(v) for k, v in _safe(walk, sw, BASEPORT_IFINDEX).items() if isinstance(v, int)}
    ifname, ifalias = _safe(walk, sw, IF_NAME), _safe(walk, sw, IF_ALIAS)
    ifdescr, oper, admin = _safe(walk, sw, IF_DESCR), _safe(walk, sw, IF_OPER), _safe(walk, sw, IF_ADMIN)
    speed, iftype = _safe(walk, sw, IF_HSPEED), _safe(walk, sw, IF_TYPE)
    if not bp_if:  # no BRIDGE-MIB port map -> assume bridge port == ifIndex for ethernet interfaces
        bp_if = {int(k): int(k) for k, v in iftype.items() if v in (6, 117) and k.isdigit()}

    # VLANs
    vnames = {int(k): _txt(v) for k, v in _safe(walk, sw, VLAN_NAME).items() if k.isdigit()}
    egress = {int(k): ports_from_list(v) for k, v in _safe(walk, sw, VLAN_EGRESS).items() if k.isdigit() and isinstance(v, bytes)}
    untag = {int(k): ports_from_list(v) for k, v in _safe(walk, sw, VLAN_UNTAGGED).items() if k.isdigit() and isinstance(v, bytes)}
    pvid = {int(k): int(v) for k, v in _safe(walk, sw, PVID).items() if isinstance(v, int)}
    portlist_len = max((len(v) for v in _safe(walk, sw, VLAN_EGRESS).values() if isinstance(v, bytes)), default=0)

    # MAC table: Q-BRIDGE (with VLAN) first, plain BRIDGE as fallback
    fdb_vlan = {}
    for k, v in _safe(walk, sw, D1Q_VLAN_FDBID).items():  # <timeMark>.<vid> = fdbId
        parts = k.split(".")
        if isinstance(v, int) and parts:
            fdb_vlan[v] = int(parts[-1])
    macs: list[tuple[str, int, int | None]] = []
    qport, qstat = _safe(walk, sw, D1Q_FDB_PORT), _safe(walk, sw, D1Q_FDB_STATUS)
    for k, port in qport.items():
        if not isinstance(port, int) or port == 0 or qstat.get(k, 3) not in (3, 5):  # learned / mgmt-static
            continue
        fdb_id = int(k.split(".")[0])
        macs.append((mac_from_oid(k), port, fdb_vlan.get(fdb_id, fdb_id)))
    if not macs:
        dport, dstat = _safe(walk, sw, D1D_FDB_PORT), _safe(walk, sw, D1D_FDB_STATUS)
        for k, port in dport.items():
            if isinstance(port, int) and port and dstat.get(k, 3) == 3:
                macs.append((mac_from_oid(k), port, None))

    # LLDP neighbours
    lldp: dict[int, dict] = {}
    for k, v in _safe(walk, sw, LLDP_REM).items():
        parts = k.split(".")
        if len(parts) < 4:
            continue
        col, lport = int(parts[0]), int(parts[2])
        n = lldp.setdefault(lport, {})
        if col == 4:
            n["chassis_subtype"] = v
        elif col == 5:
            n["chassis_raw"] = v
        elif col == 7:
            n["port_id"] = _txt(v)
        elif col == 8:
            n["port_desc"] = _txt(v)
        elif col == 9:
            n["sys_name"] = _txt(v)
        elif col == 10:
            n["sys_desc"] = _txt(v)[:200]
    for k in _safe(walk, sw, LLDP_MANADDR):
        parts = k.split(".")
        if len(parts) >= 9 and parts[3] == "1" and parts[4] == "4":
            lldp.setdefault(int(parts[1]), {})["mgmt_ip"] = ".".join(parts[5:9])
    for n in lldp.values():
        raw = n.pop("chassis_raw", None)
        if n.get("chassis_subtype") == 4 and isinstance(raw, bytes) and len(raw) == 6:
            n["chassis_mac"] = ":".join(f"{x:02x}" for x in raw)
        elif raw is not None:
            n["chassis_id"] = _txt(raw)

    # PoE
    poe_admin, poe_det = _safe(walk, sw, POE_ADMIN), _safe(walk, sw, POE_DETECT)
    poe = {}
    for k, v in poe_admin.items():
        g, _, p = k.partition(".")
        if p.isdigit():
            poe[int(p)] = {"group": int(g), "enabled": v == 1,
                           "delivering": poe_det.get(k) == 3}

    ports: dict[int, dict] = {}
    for bp, ifx in sorted(bp_if.items()):
        k = str(ifx)
        ports[bp] = {
            "port": bp, "ifindex": ifx,
            "name": _txt(ifname.get(k)) or _txt(ifdescr.get(k)) or f"Port {bp}",
            "alias": _txt(ifalias.get(k)),
            "oper": {1: "up", 2: "down"}.get(oper.get(k), "?"),
            "admin": {1: "up", 2: "down"}.get(admin.get(k), "?"),
            "speed": speed.get(k) if isinstance(speed.get(k), int) else None,
            "pvid": pvid.get(bp),
            "untagged": sorted(v for v, ps in untag.items() if bp in ps),
            "tagged": sorted(v for v, ps in egress.items() if bp in ps and bp not in untag.get(v, set())),
            "poe": poe.get(bp),
            "lldp": lldp.get(bp),
            "macs": [],
        }
    for mac, port, vlan in macs:
        if port in ports and not mac.startswith(("01:", "33:33", "ff:ff")):
            ports[port]["macs"].append({"mac": mac, "vlan": vlan})
    return {"host": sw["host"], "name": name, "descr": _txt(sysinfo.get(SYS_DESCR))[:200], "mac": bridge_mac,
            "vlans": {str(v): (vnames.get(v) or f"VLAN {v}") for v in sorted(set(vnames) | set(egress) | set(pvid.values()))},
            "ports": {str(k): v for k, v in ports.items()}, "portlist_len": portlist_len,
            "qbridge": bool(egress), "polled": time.strftime("%Y-%m-%dT%H:%M:%S"), "error": None}


def speed_label(mbps: int | None) -> str:
    if not mbps:
        return ""
    return f"{mbps // 1000}G" if mbps >= 1000 and mbps % 1000 == 0 else f"{mbps}M"


def port_label(sw_name: str, p: dict, vlan: int | None, vlans: dict) -> str:
    bits = [p.get("name") or f"Port {p['port']}"]
    v = vlan or p.get("pvid")
    if v:
        nm = vlans.get(str(v), "")
        bits.append(f"VLAN {v}" + (f" {nm}" if nm and nm != f"VLAN {v}" and nm.lower() != "default" else ""))
    if p.get("speed"):
        bits.append(speed_label(p["speed"]))
    return " · ".join(bits)


# ---- write --------------------------------------------------------------------------------------------
def set_port_admin(sw: dict, port: dict, up: bool):
    snmp_set(sw, (f"{IF_ADMIN}.{port['ifindex']}", "i", 1 if up else 2))


def set_port_alias(sw: dict, port: dict, text: str):
    snmp_set(sw, (f"{IF_ALIAS}.{port['ifindex']}", "s", text[:64]))


def set_poe(sw: dict, port: dict, on: bool):
    if not port.get("poe"):
        raise SnmpError("Този порт няма PoE")
    snmp_set(sw, (f"{POE_ADMIN}.{port['poe']['group']}.{port['port']}", "i", 1 if on else 2))


def vlan_snapshot(sw: dict) -> dict:
    eg = {k: v.hex() for k, v in walk(sw, VLAN_EGRESS).items() if isinstance(v, bytes)}
    ut = {k: v.hex() for k, v in walk(sw, VLAN_UNTAGGED).items() if isinstance(v, bytes)}
    pv = {k: v for k, v in walk(sw, PVID).items()}
    return {"egress": eg, "untagged": ut, "pvid": pv}


def set_access_vlan(sw: dict, port: dict, vid: int) -> dict:
    """Make `port` an untagged member of `vid` with PVID=vid; keeps tagged memberships. Returns the previous state."""
    bp = port["port"]
    snap = vlan_snapshot(sw)
    if str(vid) not in snap["egress"]:
        raise SnmpError(f"VLAN {vid} не съществува на суича")
    length = max(len(bytes.fromhex(h)) for h in snap["egress"].values())
    items = []
    # 1. join the new VLAN (egress + untagged)
    eg, ut = ports_from_list(bytes.fromhex(snap["egress"][str(vid)])), ports_from_list(bytes.fromhex(snap["untagged"].get(str(vid), "")))
    items += [(f"{VLAN_EGRESS}.{vid}", "x", list_from_ports(eg | {bp}, length)),
              (f"{VLAN_UNTAGGED}.{vid}", "x", list_from_ports(ut | {bp}, length))]
    snmp_set(sw, *items)
    snmp_set(sw, (f"{PVID}.{bp}", "u", vid))
    # 2. leave the VLAN(s) where the port was untagged before
    for v, hexs in snap["untagged"].items():
        if v == str(vid):
            continue
        ut_old = ports_from_list(bytes.fromhex(hexs))
        if bp in ut_old:
            eg_old = ports_from_list(bytes.fromhex(snap["egress"].get(v, "")))
            snmp_set(sw, (f"{VLAN_UNTAGGED}.{v}", "x", list_from_ports(ut_old - {bp}, length)),
                     (f"{VLAN_EGRESS}.{v}", "x", list_from_ports(eg_old - {bp}, length)))
    return {"bp": bp, "snapshot": snap, "length": length}


def restore_vlans(sw: dict, prev: dict):
    """Undo set_access_vlan: write back the rows that changed and the PVID."""
    bp, snap = prev["bp"], prev["snapshot"]
    cur = vlan_snapshot(sw)
    for v, hexs in snap["egress"].items():
        if cur["egress"].get(v) != hexs or cur["untagged"].get(v) != snap["untagged"].get(v):
            # add first, remove later is not needed here: rows are written whole
            snmp_set(sw, (f"{VLAN_EGRESS}.{v}", "x", hexs), (f"{VLAN_UNTAGGED}.{v}", "x", snap["untagged"].get(v, hexs)))
    if str(bp) in snap["pvid"]:
        snmp_set(sw, (f"{PVID}.{bp}", "u", snap["pvid"][str(bp)]))


# ---- topology -----------------------------------------------------------------------------------------
PORT_DEVICE_PRIORITY = ["switch", "hypervisor", "ap", "router", "firewall"]


def attach(polls: list[dict], hosts: dict, router_ips: set[str], self_macs: set[str],
           node_id_for, classify_fn, vendor_fn) -> dict:
    """Hang every device off the switch port where its MAC is learned.

    hosts: key -> host dict (modified in place; MACs only the switch knows about are added as silent devices).
    Returns {switch_host: {"protected": {port: reason}}} for the port-management safety checks.
    """
    by_mac = {h["mac"]: h for h in hosts.values() if h.get("mac")}
    router_macs = {h["mac"] for h in hosts.values() if h.get("ip") in router_ips and h.get("mac")}
    meta: dict[str, dict] = {}

    # the switches themselves become devices on the map
    sw_host: dict[str, dict] = {}
    for pl in polls:
        mgmt_ip = pl["host"].split(":")[0]
        h = hosts.get(mgmt_ip) if mgmt_ip in hosts else (by_mac.get(pl["mac"]) if pl.get("mac") else None)
        if h is None:
            h = {"ip": mgmt_ip if mgmt_ip.replace(".", "").isdigit() else None, "mac": pl.get("mac"),
                 "vendor": vendor_fn(pl.get("mac")), "hostnames": [], "names": []}
            hosts[mgmt_ip] = h
        if not h.get("mac") and pl.get("mac"):
            h["mac"] = pl["mac"]
            by_mac[pl["mac"]] = h
        h["names"] = list(dict.fromkeys([pl["name"]] + (h.get("names") or [])))
        h["type"], h["link"] = "switch", "lan"
        h["switch_info"] = {"host": pl["host"], "name": pl["name"], "descr": pl.get("descr")}
        sw_host[pl["host"]] = h
    sw_macs = {h["mac"] for h in sw_host.values() if h.get("mac")} | {p["mac"] for p in polls if p.get("mac")}

    # 1. infrastructure ports (towards the router or another switch) - devices seen there are not "on" this switch
    candidates: dict[str, list] = {}
    for pl in polls:
        own = {pl.get("mac"), sw_host[pl["host"]].get("mac")}
        prot: dict[int, str] = {}
        for key, p in pl["ports"].items():
            bp = int(key)
            pmacs = {m["mac"] for m in p["macs"]} - own
            lldp = p.get("lldp") or {}
            if pmacs & router_macs:
                prot[bp] = "uplink към рутера"
            elif lldp.get("chassis_mac") in sw_macs or (pmacs & sw_macs) and len(pmacs) > 1:
                prot[bp] = "връзка към друг суич"
            elif p.get("tagged"):
                prot[bp] = "trunk (tagged VLAN-и)"
            if pmacs & self_macs:
                prot[bp] = "тук е закачен NetMap"
            infra = prot.get(bp) in ("uplink към рутера", "връзка към друг суич")
            if infra:
                continue
            for m in p["macs"]:
                if m["mac"] in own:
                    continue
                candidates.setdefault(m["mac"], []).append((len(pmacs), pl["host"], bp, m.get("vlan")))
        meta[pl["host"]] = {"protected": {str(k): v for k, v in prot.items()}}

    # 2. each MAC goes to the port where it is "closest" (fewest other MACs)
    groups: dict[tuple, list] = {}
    for mac, cands in candidates.items():
        _, swh, bp, vlan = min(cands)
        groups.setdefault((swh, bp), []).append((mac, vlan))

    polls_by_host = {p["host"]: p for p in polls}
    for (swh, bp), members in groups.items():
        pl = polls_by_host[swh]
        port = pl["ports"][str(bp)]
        sw_id = node_id_for(sw_host[swh])
        devs = []
        for mac, vlan in members:
            h = by_mac.get(mac)
            if h is None:  # silent device: only the switch knows it exists
                h = {"ip": None, "mac": mac, "vendor": vendor_fn(mac), "names": [], "hostnames": [], "silent": True}
                h["type"], h["link"] = classify_fn(h)
                hosts["mac:" + mac] = h
                by_mac[mac] = h
            devs.append((h, vlan))
        label = port_label(pl["name"], port, devs[0][1], pl["vlans"])
        sw_ref = {"switch": swh, "port": bp, "port_name": port.get("name")}

        lldp_mac = (port.get("lldp") or {}).get("chassis_mac")
        head = next((h for h, _ in devs if h.get("mac") == lldp_mac), None)
        if head is None and len(devs) > 1:
            ranked = sorted((PORT_DEVICE_PRIORITY.index(h.get("type")), i) for i, (h, _) in enumerate(devs)
                            if h.get("type") in PORT_DEVICE_PRIORITY)
            head = devs[ranked[0][1]][0] if ranked else None
        if len(devs) == 1:
            head = devs[0][0]
        if head is None:  # several devices, none of them infrastructure -> an unmanaged switch / AP we can't see
            vid = f"vsw-{swh.replace('.', '-').replace(':', '-')}-p{bp}"
            head = {"_id": vid, "ip": None, "mac": None, "type": "switch", "link": "lan", "virtual": True,
                    "names": [f"Неуправляем суич / AP ({pl['name']} {port.get('name') or bp})"]}
            hosts["v:" + vid] = head
        else:
            if head.get("type") in (None, "unknown", "iot") and (port.get("lldp") or len(devs) > 1):
                head["type"] = "ap" if any(classify_fn(h)[1] == "wifi" for h, _ in devs if h is not head) else "switch"
        lldp = port.get("lldp") or {}
        if head.get("mac") and head.get("mac") == lldp.get("chassis_mac"):
            if lldp.get("sys_name"):
                head["names"] = list(dict.fromkeys([lldp["sys_name"]] + (head.get("names") or [])))
            if not head.get("ip") and lldp.get("mgmt_ip"):
                head["ip"] = lldp["mgmt_ip"]
            head["lldp"] = {k: lldp.get(k) for k in ("sys_name", "sys_desc", "port_id", "port_desc") if lldp.get(k)}
        head["uplink_ref"], head["link_label"], head["sw_port"] = sw_id, label, sw_ref
        if head.get("type") not in ("phone", "tablet"):
            head["link"] = "lan"  # it is on a cable: the switch sees it on a port
        head_id = node_id_for(head)
        for h, vlan in devs:
            if h is head:
                continue
            h["uplink_ref"] = head_id
            h["sw_port"] = sw_ref
            h["link_label"] = ""
            if head.get("type") == "ap":
                h["link"] = "wifi"
    return meta

"""Map persistence. Scan data lives in node["auto"], everything the user edits lives in node["user"],
so a rescan refreshes facts without destroying the layout, names, notes or manual links."""
from __future__ import annotations

import copy
import ipaddress
import re
import json
import os
import threading
import time
import uuid
from pathlib import Path

from .classify import ICON

USER_FIELDS = {"label", "type", "link", "uplink", "notes", "location", "pos", "hidden", "tags", "owner", "ip", "mac", "port"}


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def node_id_for(h: dict) -> str:
    if h.get("_id"):
        return h["_id"]
    if h.get("mac"):
        return "mac-" + h["mac"].replace(":", "")
    return "ip-" + h["ip"].replace(".", "-")


SWITCH_KEYS = ("uplink_ref", "link_label", "sw_port", "silent", "switch_info", "virtual")


class Store:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.lock = threading.RLock()
        self.data = self._load()

    # ------------------------------------------------------------------ io
    def _empty(self) -> dict:
        return {"version": 1, "meta": {"created": now(), "scans": []},
                "nodes": {"internet": {"id": "internet", "manual": False, "online": True,
                                       "auto": {"type": "internet", "label": "Internet", "link": "lan"},
                                       "user": {}, "first_seen": now(), "last_seen": now()}},
                "edges": []}

    def _load(self) -> dict:
        if self.path.exists():
            with open(self.path, encoding="utf-8") as f:
                return json.load(f)
        return self._empty()

    def save(self):
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.data, f, ensure_ascii=False, indent=1)
            os.replace(tmp, self.path)

    def backup(self):
        if self.path.exists():
            bdir = self.path.parent / "backups"
            bdir.mkdir(exist_ok=True)
            (bdir / f"map-{time.strftime('%Y%m%d-%H%M%S')}.json").write_text(self.path.read_text(encoding="utf-8"), encoding="utf-8")
            for old in sorted(bdir.glob("map-*.json"))[:-20]:  # keep last 20
                old.unlink()

    def snapshot(self) -> dict:
        with self.lock:
            return copy.deepcopy(self.data)

    # ------------------------------------------------------------------ merge a scan
    def merge_scan(self, result: dict):
        with self.lock:
            self.backup()
            nodes = self.data["nodes"]
            ts = now()
            first_scan = not self.data["meta"].get("scans")  # don't flag everything as "new" on the very first scan
            seen: set[str] = set()
            ip_to_id: dict[str, str] = {}
            # IPs that are known to be a second address of another device (e.g. pfSense WAN) -> not a separate node
            alias_of = {ip: nid for nid, n in nodes.items() for ip in (n.get("auto") or {}).get("other_ips", [])}
            polled = {p["host"] for p in result.get("switches") or []}
            id_map: dict[str, str] = {}  # id the scanner computed -> id actually used in the map
            for h in result["hosts"]:
                ip = h.get("ip")
                if ip and ip in alias_of and alias_of[ip] in nodes:
                    continue
                nid = node_id_for(h)
                computed = nid
                if ip and not h.get("mac") and not h.get("_id"):
                    # seen across a router (no MAC): reuse the node another scanner already knows with MAC
                    known = next((i for i, n in nodes.items() if (n.get("auto") or {}).get("ip") == ip
                                  and i.startswith("mac-") and n.get("online")), None)
                    if known:
                        nid = known
                elif ip and h.get("mac"):
                    old_ip_id = "ip-" + ip.replace(".", "-")
                    if old_ip_id in nodes and nid not in nodes:
                        self._rename(old_ip_id, nid)  # seen earlier without MAC, now with MAC -> migrate
                id_map[computed] = nid
                n = nodes.get(nid)
                if n is None:
                    n = nodes[nid] = {"id": nid, "manual": False, "user": {}, "first_seen": ts, "new": not first_scan}
                else:
                    n["new"] = False
                prev = n.get("auto", {})
                new = {k: v for k, v in h.items() if v not in (None, [], {}, "")}
                # merge, don't replace: a poorer view (quick scan, other subnet, other scanner) must not erase richer data
                drop = {"label", "uplink", "ip_history", "is_self", "self_os", "has_name"}
                if polled:  # switch facts are re-learned on every poll (devices move between ports)
                    drop |= set(SWITCH_KEYS)
                auto = {k: v for k, v in prev.items() if k not in drop}
                auto.update(new)
                if prev.get("names") or new.get("names"):
                    auto["names"] = list(dict.fromkeys((new.get("names") or []) + (prev.get("names") or [])))[:15]
                if new.get("type") == "unknown" and prev.get("type") not in (None, "unknown"):
                    auto["type"], auto["link"] = prev["type"], prev.get("link", new.get("link"))
                if result.get("source"):
                    auto["seen_by"] = result["source"]
                auto["label"], auto["has_name"] = _best_label(auto), _real_name(auto) is not None
                if prev.get("ip") and auto.get("ip") and prev.get("ip") != auto.get("ip"):
                    auto["ip_history"] = list(dict.fromkeys(prev.get("ip_history", []) + [prev["ip"]]))[-10:]
                elif prev.get("ip_history"):
                    auto["ip_history"] = prev["ip_history"]
                n["auto"] = auto
                n["online"] = True
                n["last_seen"] = ts
                seen.add(nid)
                if ip:
                    ip_to_id[ip] = nid

            # auto uplinks: internet <- last router <- ... <- first router; each host hangs off the router of its subnet
            chain = [ip for ip in (result.get("route_chain") or [result.get("gateway")]) if ip and ip in ip_to_id]
            nets = [ipaddress.IPv4Network(t, strict=False) for t in (result.get("targets") or []) + (result.get("local_networks") or [])
                    if _is_net(t)]

            def net_of(ip):
                a = ipaddress.IPv4Address(ip)
                return next((n for n in nets if a in n), ipaddress.IPv4Network(f"{ip}/24", strict=False))

            for nid in seen:
                a = nodes[nid]["auto"]
                ip = a.get("ip")
                if not ip:
                    a["uplink"] = None
                elif ip in chain:
                    i = chain.index(ip)
                    a["uplink"] = ip_to_id[chain[i + 1]] if i + 1 < len(chain) else "internet"
                else:
                    net = net_of(ip)
                    hop = next((h for h in reversed(chain) if ipaddress.IPv4Address(h) in net), chain[0] if chain else None)
                    a["uplink"] = ip_to_id.get(hop) if hop else None
            # second pass: VMs/containers branch off their Proxmox node (pfSense VM -> pve -> ISP router)
            # the hypervisor may have been found by another scanner -> look it up in the whole map
            all_ip_to_id = {(n.get("auto") or {}).get("ip"): i for i, n in nodes.items() if n.get("online")}
            all_ip_to_id.update(ip_to_id)
            for nid in seen:
                a = nodes[nid]["auto"]
                host_id = all_ip_to_id.get(a.get("uplink_ip") or "")
                if host_id and host_id != nid and not self._reaches(host_id, nid):
                    a["uplink"] = host_id
            # third pass: managed switches know the physical port -> strongest evidence, wins over subnet guesses
            for nid in seen:
                a = nodes[nid]["auto"]
                ref = id_map.get(a.get("uplink_ref"), a.get("uplink_ref"))
                if ref and ref in nodes and ref != nid and not self._reaches(ref, nid):
                    a["uplink"] = ref
            if polled:
                self.data.setdefault("switches", {})
                for p in result["switches"]:
                    self.data["switches"][p["host"]] = p
                for host, err in (result.get("switch_errors") or {}).items():
                    self.data["switches"].setdefault(host, {"host": host, "ports": {}})["error"] = err
            if not result.get("partial"):
                scanned = [ipaddress.IPv4Network(t, strict=False) for t in result.get("targets") or [] if _is_net(t)]
                for nid, n in nodes.items():
                    if nid in seen or n.get("manual") or nid == "internet":
                        continue
                    a = n.get("auto") or {}
                    ip = a.get("ip")
                    if not ip and (a.get("sw_port") or {}).get("switch") in polled:
                        n["online"], n["new"] = False, False  # the switch no longer sees this MAC
                        continue
                    # only devices inside the networks we just scanned can be declared offline
                    if ip and any(ipaddress.IPv4Address(ip) in net for net in scanned):
                        n["online"] = False
                        n["new"] = False
            meta = self.data["meta"]
            meta["last_scan"] = ts
            if not result.get("source"):
                meta["gateway"] = result.get("gateway")
                meta["targets"] = result.get("targets")
            if not result.get("source"):  # our own scan
                meta["route_chain"] = result.get("route_chain") or meta.get("route_chain")
                meta["local_networks"] = result.get("local_networks") or meta.get("local_networks")
            meta["scans"] = (meta.get("scans", []) + [{"ts": ts, "hosts": len(result["hosts"]), "deep": result.get("deep"),
                                                          "source": result.get("source"),
                                                          "duration": result.get("duration"), "partial": result.get("partial")}])[-50:]
            self.save()

    def export_scan(self) -> dict:
        """This map as a scan result another NetMap can merge (what we saw ourselves, online devices only)."""
        with self.lock:
            m = self.data["meta"]
            hosts = []
            for n in self.data["nodes"].values():
                a = n.get("auto") or {}
                if n.get("manual") or not n.get("online") or a.get("seen_by") or not (a.get("ip") or a.get("mac") or a.get("_id")):
                    continue
                hosts.append({k: v for k, v in a.items() if k not in ("label", "uplink", "ip_history", "seen_by", "has_name")})
            return {"hosts": hosts, "gateway": m.get("gateway"), "targets": m.get("targets") or [],
                    "route_chain": m.get("route_chain") or [], "local_networks": m.get("local_networks") or [],
                    "deep": True, "last_scan": m.get("last_scan"),
                    "switches": list((self.data.get("switches") or {}).values())}

    def _reaches(self, start: str, target: str) -> bool:
        """True if following auto uplinks from `start` arrives at `target` (would create a loop)."""
        cur, hops = start, 0
        while cur and hops < 50:
            if cur == target:
                return True
            n = self.data["nodes"].get(cur)
            cur = ((n or {}).get("auto") or {}).get("uplink")
            hops += 1
        return False

    def _rename(self, old: str, new: str):
        nodes = self.data["nodes"]
        n = nodes.pop(old)
        n["id"] = new
        nodes[new] = n
        for other in nodes.values():
            if other.get("user", {}).get("uplink") == old:
                other["user"]["uplink"] = new
            if (other.get("auto") or {}).get("uplink") == old:
                other["auto"]["uplink"] = new
        for e in self.data["edges"]:
            if e["source"] == old:
                e["source"] = new
            if e["target"] == old:
                e["target"] = new

    # ------------------------------------------------------------------ user edits
    def update_node(self, nid: str, patch: dict) -> dict:
        with self.lock:
            n = self.data["nodes"][nid]
            for k, v in patch.items():
                if k not in USER_FIELDS:
                    continue
                if v is None:
                    n["user"].pop(k, None)  # back to auto value
                else:
                    n["user"][k] = v
            n["new"] = False
            self.save()
            return n

    def set_positions(self, positions: dict):
        with self.lock:
            for nid, pos in positions.items():
                if nid in self.data["nodes"]:
                    self.data["nodes"][nid]["user"]["pos"] = {"x": round(pos["x"], 1), "y": round(pos["y"], 1)}
            self.save()

    def add_node(self, body: dict) -> dict:
        with self.lock:
            nid = "man-" + uuid.uuid4().hex[:8]
            dtype = body.get("type", "switch")
            user = {k: v for k, v in body.items() if k in USER_FIELDS}
            user.setdefault("label", f"{dtype.capitalize()}")
            n = {"id": nid, "manual": True, "online": True, "auto": {"type": dtype, "link": "lan"},
                 "user": user, "first_seen": now(), "last_seen": now()}
            self.data["nodes"][nid] = n
            self.save()
            return n

    def delete_node(self, nid: str):
        with self.lock:
            if nid == "internet":
                return
            self.data["nodes"].pop(nid, None)
            for n in self.data["nodes"].values():
                if n["user"].get("uplink") == nid:
                    n["user"].pop("uplink")
                if n.get("auto", {}).get("uplink") == nid:
                    n["auto"]["uplink"] = None
            self.data["edges"] = [e for e in self.data["edges"] if nid not in (e["source"], e["target"])]
            self.save()

    def delete_offline(self) -> int:
        with self.lock:
            gone = [nid for nid, n in self.data["nodes"].items() if not n.get("online") and not n.get("manual")]
            for nid in gone:
                self.delete_node(nid)
            return len(gone)

    def add_edge(self, body: dict) -> dict:
        with self.lock:
            e = {"id": "e-" + uuid.uuid4().hex[:8], "source": body["source"], "target": body["target"],
                 "type": body.get("type", "lan"), "label": body.get("label", "")}
            self.data["edges"].append(e)
            self.save()
            return e

    def update_edge(self, eid: str, patch: dict) -> dict | None:
        with self.lock:
            for e in self.data["edges"]:
                if e["id"] == eid:
                    for k in ("type", "label", "source", "target"):
                        if k in patch:
                            e[k] = patch[k]
                    self.save()
                    return e
        return None

    def delete_edge(self, eid: str):
        with self.lock:
            self.data["edges"] = [e for e in self.data["edges"] if e["id"] != eid]
            self.save()

    def replace(self, data: dict):
        with self.lock:
            if "nodes" not in data or "edges" not in data:
                raise ValueError("Невалиден файл с карта")
            self.backup()
            self.data = data
            self.save()


def _is_net(t: str) -> bool:
    try:
        ipaddress.IPv4Network(t, strict=False)
        return True
    except ValueError:
        return False


_JUNK_NAME = re.compile(r"^([0-9a-f]{8,}[-_]?)+$|^[0-9a-f]{8}-[0-9a-f]{4}-|^\d+\.\d+\.\d+\.\d+$|^android-[0-9a-f]+$|"
                        r"^localhost(\.|$)|^[a-z]+-[0-9a-f]{16,}$|^(none|unknown|\(none\))$", re.I)


def _real_name(a: dict) -> str | None:
    """A name somebody gave the device (or its model): Proxmox > NetBIOS > UPnP > DNS/mDNS > model. None if unknown."""
    for k in ("pve_guest", "pve_node"):
        if (a.get(k) or {}).get("name"):
            return a[k]["name"]
    cands = []
    if a.get("netbios_name"):
        cands.append(a["netbios_name"])
    if (a.get("netbios") or {}).get("name"):
        cands.append(a["netbios"]["name"])
    if (a.get("ssdp") or {}).get("friendly_name"):
        cands.append(a["ssdp"]["friendly_name"])
    if (a.get("mdns") or {}).get("txt", {}).get("fn"):
        cands.append(a["mdns"]["txt"]["fn"])
    cands += a.get("names") or []
    secondary = re.compile(r"^(openthread|matter|smartthings|hub-|thread border|esp32|esp8266|espressif|tasmota-)", re.I)
    cands.sort(key=lambda n: bool(secondary.search(n or "")))  # stable: keeps priority order otherwise
    for n in cands:
        n = (n or "").strip()
        if not n or _JUNK_NAME.search(n):
            continue
        return n.split(".")[0] if n.endswith((".lan", ".home", ".local", ".localdomain", ".home.arpa")) else n
    if (a.get("ssdp") or {}).get("model"):
        return a["ssdp"]["model"]
    if (a.get("mdns") or {}).get("txt", {}).get("md"):
        return a["mdns"]["txt"]["md"]
    return None


def _best_label(a: dict) -> str:
    """Real name if known, otherwise the best description we have (vendor, certificate org, OS, IP)."""
    name = _real_name(a)
    if name:
        return name
    tail = f" (.{a['ip'].split('.')[-1]})" if a.get("ip") else ""
    if a.get("vendor"):
        return f"{a['vendor']}{tail}"
    for p in a.get("ports") or []:  # e.g. ISP router: "organizationName=ZTE" in its HTTPS certificate
        m = re.search(r"organizationName=([^/]+)", p.get("ssl_subject") or "")
        if m and "self-signed" not in m.group(1).lower():
            return f"{m.group(1).strip()}{tail}"
    if (a.get("os") or a.get("smb_os")) and a.get("ports"):
        return f"{(a.get('smb_os') or a['os']).split(' ')[0]}{tail}"
    return a.get("ip") or a.get("mac") or "?"


__all__ = ["Store", "ICON"]

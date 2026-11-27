"""Optional Proxmox VE integration: maps VM/CT MAC addresses to the node they run on.

Create a read-only API token in Proxmox:
  Datacenter -> Permissions -> API Tokens -> Add (user root@pam or a dedicated user, Privilege Separation ON)
  then give the token the PVEAuditor role on "/".
"""
from __future__ import annotations

import json
import re
import ssl
import urllib.request

MAC_RE = re.compile(r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})")


def _get(base: str, token: str, path: str, ctx) -> dict:
    req = urllib.request.Request(f"{base.rstrip('/')}/api2/json{path}",
                                 headers={"Authorization": f"PVEAPIToken={token}"})
    with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
        return json.loads(r.read())["data"]


def guests(cfg: dict) -> tuple[list[dict], list[dict]]:
    """Returns (nodes, guests). guests: {vmid, name, node, type, status, macs:[...], bridges:[...], ostype}"""
    base, token = cfg.get("url"), cfg.get("token")
    if not base or not token:
        return [], []
    ctx = ssl.create_default_context()
    if not cfg.get("verify_ssl", False):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    nodes = []
    for n in _get(base, token, "/nodes", ctx):
        node = {"name": n["node"], "status": n.get("status"), "ip": None, "version": None}
        try:
            node["version"] = _get(base, token, f"/nodes/{n['node']}/version", ctx).get("version")
        except Exception:
            pass
        try:
            for iface in _get(base, token, f"/nodes/{n['node']}/network", ctx):
                if iface.get("address") and iface.get("type") in ("bridge", "eth", "bond", "vlan"):
                    node["ip"] = node["ip"] or iface["address"]
        except Exception:
            pass
        nodes.append(node)
    out = []
    for r in _get(base, token, "/cluster/resources?type=vm", ctx):
        g = {"vmid": r["vmid"], "name": r.get("name"), "node": r["node"], "type": r["type"],
             "status": r.get("status"), "macs": [], "ips": [], "bridges": [], "ostype": None}
        try:
            conf = _get(base, token, f"/nodes/{r['node']}/{r['type']}/{r['vmid']}/config", ctx)
            g["ostype"] = conf.get("ostype")
            for k, v in conf.items():
                if re.fullmatch(r"net\d+", k) and isinstance(v, str):
                    m = MAC_RE.search(v)
                    if m:
                        g["macs"].append(m.group(1).lower())
                    ipm = re.search(r"\bip=(\d+\.\d+\.\d+\.\d+)", v)
                    if ipm:
                        g["ips"].append(ipm.group(1))
                    b = re.search(r"bridge=([\w.]+)", v)
                    if b:
                        g["bridges"].append(b.group(1))
            for k, v in conf.items():
                if re.fullmatch(r"ipconfig\d+", k) and isinstance(v, str):
                    ipm = re.search(r"\bip=(\d+\.\d+\.\d+\.\d+)", v)
                    if ipm:
                        g["ips"].append(ipm.group(1))
        except Exception:
            pass
        if r.get("status") == "running":  # live addresses: QEMU guest agent / LXC interfaces (DHCP guests too)
            try:
                if r["type"] == "qemu":
                    res = _get(base, token, f"/nodes/{r['node']}/qemu/{r['vmid']}/agent/network-get-interfaces", ctx)
                    for iface in (res or {}).get("result", []):
                        if iface.get("name") == "lo":
                            continue
                        if iface.get("hardware-address"):
                            g["macs"].append(iface["hardware-address"].lower())
                        for a in iface.get("ip-addresses", []):
                            if a.get("ip-address-type") == "ipv4" and not a["ip-address"].startswith("127."):
                                g["ips"].append(a["ip-address"])
                else:
                    for iface in _get(base, token, f"/nodes/{r['node']}/lxc/{r['vmid']}/interfaces", ctx) or []:
                        if iface.get("name") == "lo":
                            continue
                        if iface.get("hwaddr"):
                            g["macs"].append(iface["hwaddr"].lower())
                        if iface.get("inet"):
                            g["ips"].append(iface["inet"].split("/")[0])
            except Exception:
                pass  # agent not installed / no permission - MAC, static IP and name matching still apply
        g["macs"] = list(dict.fromkeys(g["macs"]))
        g["ips"] = list(dict.fromkeys(g["ips"]))
        out.append(g)
    return nodes, out

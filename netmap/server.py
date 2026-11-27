"""Flask web server + REST API: map, scans, setup/settings, login, managed-switch port control."""
from __future__ import annotations

import datetime
import json
import os
import threading
import time
import urllib.request
import uuid
from pathlib import Path

from flask import Flask, Response, jsonify, redirect, request, send_from_directory, session

from . import __version__, nmap_runner, scan, switches, sysinfo
from .classify import ICON
from .settings import Settings
from .store import Store

STATIC = Path(__file__).parent / "static"
PUBLIC = ("/login", "/static/", "/api/login", "/api/peer-export", "/healthz")
REVERT_SECONDS = 60


class ScanJob:
    def __init__(self):
        self.lock = threading.Lock()
        self.state = {"running": False, "pct": 0, "phase": "", "log": [], "error": None, "finished": None}

    def progress(self, msg: str, pct: float):
        with self.lock:
            self.state["phase"] = msg
            self.state["pct"] = round(pct)
            self.state["log"] = (self.state["log"] + [f"{time.strftime('%H:%M:%S')} {msg}"])[-200:]


def create_app(toml_cfg: dict) -> Flask:
    app = Flask(__name__, static_folder=None)
    data_file = Path(toml_cfg.get("data_file", "data/map.json"))
    store = Store(data_file)
    settings = Settings(data_file.parent)
    job = ScanJob()
    peer_state: dict[str, dict] = {}
    pending: dict[str, dict] = {}  # VLAN changes waiting for confirmation
    audit_file = data_file.parent / "audit.log"

    app.secret_key = settings.secret_key
    app.permanent_session_lifetime = datetime.timedelta(days=30)

    def C() -> dict:
        """Effective configuration: config.toml + what was set in the UI."""
        return settings.effective(toml_cfg)

    # ================================================================ auth
    def logged_in() -> bool:
        return not settings.has_password or session.get("auth") == settings.data.get("password_hash", "")[:16]

    @app.before_request
    def guard():
        p = request.path
        if p.startswith(PUBLIC) or logged_in():
            return None
        if p.startswith("/api/"):
            return jsonify(error="Нужен е вход", login=True), 401
        return redirect("/login")

    @app.get("/login")
    def login_page():
        return send_from_directory(STATIC, "login.html")

    @app.post("/api/login")
    def login():
        body = request.get_json(force=True, silent=True) or request.form
        time.sleep(0.5)  # slow down guessing
        if settings.check_password(body.get("password", "")):
            session.permanent = True
            session["auth"] = settings.data["password_hash"][:16]
            return jsonify(ok=True)
        return jsonify(error="Грешна парола"), 403

    @app.post("/api/logout")
    def logout():
        session.clear()
        return jsonify(ok=True)

    @app.get("/healthz")
    def health():
        return jsonify(ok=True, version=__version__)

    # ================================================================ scanning
    def pull_peers() -> list[str]:
        """Fetch every peer's map and merge it. Returns the subnets the peers cover."""
        covered = []
        for p in C().get("peers") or []:
            name = p.get("name") or p["url"]
            try:
                req = urllib.request.Request(p["url"].rstrip("/") + "/api/peer-export",
                                             headers={"X-NetMap-Token": p.get("token", "")})
                with urllib.request.urlopen(req, timeout=20) as r:
                    res = json.loads(r.read())
                res["source"] = name
                for sw in res.get("switches") or []:
                    sw["managed_by"] = name
                store.merge_scan(res)
                covered += res.get("targets") or []
                peer_state[name] = {"ok": True, "hosts": len(res["hosts"]), "their_scan": res.get("last_scan"),
                                    "pulled": time.strftime("%Y-%m-%dT%H:%M:%S")}
                job.progress(f"⇣ {name}: {len(res['hosts'])} устройства ({', '.join(res.get('targets') or [])})", job.state["pct"])
            except Exception as e:
                peer_state[name] = {"ok": False, "error": str(e)[:200], "pulled": time.strftime("%Y-%m-%dT%H:%M:%S")}
                job.progress(f"⚠ {name}: {e}", job.state["pct"])
        return covered

    def start_scan(deep: bool, ips: list[str] | None, sync_only: bool = False):
        with job.lock:
            if job.state["running"]:
                return False
            job.state.update(running=True, pct=0, phase="Старт…", log=[], error=None)

        def worker():
            try:
                cfg = C()
                covered = pull_peers() if cfg.get("peers") and not ips else []
                if sync_only:
                    job.progress("Синхронизирано", 100)
                    return
                if covered and cfg.get("subnets"):
                    # a subnet another scanner sees from the inside is better left to it (MACs, mDNS, quiet IoT)
                    skipped = [t for t in cfg["subnets"] if t in covered]
                    cfg["subnets"] = [t for t in cfg["subnets"] if t not in covered]
                    if skipped:
                        job.progress(f"Пропускам {', '.join(skipped)} — покрита от друг скенер", 3)
                    if not cfg["subnets"]:
                        job.progress("Всички мрежи са покрити от други скенери", 100)
                        return
                res = scan.run_scan(cfg, deep=deep, only_ips=ips, progress=job.progress)
                store.merge_scan(res)
            except Exception as e:  # report to UI
                job.progress(f"❌ {e}", 100)
                with job.lock:
                    job.state["error"] = str(e)
            finally:
                with job.lock:
                    job.state["running"] = False
                    job.state["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        threading.Thread(target=worker, daemon=True).start()
        return True

    def scheduler():
        time.sleep(20)
        last = 0.0
        while True:
            every = float(C().get("auto_scan_minutes") or 0)
            if every > 0 and settings.setup_done and time.time() - last >= every * 60:
                if start_scan(bool(C().get("auto_scan_deep")), None):
                    last = time.time()
            time.sleep(15)
    threading.Thread(target=scheduler, daemon=True).start()

    # ================================================================ static
    @app.get("/")
    def index():
        # cache-busting: every file change gets a new URL, so the browser can never run an old app.js
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        for f in ("app.js", "manage.js", "style.css"):
            v = int((STATIC / f).stat().st_mtime)
            html = html.replace(f"/static/{f}", f"/static/{f}?v={v}")
        html = html.replace("__VERSION__", __version__)
        return Response(html, mimetype="text/html", headers={"Cache-Control": "no-store"})

    @app.after_request
    def no_cache(resp):
        if request.path.startswith("/api/") or request.path.endswith((".js", ".css")):
            resp.headers["Cache-Control"] = "no-cache"
        return resp

    @app.get("/static/<path:p>")
    def static_files(p):
        return send_from_directory(STATIC, p)

    # ================================================================ info / settings
    @app.get("/api/info")
    def info():
        cfg = C()
        targets, ifaces = scan.resolve_targets(cfg)
        return jsonify({"version": __version__, "host": sysinfo.this_host(), "nmap": nmap_runner.find_nmap(cfg.get("nmap_path")),
                        "snmp_tools": switches.tools_available(),
                        "targets": targets, "interfaces": ifaces,
                        "detected_subnets": scan.resolve_targets({})[0], "gateway": sysinfo.default_gateway(),
                        "proxmox": bool((cfg.get("proxmox") or {}).get("token")), "icons": ICON,
                        "peers": [{"name": p.get("name") or p["url"], "url": p["url"], **peer_state.get(p.get("name") or p["url"], {})}
                                  for p in cfg.get("peers") or []],
                        "switches": [s["host"] for s in cfg.get("switches") or []],
                        "auto_scan_minutes": cfg.get("auto_scan_minutes") or 0,
                        "config_path": toml_cfg.get("_config_path"), "cwd": os.getcwd(),
                        "setup_done": settings.setup_done, "has_password": settings.has_password,
                        "pending": [{k: v for k, v in p.items() if k not in ("timer", "prev", "sw")} for p in pending.values()]})

    @app.get("/api/settings")
    def get_settings():
        out = settings.public(toml_cfg)
        out["api_token"] = settings.data.get("api_token")
        return jsonify(out)

    @app.post("/api/settings")
    def post_settings():
        body = request.get_json(force=True) or {}
        if body.get("password") and len(body["password"]) < 6:
            return jsonify(error="Паролата трябва да е поне 6 символа"), 400
        settings.update(body, toml_cfg)
        if body.get("password"):  # keep the person who just set it logged in
            session.permanent = True
            session["auth"] = settings.data["password_hash"][:16]
        if body.get("finish_setup") and body.get("scan_now", True):
            start_scan(False, None)
        return jsonify(ok=True)

    @app.post("/api/test-switch")
    def test_switch():
        sw = request.get_json(force=True) or {}
        stored = {s["host"]: s for s in C().get("switches") or []}.get(sw.get("host"), {})
        for k in ("community", "write_community", "auth_pass", "priv_pass"):
            if sw.get(k) in (None, "", "••••••"):
                sw[k] = stored.get(k)
        try:
            pl = switches.poll(sw)
            return jsonify(ok=True, name=pl["name"], descr=pl["descr"], ports=len(pl["ports"]),
                           macs=sum(len(p["macs"]) for p in pl["ports"].values()), vlans=pl["vlans"], qbridge=pl["qbridge"])
        except Exception as e:
            return jsonify(ok=False, error=str(e)), 200

    @app.get("/api/peer-export")
    def peer_export():
        tok = C().get("api_token")
        if tok and request.headers.get("X-NetMap-Token") != tok:
            return jsonify(error="bad token"), 403
        return jsonify(store.export_scan())

    @app.post("/api/sync")
    def sync():
        if not C().get("peers"):
            return jsonify(error="Няма добавени други скенери (⚙ Настройки)"), 400
        ok = start_scan(False, None, sync_only=True)
        return (jsonify(ok=True), 202) if ok else (jsonify(error="Вече тече сканиране"), 409)

    # ================================================================ switches: port control
    def audit(entry: dict):
        entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "ip": request.remote_addr if request else None, **entry}
        with open(audit_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def refresh_switch(sw_cfg: dict):
        try:
            pl = switches.poll(sw_cfg)
            old = (store.data.get("switches") or {}).get(sw_cfg["host"], {})
            pl["protected"] = old.get("protected", {})
            with store.lock:
                store.data.setdefault("switches", {})[sw_cfg["host"]] = pl
                store.save()
            return pl
        except Exception:
            return None

    @app.get("/api/switches")
    def get_switches():
        local = {s["host"] for s in C().get("switches") or []}
        out = []
        for host, pl in (store.data.get("switches") or {}).items():
            out.append({**pl, "local": host in local,
                        "writable": host in local and bool(next((s for s in C()["switches"] if s["host"] == host), {}).get("allow_write"))})
        return jsonify(out)

    @app.post("/api/switches/<path:host>/ports/<int:port>")
    def port_action(host, port):
        body = request.get_json(force=True) or {}
        action = body.get("action")
        sw_cfg = next((s for s in C().get("switches") or [] if s["host"] == host), None)
        state = (store.data.get("switches") or {}).get(host)
        if not sw_cfg or not state:
            mb = (state or {}).get("managed_by")
            return jsonify(error=f"Този суич се управлява от {mb}" if mb else "Непознат суич"), 404
        if not settings.has_password:
            return jsonify(error="Управлението на портове изисква парола за NetMap (⚙ Настройки)"), 403
        if not sw_cfg.get("allow_write"):
            return jsonify(error="Управлението не е разрешено за този суич (⚙ Настройки → Суичове)"), 403
        p = state["ports"].get(str(port))
        if not p:
            return jsonify(error="Няма такъв порт"), 404
        reason = (state.get("protected") or {}).get(str(port))
        if reason and action != "alias":
            return jsonify(error=f"Портът е защитен: {reason}"), 403
        try:
            if action in ("disable", "enable"):
                switches.set_port_admin(sw_cfg, p, action == "enable")
            elif action == "alias":
                switches.set_port_alias(sw_cfg, p, str(body.get("value", "")))
            elif action in ("poe_on", "poe_off"):
                switches.set_poe(sw_cfg, p, action == "poe_on")
            elif action == "poe_cycle":
                switches.set_poe(sw_cfg, p, False)
                time.sleep(5)
                switches.set_poe(sw_cfg, p, True)
            elif action == "vlan":
                vid = int(body["value"])
                prev = switches.set_access_vlan(sw_cfg, p, vid)
                cid = uuid.uuid4().hex[:8]

                def revert(cid=cid):
                    ch = pending.pop(cid, None)
                    if not ch:
                        return
                    try:
                        switches.restore_vlans(ch["sw"], ch["prev"])
                        audit({"switch": host, "port": port, "action": "vlan_auto_revert", "to": ch["from"]})
                    except Exception as e:
                        audit({"switch": host, "port": port, "action": "vlan_auto_revert_failed", "error": str(e)})
                    refresh_switch(ch["sw"])
                t = threading.Timer(REVERT_SECONDS, revert)
                pending[cid] = {"id": cid, "switch": host, "port": port, "port_name": p.get("name"), "from": p.get("pvid"),
                                "to": vid, "deadline": time.time() + REVERT_SECONDS, "timer": t, "prev": prev, "sw": sw_cfg}
                t.start()
            else:
                return jsonify(error="Непознато действие"), 400
        except switches.SnmpError as e:
            audit({"switch": host, "port": port, "action": action, "value": body.get("value"), "error": str(e)})
            return jsonify(error=f"Суичът отказа: {e}"), 502
        audit({"switch": host, "port": port, "port_name": p.get("name"), "action": action, "value": body.get("value")})
        pl = refresh_switch(sw_cfg)
        res = {"ok": True, "port": (pl or state)["ports"].get(str(port))}
        if action == "vlan":
            res["pending"] = cid
            res["revert_in"] = REVERT_SECONDS
        return jsonify(res)

    @app.post("/api/changes/<cid>/confirm")
    def confirm_change(cid):
        ch = pending.pop(cid, None)
        if not ch:
            return jsonify(error="Няма такава чакаща промяна (вероятно вече е върната)"), 404
        ch["timer"].cancel()
        audit({"switch": ch["switch"], "port": ch["port"], "action": "vlan_confirmed", "value": ch["to"]})
        return jsonify(ok=True)

    @app.post("/api/changes/<cid>/revert")
    def revert_change(cid):
        ch = pending.get(cid)
        if not ch:
            return jsonify(error="Няма такава чакаща промяна"), 404
        ch["timer"].cancel()
        ch["timer"].function()
        return jsonify(ok=True)

    @app.get("/api/audit")
    def get_audit():
        if not audit_file.exists():
            return jsonify([])
        lines = audit_file.read_text(encoding="utf-8").splitlines()[-200:]
        return jsonify([json.loads(x) for x in reversed(lines) if x.strip()])

    # ================================================================ map editing
    @app.get("/api/map")
    def get_map():
        return jsonify(store.snapshot())

    @app.patch("/api/nodes/<nid>")
    def patch_node(nid):
        if nid not in store.data["nodes"]:
            return jsonify(error="not found"), 404
        return jsonify(store.update_node(nid, request.get_json(force=True) or {}))

    @app.post("/api/nodes")
    def add_node():
        return jsonify(store.add_node(request.get_json(force=True) or {}))

    @app.delete("/api/nodes/<nid>")
    def del_node(nid):
        store.delete_node(nid)
        return jsonify(ok=True)

    @app.delete("/api/offline")
    def del_offline():
        return jsonify(removed=store.delete_offline())

    @app.post("/api/positions")
    def positions():
        store.set_positions(request.get_json(force=True) or {})
        return jsonify(ok=True)

    @app.post("/api/edges")
    def add_edge():
        return jsonify(store.add_edge(request.get_json(force=True)))

    @app.patch("/api/edges/<eid>")
    def patch_edge(eid):
        e = store.update_edge(eid, request.get_json(force=True) or {})
        return (jsonify(e), 200) if e else (jsonify(error="not found"), 404)

    @app.delete("/api/edges/<eid>")
    def del_edge(eid):
        store.delete_edge(eid)
        return jsonify(ok=True)

    @app.post("/api/scan")
    def post_scan():
        body = request.get_json(force=True, silent=True) or {}
        ok = start_scan(bool(body.get("deep")), body.get("ips"))
        return (jsonify(ok=True), 202) if ok else (jsonify(error="Вече тече сканиране"), 409)

    @app.get("/api/scan")
    def scan_status():
        with job.lock:
            return jsonify(job.state)

    @app.get("/api/export")
    def export():
        return Response(json.dumps(store.snapshot(), ensure_ascii=False, indent=1), mimetype="application/json",
                        headers={"Content-Disposition": f"attachment; filename=netmap-{time.strftime('%Y%m%d-%H%M')}.json"})

    @app.post("/api/import")
    def import_():
        try:
            store.replace(request.get_json(force=True))
        except ValueError as e:
            return jsonify(error=str(e)), 400
        return jsonify(ok=True)

    app.config["start_scan"] = start_scan
    return app

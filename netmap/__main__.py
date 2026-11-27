"""NetMap - scan the local network and draw an editable topology map.

    python -m netmap                      # web UI on http://127.0.0.1:8088
    python -m netmap --scan               # start a quick scan right after launch
    python -m netmap --scan-only --deep   # CLI: scan, save map, print a table, exit
"""
from __future__ import annotations

import argparse
import os
import sys
import tomllib
import webbrowser
from pathlib import Path

from . import __version__, sysinfo


def load_config(path: str | None) -> dict:
    p = Path(path) if path else Path("config.toml")
    if p.exists():
        with open(p, "rb") as f:
            try:
                cfg = tomllib.load(f)
            except tomllib.TOMLDecodeError as e:
                sys.exit(f"Грешка в {p.resolve()}: {e}\n(провери реда; текстови редове трябва да започват с #)")
        cfg["_config_path"] = str(p.resolve())
        return cfg
    if Path("config.toml.txt").exists():
        print("⚠  Има config.toml.txt — преименувай го на config.toml (Windows е добавил .txt).", file=sys.stderr)
    print(f"⚠  Няма config.toml в {Path.cwd()} — работя с настройки по подразбиране.", file=sys.stderr)
    return {"_config_path": None}


def main():
    ap = argparse.ArgumentParser(prog="netmap", description="Network scanner + editable topology map")
    ap.add_argument("-c", "--config", help="config.toml (default ./config.toml)")
    ap.add_argument("--host", help="listen address (default 127.0.0.1)")
    ap.add_argument("--port", type=int, help="port (default 8088)")
    ap.add_argument("--subnet", action="append", help="subnet to scan, can repeat (default: auto-detect)")
    ap.add_argument("--data", help="map file (default data/map.json)")
    ap.add_argument("--scan", action="store_true", help="start a scan on launch")
    ap.add_argument("--deep", action="store_true", help="deep scan: ports, service versions, OS")
    ap.add_argument("--scan-only", action="store_true", help="scan, save and exit (no web UI)")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args()

    cfg = load_config(a.config)
    if a.subnet:
        cfg["subnets"] = a.subnet
    if a.data:
        cfg["data_file"] = a.data
    host = a.host or os.environ.get("NETMAP_HOST") or cfg.get("host", "127.0.0.1")
    port = a.port or int(os.environ.get("NETMAP_PORT") or cfg.get("port", 8088))

    if not sysinfo.is_admin():
        print("⚠  Не е стартирано като администратор/root: няма да има MAC адреси от ARP и OS fingerprint.\n"
              "   Windows: пусни терминала 'Run as administrator'. Linux: sudo.", file=sys.stderr)

    if a.scan_only:
        from .scan import run_scan
        from .store import Store
        from .settings import Settings
        cfg = Settings(Path(cfg.get("data_file", "data/map.json")).parent).effective(cfg)
        res = run_scan(cfg, deep=a.deep, progress=lambda m, p: print(f"[{p:3.0f}%] {m}"))
        Store(cfg.get("data_file", "data/map.json")).merge_scan(res)
        print(f"\n{'IP':<16}{'MAC':<19}{'Тип':<11}{'Връзка':<9}Име / производител")
        for h in sorted(res["hosts"], key=lambda h: tuple(int(x) for x in (h.get("ip") or "999.0.0.0").split("."))):
            name = (h.get("names") or [None])[0] or h.get("vendor") or ""
            print(f"{h.get('ip') or '-':<16}{(h.get('mac') or '-'):<19}{h.get('type', ''):<11}{h.get('link', ''):<9}{name}")
        return

    from .server import create_app
    app = create_app(cfg)
    if a.scan:
        app.config["start_scan"](a.deep, None)
    url = f"http://{'127.0.0.1' if host in ('0.0.0.0', '::') else host}:{port}"
    print(f"NetMap {__version__} → {url}")
    if not a.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        from waitress import serve
        serve(app, host=host, port=port, threads=8)
    except ImportError:
        app.run(host=host, port=port, threaded=True)


if __name__ == "__main__":
    main()

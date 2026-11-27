"""Settings edited in the web UI (setup wizard / ⚙). Stored in data/settings.json next to the map.
config.toml still works and is used as the default for anything the UI has not set."""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import secrets
import threading
from pathlib import Path

SECRET_FIELDS = {("proxmox", "token"), ("switches", "community"), ("switches", "write_community"),
                 ("switches", "auth_pass"), ("switches", "priv_pass"), ("peers", "token")}
MASK = "••••••"
EDITABLE = ("subnets", "proxmox", "switches", "peers", "auto_scan_minutes", "auto_scan_deep", "api_token", "top_ports")


class Settings:
    def __init__(self, data_dir: str | Path):
        self.dir = Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "settings.json"
        self.lock = threading.RLock()
        self.data = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}
        kf = self.dir / "secret.key"
        if not kf.exists():
            kf.write_text(secrets.token_hex(32))
            try:
                os.chmod(kf, 0o600)
            except OSError:
                pass
        self.secret_key = kf.read_text().strip()
        if not self.data.get("api_token"):
            self.data["api_token"] = secrets.token_urlsafe(18)
            self.save()

    def save(self):
        with self.lock:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=1), encoding="utf-8")
            os.replace(tmp, self.path)
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    # ---------------------------------------------------------------- password
    @property
    def has_password(self) -> bool:
        return bool(self.data.get("password_hash"))

    def set_password(self, pw: str):
        salt = secrets.token_bytes(16)
        self.data["password_salt"] = salt.hex()
        self.data["password_hash"] = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 300_000).hex()
        self.save()

    def check_password(self, pw: str) -> bool:
        if not self.has_password:
            return False
        h = hashlib.pbkdf2_hmac("sha256", (pw or "").encode(), bytes.fromhex(self.data["password_salt"]), 300_000).hex()
        return hmac.compare_digest(h, self.data["password_hash"])

    # ---------------------------------------------------------------- config
    @property
    def setup_done(self) -> bool:
        return bool(self.data.get("setup_done"))

    def effective(self, toml_cfg: dict) -> dict:
        cfg = dict(toml_cfg)
        for k in EDITABLE:
            if k in self.data and self.data[k] not in (None, ""):
                cfg[k] = copy.deepcopy(self.data[k])
        return cfg

    def public(self, toml_cfg: dict) -> dict:
        """Settings for the UI with secrets masked."""
        cfg = self.effective(toml_cfg)
        out = {k: copy.deepcopy(cfg.get(k)) for k in EDITABLE}
        for sect, field in SECRET_FIELDS:
            v = out.get(sect)
            for item in (v if isinstance(v, list) else [v] if isinstance(v, dict) else []):
                if item.get(field):
                    item[field] = MASK
        out["has_password"] = self.has_password
        out["setup_done"] = self.setup_done
        return out

    def update(self, patch: dict, toml_cfg: dict):
        """Apply settings from the UI. A masked/empty secret keeps the stored value."""
        with self.lock:
            cur = self.effective(toml_cfg)
            for k in EDITABLE:
                if k not in patch:
                    continue
                v = copy.deepcopy(patch[k])
                if k in ("switches", "peers"):
                    old = {(i.get("host") or i.get("url")): i for i in (cur.get(k) or [])}
                    clean = []
                    for item in v or []:
                        key = item.get("host") or item.get("url")
                        if not key:
                            continue
                        prev = old.get(key, {})
                        for sect, field in SECRET_FIELDS:
                            if sect == k and item.get(field) in (MASK, None, ""):
                                if prev.get(field):
                                    item[field] = prev[field]
                                else:
                                    item.pop(field, None)
                        clean.append(item)
                    v = clean
                elif k == "proxmox":
                    v = v or {}
                    if v.get("token") in (MASK, None, ""):
                        if (cur.get("proxmox") or {}).get("token"):
                            v["token"] = cur["proxmox"]["token"]
                        else:
                            v.pop("token", None)
                elif k == "subnets":
                    v = [x.strip() for x in (v or []) if x and x.strip()]
                elif k in ("auto_scan_minutes", "top_ports"):
                    v = int(v or 0)
                self.data[k] = v
            if patch.get("password"):
                self.set_password(patch["password"])
            if patch.get("finish_setup"):
                self.data["setup_done"] = True
            self.save()

/* NetMap: setup wizard / settings, managed-switch ports, pending VLAN changes. Shares globals with app.js. */
"use strict";

let SWITCHES = {};       // host -> poll state (+ local, writable)
const MASK = "••••••";

async function loadSwitches() {
  try { (await api("GET", "/api/switches")).forEach((s) => (SWITCHES[s.host] = s)); } catch (e) { /* no switches */ }
}

// ============================================================== setup wizard / settings
async function openSettings(setup) {
  const S = await api("GET", "/api/settings");
  INFO = await api("GET", "/api/info").catch(() => INFO);
  const detected = INFO?.detected_subnets || [];
  const current = S.subnets && S.subnets.length ? S.subnets : detected;
  const extra = current.filter((x) => !detected.includes(x));
  const box = $("#modalBox");
  box.innerHTML = `
    <h2>${setup ? "👋 Добре дошъл в NetMap" : "⚙ Настройки"}</h2>
    ${setup ? `<p class="muted">Няколко настройки и започваме. Всичко може да се промени после от ⚙.</p>` : ""}
    ${!INFO?.host?.admin ? `<div class="warn">⚠ Скенерът не работи с администраторски права — няма да има MAC адреси.</div>` : ""}

    <h3>1. Парола за достъп</h3>
    <p class="muted">${S.has_password ? "Има зададена парола. Попълни само ако искаш да я смениш." :
      "Препоръчително: без парола всеки в мрежата може да вижда и редактира картата. Управлението на портове на суичове изисква парола."}</p>
    <div class="field"><label>Парола</label><input type="password" id="s_pw" autocomplete="new-password" placeholder="мин. 6 символа"></div>
    <div class="field"><label>Повтори</label><input type="password" id="s_pw2" autocomplete="new-password"></div>

    <h3>2. Кои мрежи да сканира</h3>
    ${detected.map((n) => `<label class="chk2"><input type="checkbox" class="s_net" value="${esc(n)}" ${current.includes(n) ? "checked" : ""}> <span class="mono">${esc(n)}</span> <span class="muted">(открита автоматично)</span></label>`).join("") || '<p class="muted">Не е открита мрежа автоматично.</p>'}
    <div class="field"><label>Още мрежи</label><input id="s_extra" class="mono" value="${esc(extra.join(", "))}" placeholder="напр. 192.168.20.0/24, 10.0.0.0/24"></div>

    <h3>3. Автоматично сканиране</h3>
    <div class="field"><label>На всеки</label><select id="s_auto">
      ${[[0, "изключено"], [15, "15 минути"], [30, "30 минути"], [60, "1 час"], [360, "6 часа"], [1440, "24 часа"]].map(([v, t]) => opt(v, t, +(S.auto_scan_minutes || (setup ? 30 : 0)) === v)).join("")}
    </select></div>
    <label class="chk2"><input type="checkbox" id="s_autodeep" ${S.auto_scan_deep ? "checked" : ""}> автоматичното сканиране да е дълбоко (портове, версии — по-бавно)</label>

    <h3>4. Управляеми суичове (SNMP) <span class="muted" style="text-transform:none">— по желание</span></h3>
    <p class="muted">Показва на кой порт и в кой VLAN е всяко устройство, и позволява управление на портовете.
      На суича включи SNMP (v2c community или v3 потребител). Неуправляемите суичове нямат SNMP.</p>
    ${INFO && !INFO.snmp_tools ? `<div class="warn">⚠ На тази машина липсват SNMP инструментите (net-snmp). В Docker версията са включени.</div>` : ""}
    <div id="s_switches"></div>
    <button id="s_addsw" type="button">➕ Добави суич</button>

    <h3>5. Proxmox <span class="muted" style="text-transform:none">— по желание</span></h3>
    <div class="field"><label>URL</label><input id="s_pve_url" value="${esc(S.proxmox?.url || "")}" placeholder="https://192.168.1.10:8006"></div>
    <div class="field"><label>API токен</label><input id="s_pve_tok" value="${esc(S.proxmox?.token || "")}" placeholder="user@pve!netmap=xxxxxxxx-…"></div>
    <label class="chk2"><input type="checkbox" id="s_pve_ssl" ${S.proxmox?.verify_ssl ? "checked" : ""}> проверявай SSL сертификата</label>

    <h3>6. Други NetMap скенери <span class="muted" style="text-transform:none">— по желание</span></h3>
    <p class="muted">Картата им се слива с тази. Токенът на <b>този</b> скенер (за да го добавиш другаде):
      <span class="mono">${esc(S.api_token || "")}</span></p>
    <div id="s_peers"></div>
    <button id="s_addpeer" type="button">➕ Добави скенер</button>

    <div class="actions" style="margin-top:20px;justify-content:flex-end">
      ${setup ? `<button id="s_skip">Пропусни</button>` : `<button id="s_cancel">Отказ</button>`}
      <button id="s_save" class="primary">${setup ? "Запази и сканирай" : "Запази"}</button>
    </div>
    <div id="s_err" class="warn hidden"></div>`;

  const swBox = $("#s_switches"), peerBox = $("#s_peers");
  const addSwitch = (sw = {}) => {
    const d = document.createElement("div");
    d.className = "rowcard";
    d.innerHTML = `
      <div class="field"><label>IP на суича</label><input class="sw_host mono" value="${esc(sw.host || "")}" placeholder="192.168.1.2"></div>
      <div class="field"><label>Име</label><input class="sw_name" value="${esc(sw.name || "")}" placeholder="по желание"></div>
      <div class="field"><label>SNMP версия</label><select class="sw_ver">${opt("2c", "v2c (community)", String(sw.version || "2c") !== "3")}${opt("3", "v3 (потребител, криптиране)", String(sw.version) === "3")}</select></div>
      <div class="v2"><div class="field"><label>Community (четене)</label><input class="sw_comm" value="${esc(sw.community || "")}" placeholder="public"></div>
        <div class="field"><label>Community (запис)</label><input class="sw_wcomm" value="${esc(sw.write_community || "")}" placeholder="само ако е различна"></div></div>
      <div class="v3"><div class="field"><label>Потребител</label><input class="sw_user" value="${esc(sw.user || "")}"></div>
        <div class="field"><label>Auth парола / протокол</label><div style="display:flex;gap:6px"><input class="sw_apass" value="${esc(sw.auth_pass || "")}"><select class="sw_aproto">${["SHA", "SHA-256", "MD5"].map((x) => opt(x, x, (sw.auth_proto || "SHA") === x)).join("")}</select></div></div>
        <div class="field"><label>Priv парола / протокол</label><div style="display:flex;gap:6px"><input class="sw_ppass" value="${esc(sw.priv_pass || "")}"><select class="sw_pproto">${["AES", "DES"].map((x) => opt(x, x, (sw.priv_proto || "AES") === x)).join("")}</select></div></div></div>
      <label class="chk2"><input type="checkbox" class="sw_write" ${sw.allow_write ? "checked" : ""}> разреши управление на портовете от NetMap</label>
      <div class="actions"><button type="button" class="sw_test">🔌 Тест</button><button type="button" class="sw_del danger">🗑 Премахни</button><span class="sw_res muted"></span></div>`;
    const sync = () => { const v3 = d.querySelector(".sw_ver").value === "3"; d.querySelector(".v2").classList.toggle("hidden", v3); d.querySelector(".v3").classList.toggle("hidden", !v3); };
    d.querySelector(".sw_ver").onchange = sync; sync();
    d.querySelector(".sw_del").onclick = () => d.remove();
    d.querySelector(".sw_test").onclick = async () => {
      const res = d.querySelector(".sw_res"); res.textContent = "проверявам…";
      const r = await api("POST", "/api/test-switch", readSwitch(d)).catch((e) => ({ ok: false, error: e.message }));
      res.innerHTML = r.ok ? `<span class="badge on">✔ ${esc(r.name)}</span> ${r.ports} порта, ${r.macs} MAC-а, VLAN-и: ${esc(Object.keys(r.vlans).join(", ") || "—")}${r.qbridge ? "" : " (без VLAN информация)"}`
        : `<span class="badge off">✖</span> ${esc(r.error)}`;
    };
    swBox.appendChild(d);
  };
  const addPeer = (p = {}) => {
    const d = document.createElement("div");
    d.className = "rowcard";
    d.innerHTML = `<div class="field"><label>Име</label><input class="p_name" value="${esc(p.name || "")}" placeholder="docker01"></div>
      <div class="field"><label>Адрес</label><input class="p_url mono" value="${esc(p.url || "")}" placeholder="http://192.168.1.20:8088"></div>
      <div class="field"><label>Токен</label><input class="p_tok mono" value="${esc(p.token || "")}"></div>
      <div class="actions"><button type="button" class="danger p_del">🗑 Премахни</button></div>`;
    d.querySelector(".p_del").onclick = () => d.remove();
    peerBox.appendChild(d);
  };
  (S.switches || []).forEach(addSwitch);
  (S.peers || []).forEach(addPeer);
  $("#s_addsw").onclick = () => addSwitch();
  $("#s_addpeer").onclick = () => addPeer();

  const close = () => $("#modal").classList.add("hidden");
  const save = async (finish) => {
    const pw = $("#s_pw").value, pw2 = $("#s_pw2").value, err = $("#s_err");
    if (pw && pw !== pw2) { err.textContent = "Паролите не съвпадат"; err.classList.remove("hidden"); return; }
    const nets = [...document.querySelectorAll(".s_net:checked")].map((x) => x.value)
      .concat($("#s_extra").value.split(/[,\s]+/).map((x) => x.trim()).filter(Boolean));
    const body = {
      subnets: nets, auto_scan_minutes: +$("#s_auto").value, auto_scan_deep: $("#s_autodeep").checked,
      switches: [...swBox.children].map(readSwitch).filter((s) => s.host),
      peers: [...peerBox.children].map((d) => ({ name: d.querySelector(".p_name").value.trim(), url: d.querySelector(".p_url").value.trim(), token: d.querySelector(".p_tok").value.trim() })).filter((p) => p.url),
      proxmox: { url: $("#s_pve_url").value.trim(), token: $("#s_pve_tok").value.trim(), verify_ssl: $("#s_pve_ssl").checked },
    };
    if (pw) body.password = pw;
    if (finish) body.finish_setup = true;
    try {
      await api("POST", "/api/settings", body);
      close();
      INFO = await api("GET", "/api/info").catch(() => INFO);
      $("#btnLogout").classList.toggle("hidden", !INFO?.has_password);
      if (finish) pollScan();
      renderSide();
    } catch (e) { err.textContent = e.message; err.classList.remove("hidden"); }
  };
  $("#s_save").onclick = () => save(setup);
  if ($("#s_cancel")) $("#s_cancel").onclick = close;
  if ($("#s_skip")) $("#s_skip").onclick = () => save(true);
  $("#modal").classList.remove("hidden");
}

function readSwitch(d) {
  const q = (c) => d.querySelector(c).value.trim();
  const v3 = q(".sw_ver") === "3";
  const sw = { host: q(".sw_host"), name: q(".sw_name"), version: v3 ? "3" : "2c", allow_write: d.querySelector(".sw_write").checked };
  if (v3) Object.assign(sw, { user: q(".sw_user"), auth_pass: q(".sw_apass"), auth_proto: q(".sw_aproto"), priv_pass: q(".sw_ppass"), priv_proto: q(".sw_pproto") });
  else Object.assign(sw, { community: q(".sw_comm") || "public", write_community: q(".sw_wcomm") });
  return sw;
}

// ============================================================== switch ports in the side panel
function portStatus(p) {
  if (p.admin === "down") return '<span class="dot off" title="изключен от администратор"></span>';
  return `<span class="dot ${p.oper === "up" ? "on" : "idle"}" title="${p.oper === "up" ? "има връзка" : "няма връзка"}"></span>`;
}
function vlanText(sw, p) {
  const name = (v) => { const n = (sw.vlans || {})[String(v)]; return n && n !== `VLAN ${v}` ? `${v} ${n}` : `${v}`; };
  const u = p.pvid ? name(p.pvid) : (p.untagged || []).map(name).join(", ");
  return `${esc(u || "—")}${(p.tagged || []).length ? ` <span class="muted" title="tagged">+${esc(p.tagged.join(","))}</span>` : ""}`;
}
function devicesOnPort(host, port) {
  return Object.values(MAP.nodes).filter((x) => { const sp = (x.auto || {}).sw_port; return sp && sp.switch === host && sp.port === port; });
}

function switchSectionHtml(n) {
  const a = n.auto || {};
  if (a.switch_info) {
    const sw = SWITCHES[a.switch_info.host];
    if (!sw) return `<h3>Портове</h3><p class="muted">Още няма данни — пусни сканиране.</p>`;
    if (sw.error && !Object.keys(sw.ports || {}).length) return `<h3>Портове</h3><div class="warn">⚠ ${esc(sw.error)}</div>`;
    const rows = Object.values(sw.ports).map((p) => {
      const devs = devicesOnPort(sw.host, p.port);
      const prot = (sw.protected || {})[String(p.port)];
      return `<tr class="prow" data-port="${p.port}">
        <td>${portStatus(p)} <b>${esc(p.name)}</b>${p.alias ? `<div class="muted">${esc(p.alias)}</div>` : ""}</td>
        <td>${vlanText(sw, p)}</td><td>${esc(p.speed ? (p.speed >= 1000 ? p.speed / 1000 + "G" : p.speed + "M") : "")}</td>
        <td>${p.poe ? (p.poe.delivering ? "⚡" : p.poe.enabled ? '<span class="muted">⚡</span>' : '<span class="muted">✕</span>') : ""}</td>
        <td>${devs.length ? devs.map((d) => `<a href="#" class="devlink" data-id="${esc(d.id)}">${TYPES[typeOf(d)][0]}</a>`).join("") : (p.macs || []).length ? `<span class="muted">${p.macs.length}</span>` : ""}${prot ? ` <span title="${esc(prot)}">🔒</span>` : ""}</td></tr>
        <tr class="pactions hidden" data-for="${p.port}"><td colspan="5">${portActionsHtml(sw, p)}</td></tr>`;
    }).join("");
    return `<h3>Портове на суича ${sw.managed_by ? `<span class="muted" style="text-transform:none">(управлява се от ${esc(sw.managed_by)})</span>` : ""}</h3>
      <p class="muted">${esc(sw.descr || "")} · обновено ${esc(sw.polled || "")}</p>
      <table class="ports swports"><tr><th>Порт</th><th>VLAN</th><th>Скорост</th><th>PoE</th><th>Устр.</th></tr>${rows}</table>
      <p class="muted">Кликни ред за управление на порта.</p>`;
  }
  if (a.sw_port) {
    const sw = SWITCHES[a.sw_port.switch];
    const p = sw && sw.ports[String(a.sw_port.port)];
    const swNode = Object.values(MAP.nodes).find((x) => (x.auto || {}).switch_info?.host === a.sw_port.switch);
    if (!p) return `<h3>Порт на суича</h3><p>${esc(a.link_label || a.sw_port.port_name || "")}</p>`;
    return `<h3>Порт на суича</h3>
      <table class="kv"><tr><td>Суич</td><td><a href="#" class="devlink" data-id="${esc(swNode?.id || "")}">${esc(sw.name)}</a></td></tr>
      <tr><td>Порт</td><td>${portStatus(p)} <b>${esc(p.name)}</b> ${p.alias ? `<span class="muted">${esc(p.alias)}</span>` : ""}</td></tr>
      <tr><td>VLAN</td><td>${vlanText(sw, p)}</td></tr>
      ${p.speed ? `<tr><td>Скорост</td><td>${p.speed >= 1000 ? p.speed / 1000 + " Gbps" : p.speed + " Mbps"}</td></tr>` : ""}
      ${p.poe ? `<tr><td>PoE</td><td>${p.poe.delivering ? "⚡ захранва" : p.poe.enabled ? "включено, не захранва" : "изключено"}</td></tr>` : ""}
      ${a.uplink_ref && a.link_label === "" ? `<tr><td>Бележка</td><td class="muted">свързано зад друго устройство на този порт</td></tr>` : ""}
      </table>${a.link_label !== "" ? portActionsHtml(sw, p) : ""}`;
  }
  return "";
}

function portActionsHtml(sw, p) {
  const prot = (sw.protected || {})[String(p.port)];
  if (!sw.local) return `<p class="muted">Управлява се от ${esc(sw.managed_by || "друг скенер")}.</p>`;
  if (!sw.writable) return `<p class="muted">Управлението не е разрешено (⚙ Настройки → Суичове → „разреши управление“).</p>`;
  if (!INFO?.has_password) return `<p class="muted">Управлението изисква парола за NetMap (⚙ Настройки).</p>`;
  const dis = prot ? "disabled" : "";
  const vlans = Object.entries(sw.vlans || {}).map(([v, n]) => opt(v, `${v} ${n}`, +v === p.pvid)).join("");
  return `<div class="portact" data-host="${esc(sw.host)}" data-port="${p.port}">
    ${prot ? `<div class="muted">🔒 Защитен: ${esc(prot)} — позволено е само описанието.</div>` : ""}
    <div class="actions">
      <button class="pa" data-a="${p.admin === "down" ? "enable" : "disable"}" ${dis}>${p.admin === "down" ? "⏵ Включи порта" : "⏻ Изключи порта"}</button>
      ${p.poe ? `<button class="pa" data-a="poe_cycle" ${dis}>⚡ Рестарт по PoE</button>
        <button class="pa" data-a="${p.poe.enabled ? "poe_off" : "poe_on"}" ${dis}>${p.poe.enabled ? "PoE изкл." : "PoE вкл."}</button>` : ""}
    </div>
    ${sw.qbridge ? `<div class="actions"><select class="pa_vlan" ${dis}>${vlans}</select><button class="pa" data-a="vlan" ${dis}>Смени VLAN</button></div>` : ""}
    <div class="actions"><input class="pa_alias" value="${esc(p.alias || "")}" placeholder="описание на порта" style="flex:1"><button class="pa" data-a="alias">✎ Запиши</button></div>
  </div>`;
}

function bindSwitchSection() {
  const side = $("#side");
  side.querySelectorAll(".devlink").forEach((el) => (el.onclick = (e) => { e.preventDefault(); if (el.dataset.id) focusNode(el.dataset.id); }));
  side.querySelectorAll(".prow").forEach((el) => (el.onclick = () => side.querySelector(`.pactions[data-for="${el.dataset.port}"]`)?.classList.toggle("hidden")));
  side.querySelectorAll(".portact .pa").forEach((b) => (b.onclick = () => {
    const box = b.closest(".portact");
    const action = b.dataset.a;
    let value;
    if (action === "vlan") value = box.querySelector(".pa_vlan").value;
    if (action === "alias") value = box.querySelector(".pa_alias").value;
    portAction(box.dataset.host, +box.dataset.port, action, value);
  }));
}

const ACTION_TEXT = {
  disable: "Изключване на порта — устройството на него губи връзка.", enable: "Включване на порта.",
  poe_cycle: "Рестарт по PoE — захранването спира за 5 секунди.", poe_off: "Спиране на PoE захранването.", poe_on: "Пускане на PoE захранването.",
};
async function portAction(host, port, action, value) {
  const sw = SWITCHES[host], p = sw.ports[String(port)];
  if (action === "vlan") {
    if (+value === p.pvid) return;
    if (!confirm(`Смяна на VLAN на ${p.name}: ${p.pvid} → ${value}.\n\nАко не потвърдиш до 60 секунди, промяната се връща автоматично.`)) return;
  } else if (ACTION_TEXT[action] && !confirm(`${sw.name} · ${p.name}\n\n${ACTION_TEXT[action]}\nПродължавам?`)) return;
  try {
    const r = await api("POST", `/api/switches/${encodeURIComponent(host)}/ports/${port}`, { action, value });
    if (r.port) SWITCHES[host].ports[String(port)] = r.port;
    if (r.pending) showPending({ id: r.pending, switch: host, port, port_name: p.name, from: p.pvid, to: +value, deadline: Date.now() / 1000 + r.revert_in });
    renderSide();
  } catch (e) { alertErr(e); }
}

// ============================================================== pending VLAN changes (auto-revert)
const PENDING = {};
function showPending(ch) {
  PENDING[ch.id] = ch;
  drawPending();
  if (!showPending.timer) showPending.timer = setInterval(drawPending, 1000);
}
function drawPending() {
  const bar = $("#pendingBar");
  const items = Object.values(PENDING);
  if (!items.length) { bar.innerHTML = ""; clearInterval(showPending.timer); showPending.timer = null; return; }
  bar.innerHTML = items.map((c) => {
    const left = Math.max(0, Math.round(c.deadline - Date.now() / 1000));
    if (!left) setTimeout(async () => { delete PENDING[c.id]; drawPending(); await loadSwitches(); renderSide(); }, 1500);
    return `<div class="pending"><b>${esc(c.port_name || "порт " + c.port)}</b>: VLAN ${esc(c.from)} → ${esc(c.to)}.
      ${left ? `Връща се автоматично след <b>${left} s</b>.` : "Връщам…"}
      <button data-c="${c.id}" class="pc_ok primary">✔ Потвърди</button><button data-c="${c.id}" class="pc_back">↶ Върни сега</button></div>`;
  }).join("");
  bar.querySelectorAll(".pc_ok").forEach((b) => (b.onclick = async () => {
    try { await api("POST", `/api/changes/${b.dataset.c}/confirm`); } catch (e) { alertErr(e); }
    delete PENDING[b.dataset.c]; drawPending();
  }));
  bar.querySelectorAll(".pc_back").forEach((b) => (b.onclick = async () => {
    try { await api("POST", `/api/changes/${b.dataset.c}/revert`); } catch (e) { alertErr(e); }
    delete PENDING[b.dataset.c]; drawPending(); await loadSwitches(); renderSide();
  }));
}

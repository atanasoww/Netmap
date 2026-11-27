/* NetMap front-end: Cytoscape map + editor panel. */
"use strict";

const TYPES = {
  internet: ["🌐", "Интернет", "#e5e7eb"], router: ["📡", "Рутер", "#f59e0b"], firewall: ["🛡️", "Защитна стена", "#f97316"],
  switch: ["🔀", "Суич", "#22d3ee"], ap: ["📶", "Wi-Fi точка", "#38bdf8"], hypervisor: ["🖥️", "Хипервайзор", "#a78bfa"],
  server: ["🗄️", "Сървър", "#8b5cf6"], vm: ["📦", "VM / контейнер", "#c4b5fd"], nas: ["💾", "NAS", "#818cf8"],
  pc: ["🖥️", "Компютър", "#60a5fa"], laptop: ["💻", "Лаптоп", "#60a5fa"], phone: ["📱", "Телефон", "#34d399"],
  tablet: ["📱", "Таблет", "#34d399"], tv: ["📺", "TV / дисплей", "#f472b6"], speaker: ["🔊", "Колона", "#f472b6"],
  console: ["🎮", "Конзола", "#f472b6"], camera: ["📷", "Камера", "#facc15"], printer: ["🖨️", "Принтер", "#94a3b8"],
  iot: ["💡", "IoT / смарт", "#fde047"], unknown: ["❔", "Неизвестно", "#6b7280"],
};
const LINKS = { lan: "LAN (кабел)", wifi: "Wi-Fi", virtual: "Виртуална", wan: "WAN", vpn: "VPN", unknown: "Неизвестна" };
const LINK_STYLE = {
  lan: ["#60a5fa", "solid", 2], wifi: ["#f59e0b", "dashed", 2], virtual: ["#a78bfa", "dotted", 3],
  wan: ["#e5e7eb", "solid", 4], vpn: ["#10b981", "dashed", 2], unknown: ["#6b7280", "dotted", 2],
};
const WEB_PORTS = { 80: "http", 443: "https", 8006: "https", 5000: "http", 5001: "https", 8080: "http", 8443: "https", 9443: "https", 3000: "http", 9090: "http" };

let MAP = null, INFO = null, cy = null, selected = null, mode = null, modeSource = null, pollTimer = null;
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// ------------------------------------------------------------------ api
async function api(method, url, body) {
  const r = await fetch(url, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json().catch(() => ({}));
  if (r.status === 401 && j.login) { location.href = "/login"; throw new Error("Нужен е вход"); }
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}

// ------------------------------------------------------------------ effective values (user override ?? auto)
const N = (id) => MAP.nodes[id];
function eff(n, k) { return n.user && n.user[k] !== undefined ? n.user[k] : (n.auto || {})[k]; }
function uplinkOf(n) {
  if (n.user && n.user.uplink !== undefined) return n.user.uplink || null; // "" = explicitly none
  return (n.auto || {}).uplink || null;
}
function linkOf(n) {
  if (n.user && n.user.link) return n.user.link;
  if (uplinkOf(n) === "internet") return "wan";
  return (n.auto || {}).link || "unknown";
}
// Name shown everywhere: the user's name, else a real device name, else the device type ("Камера").
function labelOf(n) {
  if (n.user && n.user.label) return n.user.label;
  const a = n.auto || {};
  if (a.has_name === false) return TYPES[typeOf(n)][1];
  return a.label || a.ip || n.id;
}
// Box on the map: "Name (aa:bb:cc:dd:ee:ff)" + IP on the second line
function boxLabel(n) {
  const mac = eff(n, "mac"), ip = ipOf(n);
  return `${TYPES[typeOf(n)][0]} ${labelOf(n)}${mac ? ` (${mac})` : ""}${ip && ip !== labelOf(n) ? "\n" + ip : ""}`;
}
function typeOf(n) { return TYPES[eff(n, "type")] ? eff(n, "type") : "unknown"; }
function ipOf(n) { return eff(n, "ip") || ""; }
function isVisible(n) {
  if (!$("#showOffline").checked && !n.online) return false;
  if (!$("#showHidden").checked && n.user && n.user.hidden) return false;
  return true;
}
function searchBlob(n) {
  const a = n.auto || {};
  return [labelOf(n), ipOf(n), eff(n, "mac"), a.vendor, (a.names || []).join(" "), a.os, a.smb_os, n.user.notes, n.user.location,
    (n.user.tags || []).join(" "), (a.ports || []).map((p) => `${p.port} ${p.product || ""} ${p.version || ""}`).join(" ")].join(" ").toLowerCase();
}

// ------------------------------------------------------------------ build graph
// Node size is computed here (not with the deprecated `width: label`), otherwise Cytoscape skips edge geometry
// for nodes added with saved positions and the links stay invisible until something is dragged.
const _ctx = document.createElement("canvas").getContext("2d");
function boxSize(label) {
  _ctx.font = "11px system-ui, -apple-system, Segoe UI, sans-serif";
  const lines = label.split("\n");
  return { w: Math.ceil(Math.max(...lines.map((l) => _ctx.measureText(l).width))) + 24, h: lines.length * 14 + 16 };
}
function buildElements() {
  const els = [];
  const visible = new Set();
  for (const n of Object.values(MAP.nodes)) {
    if (!isVisible(n)) continue;
    visible.add(n.id);
    const t = typeOf(n);
    const ip = ipOf(n);
    els.push({
      group: "nodes",
      data: (() => { const label = boxLabel(n);
        const sz = boxSize(label); return { id: n.id, label, color: TYPES[t][2], w: sz.w, h: sz.h }; })(),
      position: n.user.pos ? { ...n.user.pos } : undefined,
      classes: [n.online ? "" : "offline", n.new ? "new" : "", n.manual ? "manual" : "", n.user.hidden ? "hiddenn" : ""].join(" "),
    });
  }
  for (const n of Object.values(MAP.nodes)) {
    const up = uplinkOf(n);
    if (!visible.has(n.id) || !up || !visible.has(up)) continue;
    const lt = linkOf(n);
    const [c, s, w] = LINK_STYLE[lt] || LINK_STYLE.unknown;
    els.push({ group: "edges", data: { id: "up~" + n.id, source: up, target: n.id, kind: "uplink", color: c, lstyle: s, width: w,
      label: n.user.port || (n.auto || {}).link_label || "" }, classes: n.user.link || (n.auto || {}).sw_port ? "" : "guess" });
  }
  for (const e of MAP.edges) {
    if (!visible.has(e.source) || !visible.has(e.target)) continue;
    const [c, s, w] = LINK_STYLE[e.type] || LINK_STYLE.lan;
    els.push({ group: "edges", data: { id: e.id, source: e.source, target: e.target, kind: "extra", color: c, lstyle: s, width: w, label: e.label || "" } });
  }
  return els;
}

function initCy() {
  cy = cytoscape({
    container: $("#cy"),
    wheelSensitivity: 0.25,
    minZoom: 0.1, maxZoom: 3,
    style: [
      { selector: "node", style: {
        shape: "round-rectangle", "background-color": "#111830", "border-width": 2, "border-color": "data(color)",
        label: "data(label)", color: "#e5e9f5", "font-size": 11, "text-wrap": "wrap", "text-max-width": 600,
        "text-valign": "center", "text-halign": "center", width: "data(w)", height: "data(h)",
        "font-family": "system-ui, Segoe UI, sans-serif" } },
      { selector: "node.offline", style: { opacity: 0.45, "border-style": "dashed" } },
      { selector: "node.hiddenn", style: { opacity: 0.3 } },
      { selector: "node.new", style: { "underlay-color": "#22c55e", "underlay-padding": 7, "underlay-opacity": 0.35, "underlay-shape": "round-rectangle" } },
      { selector: "node.manual", style: { "border-style": "double", "border-width": 4 } },
      { selector: "node:selected", style: { "overlay-color": "#4f8cff", "overlay-opacity": 0.25, "overlay-padding": 6, "border-width": 3 } },
      { selector: "node.dim", style: { opacity: 0.12 } },
      { selector: "node.match", style: { "border-width": 4, "border-color": "#ffffff" } },
      { selector: "node.src", style: { "overlay-color": "#22c55e", "overlay-opacity": 0.35, "overlay-padding": 8 } },
      { selector: "edge", style: {
        width: "data(width)", "line-color": "data(color)", "line-style": "data(lstyle)", "curve-style": "bezier",
        label: "data(label)", "font-size": 9, color: "#cbd5e1", "text-background-color": "#0b1020", "text-background-opacity": 0.85,
        "text-background-padding": 2, "text-rotation": "autorotate" } },
      { selector: "edge.guess", style: { opacity: 0.75 } },
      { selector: "edge:selected", style: { "line-color": "#ffffff", width: 4 } },
      { selector: "edge.dim", style: { opacity: 0.08 } },
    ],
    elements: [],
  });

  cy.on("tap", "node", (ev) => onNodeTap(ev.target.id()));
  cy.on("tap", "edge", (ev) => { if (!mode) select({ kind: "edge", id: ev.target.id() }); });
  cy.on("tap", (ev) => { if (ev.target === cy) { if (mode) cancelMode(); else select(null); } });
  cy.on("dragfree", "node", (ev) => savePositions(cy.nodes(":selected").union(ev.target)));
}

function render(fit = false) {
  const keepSel = selected;
  const els = buildElements();
  const want = new Map(els.map((e) => [e.data.id, e]));
  const added = [];
  cy.batch(() => {
    // 1. remove what is gone (or edges whose ends changed)
    cy.elements().forEach((ele) => {
      const w = want.get(ele.id());
      if (!w || (ele.isEdge() && (ele.source().id() !== w.data.source || ele.target().id() !== w.data.target))) ele.remove();
    });
    // 2. update existing in place, add new (nodes come first in els)
    for (const e of els) {
      const ex = cy.getElementById(e.data.id);
      if (ex.length) {
        ex.data(e.data);
        ex.classes(e.classes || "");
      } else {
        added.push(cy.add(e));
      }
    }
  });
  const newNodes = cy.collection(added).nodes();
  const unplaced = newNodes.filter((n) => !N(n.id()).user.pos);
  if (unplaced.length && unplaced.length === cy.nodes().length) {
    runLayout("tree", true);
  } else if (unplaced.length) {
    placeNear(unplaced);
    savePositions(unplaced);
  }
  if (fit) cy.fit(undefined, 40);
  applySearch();
  if (keepSel) {
    const ele = cy.getElementById(keepSel.id);
    if (ele.length) ele.select();
  }
  renderSide();
}

function placeNear(nodes) {
  const byParent = {};
  nodes.forEach((n) => {
    const up = uplinkOf(N(n.id()));
    (byParent[up || "_"] = byParent[up || "_"] || []).push(n);
  });
  for (const [pid, kids] of Object.entries(byParent)) {
    const p = cy.getElementById(pid);
    const base = p.length ? p.position() : { x: cy.extent().x1 + 120, y: cy.extent().y1 + 120 };
    const existing = p.length ? p.outgoers("node").length - kids.length : 0;
    kids.forEach((k, i) => {
      const idx = existing + i;
      const angle = Math.PI / 2 + (idx % 12) * (Math.PI / 6) * (idx % 2 ? 1 : -1) / 2;
      const r = 170 + Math.floor(idx / 12) * 90;
      k.position({ x: base.x + Math.cos(angle) * r * 1.4, y: base.y + Math.sin(angle) * r });
    });
  }
}

// Hierarchical layout that wraps many leaf devices into a grid under their parent (readable for star topologies).
function treeLayout() {
  const NW = 200, DY = 110, COLS = 4, order = { lan: 0, wan: 0, vpn: 1, virtual: 2, wifi: 3, unknown: 4 };
  const kids = {};
  cy.edges('[kind = "uplink"]').forEach((e) => (kids[e.source().id()] = kids[e.source().id()] || []).push(e.target().id()));
  const hasKids = (id) => (kids[id] || []).length > 0;
  const sortKids = (ids) => ids.sort((a, b) => (order[linkOf(N(a))] ?? 9) - (order[linkOf(N(b))] ?? 9) || ipNum(ipOf(N(a))) - ipNum(ipOf(N(b))));
  const W = {}, seen = new Set();
  function measure(id) {
    if (seen.has(id)) return 0; seen.add(id);
    const ks = kids[id] || [], br = ks.filter(hasKids), lf = ks.filter((k) => !hasKids(k));
    const w = br.reduce((s, k) => s + measure(k), 0) + Math.min(COLS, lf.length) * NW;
    return (W[id] = Math.max(NW, w));
  }
  const pos = {};
  function place(id, left, y) {
    pos[id] = { x: left + W[id] / 2, y };
    const ks = sortKids([...(kids[id] || [])]), br = ks.filter(hasKids), lf = ks.filter((k) => !hasKids(k));
    let x = left + (W[id] - (br.reduce((s, k) => s + W[k], 0) + Math.min(COLS, lf.length) * NW)) / 2;
    for (const k of br) { place(k, x, y + DY * 1.3); x += W[k]; }
    lf.forEach((k, i) => { pos[k] = { x: x + (i % COLS) * NW + NW / 2, y: y + DY * 1.3 + Math.floor(i / COLS) * DY * 0.75 + (i % 2) * 18 }; seen.add(k); });
  }
  const roots = cy.nodes().filter((n) => n.indegree(false) === 0 || !cy.edges(`[kind = "uplink"][target = "${n.id()}"]`).length);
  const main = roots.filter((n) => n.id() === "internet");
  let left = 0;
  (main.length ? main : roots.slice(0, 1)).forEach((r) => { measure(r.id()); place(r.id(), left, 0); left += W[r.id()]; });
  // anything not reachable from the internet node (no uplink) goes in a grid underneath
  const maxY = Math.max(0, ...Object.values(pos).map((p) => p.y));
  cy.nodes().filter((n) => !pos[n.id()]).forEach((n, i) => (pos[n.id()] = { x: (i % 6) * NW, y: maxY + DY * 1.6 + Math.floor(i / 6) * DY * 0.75 }));
  cy.nodes().forEach((n) => n.position(pos[n.id()]));
}

function runLayout(name, save = true) {
  let opts;
  if (name === "tree") { treeLayout(); cy.fit(undefined, 40); if (save) savePositions(cy.nodes()); return; }
  if (name === "breadthfirst") opts = { name: "breadthfirst", directed: true, roots: cy.getElementById("internet").length ? "#internet" : undefined, spacingFactor: 1.15, padding: 30, animate: false };
  else if (name === "cose") opts = { name: "cose", animate: false, nodeRepulsion: 9000, idealEdgeLength: 110, padding: 30 };
  else if (name === "concentric") {
    const depth = {};
    cy.elements().bfs({ roots: "#internet", visit: (v, e, u, i, d) => { depth[v.id()] = d; } });
    opts = { name: "concentric", concentric: (n) => 100 - (depth[n.id()] ?? 99), levelWidth: () => 1, minNodeSpacing: 30, animate: false };
  } else opts = { name: "grid", avoidOverlap: true, padding: 30, animate: false };
  cy.layout(opts).run();
  cy.fit(undefined, 40);
  if (save) savePositions(cy.nodes());
}

let posTimer = null, posQueue = {};
function savePositions(nodes) {
  nodes.forEach((n) => {
    const p = n.position();
    posQueue[n.id()] = { x: p.x, y: p.y };
    if (MAP.nodes[n.id()]) MAP.nodes[n.id()].user.pos = { x: p.x, y: p.y };
  });
  clearTimeout(posTimer);
  posTimer = setTimeout(async () => { const q = posQueue; posQueue = {}; try { await api("POST", "/api/positions", q); } catch (e) { console.error(e); } }, 400);
}

// ------------------------------------------------------------------ selection / modes
function onNodeTap(id) {
  if (mode === "connect" || mode === "extra" || mode === "attach") {
    if (!modeSource) { modeSource = id; cy.getElementById(id).addClass("src"); hint(mode === "extra" ? "Сега кликни второто устройство" : "Сега кликни към какво е свързано (uplink)"); return; }
    if (id === modeSource) return;
    const src = modeSource, m = mode;
    cancelMode();
    if (m === "extra") addExtraEdge(src, id); else setUplink(src, id);
    return;
  }
  select({ kind: "node", id });
}
function select(sel) { selected = sel; if (!sel) cy.elements().unselect(); renderSide(); }
function startMode(m, source = null) {
  cancelMode();
  mode = m; modeSource = source;
  if (source) cy.getElementById(source).addClass("src");
  $("#btnConnect").classList.toggle("active", m === "connect");
  hint(source ? (m === "extra" ? "Кликни второто устройство (Esc = отказ)" : "Кликни към какво е свързано — рутер, суич, AP, хост… (Esc = отказ)")
    : "Кликни устройството, после към какво е свързано (Esc = отказ)");
}
function cancelMode() { mode = null; modeSource = null; cy.nodes().removeClass("src"); $("#btnConnect").classList.remove("active"); hint(null); }
function hint(t) { const h = $("#hint"); if (t) { h.textContent = t; h.classList.remove("hidden"); } else h.classList.add("hidden"); }

async function patchNode(id, patch, rerender = true) {
  const n = await api("PATCH", `/api/nodes/${encodeURIComponent(id)}`, patch);
  MAP.nodes[id] = n;
  if (rerender) render();
}
async function setUplink(child, parent) { await patchNode(child, { uplink: parent }); select({ kind: "node", id: child }); }
async function addExtraEdge(a, b) {
  const e = await api("POST", "/api/edges", { source: a, target: b, type: "lan" });
  MAP.edges.push(e); render(); select({ kind: "edge", id: e.id });
}

// ------------------------------------------------------------------ side panel
function renderSide() {
  const side = $("#side");
  if (!selected) return renderOverview(side);
  if (selected.kind === "edge") return renderEdge(side);
  const n = N(selected.id);
  if (!n) { selected = null; return renderOverview(side); }
  renderNode(side, n);
}

function opt(value, text, sel) { return `<option value="${esc(value)}" ${sel ? "selected" : ""}>${esc(text)}</option>`; }

function renderNode(side, n) {
  const a = n.auto || {}, u = n.user || {}, t = typeOf(n);
  const autoUp = a.uplink ? labelOf(N(a.uplink) || { id: a.uplink, user: {}, auto: {} }) : "няма";
  const nodesSorted = Object.values(MAP.nodes).filter((x) => x.id !== n.id).sort((x, y) => labelOf(x).localeCompare(labelOf(y)));
  const upOpts = [opt("__auto", `Автоматично (${autoUp})`, u.uplink === undefined), opt("", "— няма връзка —", u.uplink === "")]
    .concat(nodesSorted.map((x) => opt(x.id, `${TYPES[typeOf(x)][0]} ${labelOf(x)} ${ipOf(x) ? "· " + ipOf(x) : ""}`, u.uplink === x.id))).join("");
  const linkGuess = (a.link && !u.link) ? `<span class="badge guess" title="Предположение по производител/тип — коригирай ако е грешно">предположение</span>` : "";
  const typeOpts = Object.entries(TYPES).map(([k, v]) => opt(k, `${v[0]} ${v[1]}`, k === t)).join("");
  const linkOpts = [opt("__auto", `Автоматично (${LINKS[a.uplink === "internet" ? "wan" : (a.link || "unknown")]})`, !u.link)]
    .concat(Object.entries(LINKS).map(([k, v]) => opt(k, v, u.link === k))).join("");

  const rows = [];
  const r = (k, v) => { if (v !== undefined && v !== null && v !== "") rows.push(`<tr><td>${k}</td><td>${v}</td></tr>`); };
  r("IP", `<span class="mono">${esc(ipOf(n))}</span>${a.ip_history ? ` <span class="muted">(преди: ${esc(a.ip_history.join(", "))})</span>` : ""}`);
  if (a.other_ips) r("Други IP", `<span class="mono">${esc(a.other_ips.join(", "))}</span>`);
  r("MAC", eff(n, "mac") ? `<span class="mono">${esc(eff(n, "mac"))}</span>` : "");
  r("Производител", esc(a.vendor));
  if (a.has_name === false && a.label && a.label !== labelOf(n)) r("Описание", esc(a.label));
  if (a.lldp) r("LLDP", esc([a.lldp.sys_name, a.lldp.sys_desc].filter(Boolean).join(" · ")));
  if (a.silent) r("Видяно", "само от суича (не отговаря на сканиране)");
  r("Имена", esc((a.names || []).join(", ")));
  if (a.os) r("ОС (nmap)", `${esc(a.os)} <span class="muted">${a.os_accuracy ?? ""}%</span>`);
  r("ОС (SMB)", esc(a.smb_os));
  if (a.netbios) r("NetBIOS", esc(`${a.netbios.name}${a.netbios.workgroup ? " / " + a.netbios.workgroup : ""}`));
  if (a.self_os) r("Скенер", esc(a.self_os) + " <span class='badge'>тук работи NetMap</span>");
  if (a.mdns) {
    r("mDNS услуги", esc(a.mdns.services.join(", ")));
    const txt = Object.entries(a.mdns.txt || {}).map(([k, v]) => `${k}=${v}`).join(", ");
    r("mDNS детайли", esc(txt));
  }
  if (a.ssdp) r("UPnP", esc([a.ssdp.friendly_name, a.ssdp.manufacturer, a.ssdp.model, a.ssdp.model_number, a.ssdp.server].filter(Boolean).join(" · ")));
  if (a.pve_guest) r("Proxmox гост", esc(`${a.pve_guest.type} ${a.pve_guest.vmid} «${a.pve_guest.name}» на ${a.pve_guest.node}${a.pve_guest.ostype ? " · " + a.pve_guest.ostype : ""}`));
  if (a.pve_node) r("Proxmox нод", esc(`${a.pve_node.name} · PVE ${a.pve_node.version || "?"}`));
  r("Последно включване", esc(a.uptime));
  r("Открито от", esc(a.seen_by ? a.seen_by : "този компютър"));
  r("Видяно за 1-ви път", esc(n.first_seen));
  r("Видяно последно", esc(n.last_seen));
  r("Дълбоко сканиране", a.deep_scanned ? esc(a.deep_scanned) : "<span class='muted'>не е правено</span>");

  const ports = (a.ports || []).map((p) => {
    const ver = [p.product, p.version, p.extra ? `(${p.extra})` : ""].filter(Boolean).join(" ");
    const more = [p.http_title ? `«${p.http_title}»` : "", p.ssl_subject || ""].filter(Boolean).join(" ");
    return `<tr><td class="mono">${p.port}/${p.proto}</td><td>${esc(p.service || "")}</td><td>${esc(ver)}${more ? `<div class="muted">${esc(more)}</div>` : ""}</td></tr>`;
  }).join("");
  const web = (a.ports || []).filter((p) => WEB_PORTS[p.port] || /http/.test(p.service || ""))
    .map((p) => { const sch = WEB_PORTS[p.port] || (/https|ssl/.test(p.service) ? "https" : "http"); return `<a class="btn" target="_blank" href="${sch}://${esc(ipOf(n))}:${p.port}/">🌐 ${p.port}</a>`; }).join("");

  side.innerHTML = `
    <h2>${TYPES[t][0]} <input class="bigname" id="f_label" value="${esc(labelOf(n))}" placeholder="${esc(a.label || "")}"></h2>
    <div style="display:flex;gap:6px;margin:6px 0 4px">
      <span class="badge ${n.online ? "on" : "off"}">${n.online ? "онлайн" : "офлайн"}</span>
      ${n.new ? '<span class="badge new">ново</span>' : ""}${n.manual ? '<span class="badge">ръчно добавено</span>' : ""}
    </div>
    <div class="field"><label>Тип</label><select id="f_type">${typeOpts}</select></div>
    <h3>Връзка</h3>
    <div class="field"><label>Свързано към</label><select id="f_uplink">${upOpts}</select></div>
    <div class="field"><label>Тип връзка ${linkGuess}</label><select id="f_link">${linkOpts}</select></div>
    <div class="field"><label>Порт / етикет</label><input id="f_port" value="${esc(u.port || "")}" placeholder="напр. sw1 port 3, 5 GHz"></div>
    ${n.manual ? `<h3>Адреси</h3>
      <div class="field"><label>IP</label><input id="f_ip" value="${esc(u.ip || "")}"></div>
      <div class="field"><label>MAC</label><input id="f_mac" value="${esc(u.mac || "")}"></div>` : ""}
    ${typeof switchSectionHtml === "function" ? switchSectionHtml(n) : ""}
    <h3>Информация</h3>
    <table class="kv">${rows.join("")}</table>
    ${ports ? `<h3>Отворени портове и софтуер</h3><table class="ports"><tr><th>Порт</th><th>Услуга</th><th>Продукт / версия</th></tr>${ports}</table>` : ""}
    <h3>Бележки</h3>
    <div class="field"><label>Локация</label><input id="f_location" value="${esc(u.location || "")}" placeholder="хол, шкаф, офис…"></div>
    <div class="field"><label>Собственик</label><input id="f_owner" value="${esc(u.owner || "")}"></div>
    <div class="field"><label>Тагове</label><input id="f_tags" value="${esc((u.tags || []).join(", "))}" placeholder="iot, vlan20, критично"></div>
    <div class="field"><label>Бележки</label><textarea id="f_notes">${esc(u.notes || "")}</textarea></div>
    <div class="actions">
      ${ipOf(n) && !n.manual ? `<button id="a_deep">🔬 Сканирай дълбоко</button>` : ""}
      <button id="a_attach">🔗 Закачи към…</button>
      <button id="a_extra">➰ Доп. връзка</button>
      <button id="a_hide">${u.hidden ? "👁 Покажи" : "🙈 Скрий"}</button>
      <button id="a_del" class="danger">🗑 Изтрий</button>
    </div>
    ${web ? `<div class="actions">${web}</div>` : ""}
    <p class="muted" style="margin-top:14px">Промените се запазват автоматично. Повторно сканиране обновява само автоматичните данни — твоите имена, връзки, позиции и бележки остават.</p>`;

  const id = n.id;
  const bind = (sel, key, transform = (v) => v, ev = "change") => {
    const el = $(sel); if (!el) return;
    el.addEventListener(ev, () => {
      let v = transform(el.value);
      patchNode(id, { [key]: v }, true).catch(alertErr);
    });
  };
  bind("#f_label", "label", (v) => (v.trim() && v.trim() !== a.label ? v.trim() : null));
  bind("#f_type", "type", (v) => (v === a.type ? null : v));
  bind("#f_uplink", "uplink", (v) => (v === "__auto" ? null : v));
  bind("#f_link", "link", (v) => (v === "__auto" ? null : v));
  bind("#f_port", "port", (v) => v.trim() || null);
  bind("#f_ip", "ip", (v) => v.trim() || null);
  bind("#f_mac", "mac", (v) => v.trim().toLowerCase() || null);
  bind("#f_location", "location", (v) => v.trim() || null);
  bind("#f_owner", "owner", (v) => v.trim() || null);
  bind("#f_tags", "tags", (v) => { const t = v.split(",").map((s) => s.trim()).filter(Boolean); return t.length ? t : null; });
  bind("#f_notes", "notes", (v) => v || null);
  $("#a_deep") && ($("#a_deep").onclick = () => startScan(true, [ipOf(n)]));
  if (typeof bindSwitchSection === "function") bindSwitchSection(n);
  $("#a_attach").onclick = () => startMode("attach", id);
  $("#a_extra").onclick = () => startMode("extra", id);
  $("#a_hide").onclick = () => patchNode(id, { hidden: u.hidden ? null : true });
  $("#a_del").onclick = () => deleteNode(id);
}

async function deleteNode(id) {
  const n = N(id);
  if (!n || id === "internet") return;
  if (!confirm(`Да изтрия ли „${labelOf(n)}“ от картата?${n.manual ? "" : "\n(Ако устройството е онлайн, ще се появи пак при следващото сканиране.)"}`)) return;
  await api("DELETE", `/api/nodes/${encodeURIComponent(id)}`);
  await reload(); select(null);
}

function renderEdge(side) {
  const id = selected.id;
  if (id.startsWith("up~")) {
    const child = N(id.slice(3)); if (!child) return select(null);
    const parent = N(uplinkOf(child));
    const linkOpts = [opt("__auto", "Автоматично", !child.user.link)].concat(Object.entries(LINKS).map(([k, v]) => opt(k, v, child.user.link === k))).join("");
    side.innerHTML = `<h2>Връзка</h2>
      <p>${TYPES[typeOf(child)][0]} <b>${esc(labelOf(child))}</b> → ${parent ? `${TYPES[typeOf(parent)][0]} <b>${esc(labelOf(parent))}</b>` : "?"}</p>
      <div class="field"><label>Тип</label><select id="e_type">${linkOpts}</select></div>
      <div class="field"><label>Етикет / порт</label><input id="e_label" value="${esc(child.user.port || "")}"></div>
      <div class="actions"><button id="e_reattach">🔗 Премести към…</button><button id="e_del" class="danger">✂ Премахни връзката</button>
      <button id="e_child">Към устройството</button></div>`;
    $("#e_type").onchange = (e) => patchNode(child.id, { link: e.target.value === "__auto" ? null : e.target.value });
    $("#e_label").onchange = (e) => patchNode(child.id, { port: e.target.value.trim() || null });
    $("#e_reattach").onclick = () => startMode("attach", child.id);
    $("#e_del").onclick = async () => { await patchNode(child.id, { uplink: "" }); select(null); };
    $("#e_child").onclick = () => { cy.elements().unselect(); cy.getElementById(child.id).select(); select({ kind: "node", id: child.id }); };
    return;
  }
  const e = MAP.edges.find((x) => x.id === id); if (!e) return select(null);
  const typeOpts = Object.entries(LINKS).map(([k, v]) => opt(k, v, e.type === k)).join("");
  side.innerHTML = `<h2>Допълнителна връзка</h2>
    <p><b>${esc(labelOf(N(e.source)))}</b> ↔ <b>${esc(labelOf(N(e.target)))}</b></p>
    <div class="field"><label>Тип</label><select id="e_type">${typeOpts}</select></div>
    <div class="field"><label>Етикет</label><input id="e_label" value="${esc(e.label || "")}"></div>
    <div class="actions"><button id="e_del" class="danger">🗑 Изтрий връзката</button></div>`;
  const upd = async (patch) => { Object.assign(e, await api("PATCH", `/api/edges/${id}`, patch)); render(); };
  $("#e_type").onchange = (ev) => upd({ type: ev.target.value });
  $("#e_label").onchange = (ev) => upd({ label: ev.target.value });
  $("#e_del").onclick = async () => { await api("DELETE", `/api/edges/${id}`); MAP.edges = MAP.edges.filter((x) => x.id !== id); select(null); render(); };
}

function renderOverview(side) {
  const nodes = Object.values(MAP.nodes).filter((n) => n.id !== "internet");
  const online = nodes.filter((n) => n.online).length, fresh = nodes.filter((n) => n.new).length;
  const byType = {};
  nodes.forEach((n) => { const t = typeOf(n); byType[t] = (byType[t] || 0) + 1; });
  const meta = MAP.meta || {};
  const warn = [];
  if (INFO && !INFO.nmap) warn.push("nmap не е намерен — инсталирай го (Windows: nmap.org, заедно с Npcap).");
  if (INFO && !INFO.config_path && !INFO.setup_done) warn.push("Настройката не е завършена — отвори ⚙ Настройки.");
  if (INFO && !INFO.host.admin) warn.push("Не е стартирано като администратор/root → няма MAC адреси и разпознаване на ОС.");
  const list = nodes.slice().sort((a, b) => ipNum(ipOf(a)) - ipNum(ipOf(b)))
    .map((n) => `<div data-id="${esc(n.id)}"><span>${TYPES[typeOf(n)][0]} ${esc(labelOf(n))}</span><span class="mono muted">${esc(ipOf(n))}${n.online ? "" : " ⏻"}</span></div>`).join("");
  side.innerHTML = `
    ${warn.map((w) => `<div class="warn">⚠ ${esc(w)}</div>`).join("")}
    <div class="stats">
      <div class="stat"><b>${nodes.length}</b>общо</div><div class="stat"><b>${online}</b>онлайн</div>
      <div class="stat"><b>${nodes.length - online}</b>офлайн</div><div class="stat"><b>${fresh}</b>нови</div>
    </div>
    <h3>По тип</h3>
    <div class="typelist">${Object.entries(byType).sort((a, b) => b[1] - a[1]).map(([t, c]) => `<span data-type="${t}">${TYPES[t][0]} ${TYPES[t][1]}: ${c}</span>`).join("")}</div>
    <h3>Сканиране</h3>
    <table class="kv">
      <tr><td>Последно</td><td>${esc(meta.last_scan || "никога")}</td></tr>
      <tr><td>Мрежи</td><td class="mono">${esc((INFO?.targets || []).join(", "))}</td></tr>
      <tr><td>Gateway</td><td class="mono">${esc(INFO?.gateway || meta.gateway || "?")}</td></tr>
      <tr><td>Скенер</td><td>${esc(INFO?.host.hostname || "")} · ${esc(INFO?.host.os || "")} ${INFO?.host.admin ? '<span class="badge on">admin</span>' : '<span class="badge off">без admin</span>'}</td></tr>
      ${(INFO?.peers || []).map((p) => `<tr><td>Скенер ⇣</td><td><b>${esc(p.name)}</b> <span class="muted mono">${esc(p.url)}</span><br>
        ${p.ok === undefined ? '<span class="muted">още не е синхронизиран</span>' : p.ok ? `<span class="badge on">${p.hosts} устр.</span> <span class="muted">${esc(p.their_scan || "")}</span>` : `<span class="badge off">грешка</span> <span class="muted">${esc(p.error)}</span>`}</td></tr>`).join("")}
      ${INFO?.auto_scan_minutes ? `<tr><td>Автоматично</td><td>сканира на всеки ${INFO.auto_scan_minutes} мин</td></tr>` : ""}
      ${INFO?.config_path ? `<tr><td>config.toml</td><td class="mono" style="font-size:11px">${esc(INFO.config_path)}</td></tr>` : ""}
      <tr><td>Суичове</td><td>${(INFO?.switches || []).length ? esc(INFO.switches.join(", ")) : '<span class="muted">няма (⚙ Настройки)</span>'}</td></tr>
      <tr><td>Proxmox API</td><td>${INFO?.proxmox ? "включено" : '<span class="muted">не е настроено (⚙ Настройки)</span>'}</td></tr>
    </table>
    <div class="actions"><button id="o_offline" class="danger">🧹 Изчисти офлайн устройствата</button><button id="o_fit">⤢ Покажи всичко</button>${(INFO?.peers || []).length ? '<button id="o_sync">⇣ Вземи от другите скенери</button>' : ""}</div>
    <div id="logWrap" class="${lastLog.length ? "" : "hidden"}"><h3>Лог</h3><div class="log" id="log">${esc(lastLog.join("\n"))}</div></div>
    <h3>Устройства</h3>
    <div class="devlist">${list || '<span class="muted">Още няма — натисни „Бързо сканиране“.</span>'}</div>
    <p class="muted" style="margin-top:14px">Съвети: влачи устройствата; „🔗 Свържи“ за да промениш към какво е закачено; „➕ Устройство“ за неуправляеми суичове/AP, които скенерът не вижда; Delete изтрива избраното.</p>`;
  side.querySelectorAll(".devlist div[data-id]").forEach((el) => (el.onclick = () => focusNode(el.dataset.id)));
  side.querySelectorAll(".typelist span").forEach((el) => (el.onclick = () => { $("#search").value = ""; const ids = Object.values(MAP.nodes).filter((n) => typeOf(n) === el.dataset.type).map((n) => n.id); highlight(ids); }));
  $("#o_offline").onclick = async () => { if (!confirm("Да премахна ли всички офлайн устройства (без ръчно добавените)?")) return; const r = await api("DELETE", "/api/offline"); await reload(); alert(`Премахнати: ${r.removed}`); };
  $("#o_fit").onclick = () => cy.fit(undefined, 40);
  if ($("#o_sync")) $("#o_sync").onclick = async () => { try { await api("POST", "/api/sync"); pollScan(); } catch (e) { alertErr(e); } };
}
const ipNum = (ip) => (ip ? ip.split(".").reduce((a, b) => a * 256 + (+b || 0), 0) : 1e12);

function focusNode(id) {
  const el = cy.getElementById(id);
  if (!el.length) { alert("Устройството е скрито от филтрите (офлайн/скрити)."); return; }
  cy.elements().unselect(); el.select();
  cy.animate({ center: { eles: el }, zoom: Math.max(cy.zoom(), 1.1) }, { duration: 300 });
  select({ kind: "node", id });
}

// ------------------------------------------------------------------ search
function highlight(ids) {
  cy.elements().removeClass("dim match");
  if (!ids) return;
  const set = new Set(ids);
  cy.nodes().forEach((n) => n.addClass(set.has(n.id()) ? "match" : "dim"));
  cy.edges().addClass("dim");
}
function applySearch() {
  const q = $("#search").value.trim().toLowerCase();
  if (!q) return highlight(null);
  highlight(Object.values(MAP.nodes).filter((n) => searchBlob(n).includes(q)).map((n) => n.id));
}

// ------------------------------------------------------------------ scanning
let lastLog = [];
async function startScan(deep, ips) {
  try { await api("POST", "/api/scan", { deep, ips }); } catch (e) { return alertErr(e); }
  pollScan();
}
async function pollScan() {
  clearTimeout(pollTimer);
  let s;
  try { s = await api("GET", "/api/scan"); } catch { pollTimer = setTimeout(pollScan, 2000); return; }
  const box = $("#scanBox");
  lastLog = s.log || [];
  const logEl = $("#log"); if (logEl && lastLog.length) { logEl.textContent = lastLog.join("\n"); logEl.scrollTop = 1e9; $("#logWrap").classList.remove("hidden"); }
  $("#btnQuick").disabled = $("#btnDeep").disabled = s.running;
  if (s.running) {
    box.classList.remove("hidden");
    $("#scanBar").style.width = s.pct + "%";
    $("#scanPhase").textContent = s.phase;
    pollTimer = setTimeout(pollScan, 1000);
  } else {
    if (!box.classList.contains("hidden")) {
      $("#scanBar").style.width = "100%";
      $("#scanPhase").textContent = s.error ? "❌ " + s.error : "✔ " + s.phase;
      setTimeout(() => box.classList.add("hidden"), s.error ? 15000 : 5000);
      INFO = await api("GET", "/api/info").catch(() => INFO);
      await loadSwitches();
      await reload();
    }
  }
}

// ------------------------------------------------------------------ misc actions
async function reload(fit = false) {
  MAP = await api("GET", "/api/map");
  render(fit);
}
function alertErr(e) { alert("Грешка: " + (e.message || e)); }

async function addManual() {
  const types = Object.entries(TYPES).filter(([k]) => k !== "internet");
  const choice = prompt("Тип на устройството:\n" + types.map(([k, v], i) => `${i + 1}. ${v[1]} (${k})`).join("\n") + "\n\nВъведи номер или ключ:", "4");
  if (choice === null) return;
  const t = types[parseInt(choice, 10) - 1]?.[0] || (TYPES[choice] ? choice : null);
  if (!t) return alert("Непознат тип");
  const label = prompt("Име:", TYPES[t][1]); if (label === null) return;
  const ext = cy.extent();
  const n = await api("POST", "/api/nodes", { type: t, label, pos: { x: (ext.x1 + ext.x2) / 2, y: (ext.y1 + ext.y2) / 2 } });
  MAP.nodes[n.id] = n; render(); focusNode(n.id);
}

function exportPng() {
  const png = cy.png({ full: true, scale: 2, bg: "#0b1020" });
  const a = document.createElement("a"); a.href = png; a.download = `netmap-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-")}.png`; a.click();
}

// ------------------------------------------------------------------ boot
async function boot() {
  initCy();
  $("#btnQuick").onclick = () => startScan(false);
  $("#btnDeep").onclick = () => { if (confirm("Дълбокото сканиране проверява портове, версии на софтуера и ОС на всяко устройство.\nОтнема няколко минути. Продължавам?")) startScan(true); };
  $("#btnConnect").onclick = () => (mode ? cancelMode() : startMode("connect"));
  $("#btnAdd").onclick = () => addManual().catch(alertErr);
  $("#layoutSel").onchange = (e) => { if (e.target.value && confirm("Пренареждането ще смени позициите на всички устройства. Продължавам?")) runLayout(e.target.value); e.target.value = ""; };
  $("#search").oninput = applySearch;
  $("#search").onkeydown = (e) => { if (e.key === "Enter") { const m = cy.nodes(".match"); if (m.length) focusNode(m[0].id()); } };
  $("#showOffline").onchange = () => render();
  $("#showHidden").onchange = () => render();
  $("#btnPng").onclick = exportPng;
  $("#btnImport").onclick = () => $("#importFile").click();
  $("#importFile").onchange = async (e) => {
    const f = e.target.files[0]; if (!f) return;
    try { await api("POST", "/api/import", JSON.parse(await f.text())); await reload(true); } catch (err) { alertErr(err); }
    e.target.value = "";
  };
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") cancelMode();
    if ((e.key === "Delete") && selected && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) {
      if (selected.kind === "node") deleteNode(selected.id); else $("#e_del")?.click();
    }
  });
  INFO = await api("GET", "/api/info").catch(() => null);
  await reload(true);
  pollScan();
  $("#btnSettings").onclick = () => openSettings(false);
  $("#btnLogout").classList.toggle("hidden", !INFO?.has_password);
  $("#btnLogout").onclick = async () => { await api("POST", "/api/logout"); location.href = "/login"; };
  if (INFO && !INFO.setup_done) openSettings(true);
  else if (Object.keys(MAP.nodes).length <= 1) setTimeout(() => { if (confirm("Картата е празна. Да пусна ли бързо сканиране сега?")) startScan(false); }, 300);
  loadSwitches();
  (INFO?.pending || []).forEach(showPending);
}
boot();

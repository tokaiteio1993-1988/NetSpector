// =============================================================================
// NetSpector web app - analysis engine (JavaScript port of netspector.py)
// Keep the logic in sync with netspector.py. Report texts (REPORT_TEXT) and
// value labels are injected from netspector.py by tools/build_webapp.py.
// =============================================================================
"use strict";

const NV = "Not verified";
const MAX_ANNEX_CHARS = 300000;
const INPUT_FILES = {
  general: ["general.txt"],
  findings: ["findings.txt", "hallazgos.txt"],
  controls: ["controls.txt", "controles.txt"],
  tools: ["tools.txt", "herramientas.txt"],
  services: ["services.txt", "servicios.txt"],
};
const RESERVED_FILES = new Set(Object.values(INPUT_FILES).flat());

let reportLanguage = "en";

function rt(key, params) {
  const table = REPORT_TEXT[reportLanguage] || REPORT_TEXT.en;
  let text = table[key] !== undefined ? table[key] : (REPORT_TEXT.en[key] !== undefined ? REPORT_TEXT.en[key] : key);
  if (params) text = text.replace(/\{(\w+)\}/g, (m, k) => (params[k] !== undefined ? String(params[k]) : m));
  return text;
}

function label(value, kind = "generic") {
  if (value === null || value === undefined) return "";
  if (reportLanguage !== "es") return value;
  const table = VALUE_LABELS_ES[kind] || {};
  return table[value] || VALUE_LABELS_ES.generic[value] || value;
}

// ----------------------------------------------------------------- Utilities
function escRaw(v) {
  return String(v === null || v === undefined ? "" : v)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function esc(v) { return escRaw(label(v === null || v === undefined || v === "" ? NV : String(v))); }

function norm(s) {
  if (!s) return "";
  return String(s).normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "");
}

function parseKv(text) {
  const data = {};
  let last = null;
  for (const line of String(text).split(/\r?\n/)) {
    if (!line.trim() || line.trimStart().startsWith("#")) continue;
    const m = line.match(/^([^\s:][^:]{0,60}):\s*(.*)$/);
    if (m && !/^[ \t]/.test(line)) { last = norm(m[1]); data[last] = m[2].trim(); }
    else if (last) data[last] += "\n" + line.trim();
  }
  return data;
}
function parseBlocks(text) {
  return String(text).split(/^\s*-{3,}\s*$/m).map(parseKv).filter(b => Object.keys(b).length);
}
function parseTable(text, columns) {
  const rows = [];
  for (const line of String(text).split(/\r?\n/)) {
    if (!line.trim() || line.trimStart().startsWith("#")) continue;
    const parts = line.split("|").map(p => p.trim());
    while (parts.length < columns) parts.push("");
    rows.push(parts.slice(0, columns));
  }
  return rows;
}
function parseControls(text) {
  const sections = [];
  let current = null;
  for (const line of String(text).split(/\r?\n/)) {
    if (!line.trim() || line.trimStart().startsWith("#")) continue;
    const m = line.match(/^\s*\[(.+)\]\s*$/);
    if (m) { current = { title: m[1].trim(), rows: [] }; sections.push(current); }
    else if (current) {
      const p = line.split("|").map(x => x.trim());
      while (p.length < 4) p.push("");
      p[3] = statusNorm(p[3]);
      current.rows.push(p.slice(0, 4));
    }
  }
  return sections;
}
function stripAnsi(text) { return String(text || "").replace(/\x1b\[[0-9;?]*[a-zA-Z]/g, ""); }
function fileStem(name) { return String(name || "").replace(/\.[^.]*$/, ""); }
function fileTokens(name) { return new Set(fileStem(name).toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)); }
function hasToken(name, list) { const t = fileTokens(name); return list.some(x => t.has(x)); }
function maskSecret(s) { s = String(s || ""); return s ? s[0] + "*".repeat(Math.max(s.length - 1, 3)) : "(empty)"; }
function portKey(port, proto) { return `${port}/${proto}`; }
function splitKey(k) { const [p, pr] = k.split("/"); return [parseInt(p, 10), pr]; }
function sortedPortKeys(obj) { return Object.keys(obj).sort((a, b) => splitKey(a)[0] - splitKey(b)[0]); }

// ----------------------------------------------------------------- Aliases and canonical values
const GENERAL_ALIASES = {
  titulo: "title", codigo: "code", fecha: "date", solicitante: "requester", confidencialidad: "confidentiality",
  activo: "asset", fuera_de_alcance: "out_of_scope", tipo_de_analisis: "analysis_type", autorizacion: "authorization",
  so: "os", tipo_de_equipo: "device_type", funcion: "role", propietario: "owner", ultimo_arranque: "last_boot",
  resumen: "summary", firma_auditor: "auditor_signature", modo: "mode", observaciones_red: "network_notes",
  idioma: "language", lang: "language", hostname: "host", ip: "ip_mac", operating_system: "os", function: "role",
};
const FINDING_ALIASES = {
  titulo: "title", componente: "component", descripcion: "description", deteccion: "detection", evidencia: "evidence",
  severidad: "severity", probabilidad_e_impacto: "likelihood_impact", probabilidad: "likelihood_impact",
  likelihood: "likelihood_impact", impact: "likelihood_impact", estado: "status", recomendacion: "recommendation",
  accion: "action", mitigacion: "mitigation", responsable: "owner", fecha_limite: "due_date", esfuerzo: "effort",
  estado_plan: "plan_status", prioridad: "priority", cwe: "cve", score: "cvss",
};
function applyAliases(data, aliases) {
  const out = {};
  for (const [k, v] of Object.entries(data)) { const key = aliases[k] || k; if (!out[key]) out[key] = v; }
  return out;
}

const SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"];
const SEVERITY_ORDER = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]));
const SEVERITY_PRIORITY = { Critical: "1", High: "1", Medium: "2", Low: "3", Info: "4" };
const SEVERITY_EFFORT = { Critical: "High", High: "Medium", Medium: "Low", Low: "Low", Info: "Low" };
const SEVERITY_COLORS = { Critical: "#7f1d1d", High: "#dc2626", Medium: "#d97706", Low: "#2563eb", Info: "#64748b" };
const DUE_DAYS = { Critical: 7, High: 30, Medium: 90, Low: 180, Info: 365 };

function severityFromCvss(score) {
  const s = parseFloat(score);
  if (isNaN(s)) return "Info";
  if (s >= 9) return "Critical";
  if (s >= 7) return "High";
  if (s >= 4) return "Medium";
  if (s > 0) return "Low";
  return "Info";
}
function severityNorm(value) {
  const t = norm(value || "");
  if (!t) return "Info";
  if (/^\d+(_\d+)?$/.test(t)) return severityFromCvss(parseFloat(t.replace("_", ".")));
  for (const [prefix, name] of [["critic", "Critical"], ["high", "High"], ["alta", "High"], ["alto", "High"], ["med", "Medium"],
    ["low", "Low"], ["baja", "Low"], ["bajo", "Low"], ["inform", "Info"], ["info", "Info"], ["none", "Info"]]) {
    if (t.startsWith(prefix)) return name;
  }
  return "Medium";
}
function parseCvss(value) {
  const m = String(value || "").match(/(?<![\d.])(10(?:\.0)?|\d(?:\.\d)?)(?![\d.])/);
  return m ? parseFloat(m[1]) : null;
}
function statusNorm(value) {
  const t = norm(value || "");
  if (/^(no_cumple|fail|ko|fallo|not_compliant|non_compliant)/.test(t)) return "Fail";
  if (/^(cumple|pass|ok|correcto|compliant|yes)/.test(t)) return "Pass";
  if (/^(parcial|partial|revision|review|stopped)/.test(t)) return "Partial";
  return NV;
}
function severityClass(s) { return { Critical: "badge-critical", High: "badge-high", Medium: "badge-medium", Low: "badge-low", Info: "badge-info" }[s] || "badge-nv"; }
function statusClass(s) { return { Pass: "badge-pass", Fail: "badge-fail", Partial: "badge-partial" }[s] || "badge-nv"; }

// ----------------------------------------------------------------- Netdiscover
const NETDISCOVER_LINE = /^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\s+(\d+)\s+(\d+)\s*(.*)$/;
function isNetdiscover(name, text) {
  if (hasToken(name, ["netdiscover", "arpscan"]) || String(name).toLowerCase().includes("arp-scan")) return true;
  const clean = stripAnsi(text);
  if (clean.includes("Currently scanning:") || clean.includes("Captured ARP Req/Rep packets")) return true;
  if (/IP\s+At\s+MAC\s+Address\s+Count\s+Len\s+MAC\s+Vendor/i.test(clean)) return true;
  return clean.split(/\r?\n/).filter(l => NETDISCOVER_LINE.test(l)).length >= 3;
}
function parseNetdiscover(text) {
  const clean = stripAnsi(text);
  const hosts = {};
  let range = "";
  const ms = clean.match(/Currently scanning:\s*([^\s\r\n(]+)/i);
  if (ms && ms[1].toLowerCase() !== "finished!") range = ms[1].trim();
  for (const raw of clean.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const m = line.match(NETDISCOVER_LINE);
    if (m) { hosts[m[1]] = { ip: m[1], mac: m[2].toUpperCase().replace(/-/g, ":"), vendor: m[5].trim() || "Unknown vendor" }; continue; }
    const a = line.match(/^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\s+([^\d].*)$/);
    if (a && !hosts[a[1]]) hosts[a[1]] = { ip: a[1], mac: a[2].toUpperCase().replace(/-/g, ":"), vendor: a[3].trim() || "Unknown vendor" };
  }
  return { range, hosts };
}

// ----------------------------------------------------------------- Nmap
function parseNmapPorts(text) {
  const ports = {};
  for (const line of String(text).split(/\r?\n/)) {
    const m = line.trim().match(/^(\d+)\/(tcp|udp)\s+(open\S*)\s+(\S+)\s*(.*)$/);
    if (m) ports[portKey(parseInt(m[1], 10), m[2].toLowerCase())] = { service: m[4], version: m[5].trim() };
  }
  return ports;
}
function newHost(ip = "", hostname = "") { return { ip: ip || hostname, hostname, mac: "", vendor: "", os: "", ports: {}, scripts: [] }; }
function parseNseScripts(block) {
  const results = [];
  let port = "", current = null;
  for (const raw of String(block).split(/\r?\n/)) {
    const line = raw.replace(/\s+$/, "");
    const mp = line.match(/^(\d+\/(?:tcp|udp))\s+\S+/);
    if (mp) { port = mp[1]; current = null; continue; }
    if (line.startsWith("Host script results:")) { port = ""; current = null; continue; }
    const ms = line.match(/^\|_?\s?([A-Za-z0-9][\w.-]*):\s?(.*)$/);
    if (ms && !/^(\|   |\|_  |\|    )/.test(line)) { current = { port, script: ms[1], output: ms[2].trim() }; results.push(current); continue; }
    if (current && line.startsWith("|")) current.output += "\n" + line.replace(/^\|_?\s?/, "");
    else if (!line.startsWith("|")) current = null;
  }
  results.forEach(r => { r.output = r.output.trim(); });
  return results;
}
function parseNmapHosts(text, fileName = "") {
  const hosts = {};
  for (const block of String(text).split(/(?=^Nmap scan report for )/m)) {
    if (!block.trim().startsWith("Nmap scan report for ")) continue;
    const first = block.trim().split(/\r?\n/)[0];
    if (first.toLowerCase().includes("[host down]")) continue;
    const mh = first.trim().match(/^Nmap scan report for (?:([^\s()]+)\s+\(([\d.]+)\)|([\d.]+)|([^\s()]+))/);
    if (!mh) continue;
    const hostname = mh[1] || mh[4] || "", ip = mh[2] || mh[3] || "", key = ip || hostname;
    if (!key) continue;
    const h = hosts[key] || (hosts[key] = newHost(ip, hostname));
    if (hostname && !h.hostname) h.hostname = hostname;
    if (ip && h.ip === h.hostname) h.ip = ip;
    const mm = block.match(/MAC Address:\s*([0-9A-Fa-f:]{17})(?:\s*\(([^)]+)\))?/);
    if (mm) { h.mac = mm[1].toUpperCase(); if (mm[2]) h.vendor = mm[2].trim(); }
    const mo = block.match(/(?:OS details|Running|Service Info: OS):\s*([^\r\n;]+)/);
    if (mo) h.os = mo[1].trim();
    else { const mg = block.match(/(?:Running \(JUST GUESSING\)|Aggressive OS guesses):\s*([^\r\n;,]+)/); if (mg) h.os = `${mg[1].trim()} (estimated)`; }
    Object.assign(h.ports, parseNmapPorts(block));
    h.scripts.push(...parseNseScripts(block));
  }
  if (!Object.keys(hosts).length && text.includes("Host:")) {
    for (const line of text.split(/\r?\n/)) {
      const mg = line.trim().match(/^Host:\s+(\d{1,3}(?:\.\d{1,3}){3})\s+\(([^)]*)\)/);
      if (!mg || line.includes("Status: Down")) continue;
      const h = hosts[mg[1]] || (hosts[mg[1]] = newHost(mg[1], mg[2].trim()));
      const mp = line.match(/Ports:\s*(.+?)(?:\t|$)/);
      if (mp) for (const item of mp[1].split(",")) {
        const f = item.split("/").map(c => c.trim());
        if (f.length >= 5 && f[1].startsWith("open") && /^\d+$/.test(f[0])) h.ports[portKey(parseInt(f[0], 10), f[2].toLowerCase())] = { service: f[4] || NV, version: f[6] || "" };
      }
    }
  }
  if (!Object.keys(hosts).length) {
    const ports = parseNmapPorts(text);
    if (Object.keys(ports).length) {
      const mi = String(fileName).match(/(\d{1,3}(?:\.\d{1,3}){3})/);
      const ip = mi ? mi[1] : (fileName ? fileStem(fileName) : "Host");
      const h = newHost(ip, fileName ? fileStem(fileName) : "");
      h.ports = ports; h.scripts = parseNseScripts(text);
      hosts[ip] = h;
    }
  }
  return hosts;
}
function isNmapXml(text) { return String(text).slice(0, 4000).includes("<nmaprun"); }
function parseXml(text) {
  const doc = new DOMParser().parseFromString(String(text).replace(/^\uFEFF/, "").trim(), "application/xml");
  return doc.getElementsByTagName("parsererror").length ? null : doc;
}
function childEls(node, tag) { return Array.from(node.children || []).filter(c => c.tagName === tag); }
function childText(node, tag) { const c = childEls(node, tag)[0]; return c ? (c.textContent || "").trim() : ""; }
function parseNmapXml(text) {
  const hosts = {}, meta = { version: "", args: "", start: "" };
  const doc = parseXml(text);
  if (!doc) return [hosts, meta];
  const root = doc.documentElement;
  meta.version = root.getAttribute("version") || ""; meta.args = root.getAttribute("args") || ""; meta.start = root.getAttribute("startstr") || "";
  for (const host of childEls(root, "host")) {
    const st = childEls(host, "status")[0];
    if (st && st.getAttribute("state") !== "up") continue;
    let ip = "", mac = "", vendor = "";
    for (const a of childEls(host, "address")) {
      const t = a.getAttribute("addrtype");
      if ((t === "ipv4" || t === "ipv6") && !ip) ip = a.getAttribute("addr") || "";
      else if (t === "mac") { mac = (a.getAttribute("addr") || "").toUpperCase(); vendor = a.getAttribute("vendor") || ""; }
    }
    const hn = host.querySelector("hostnames > hostname");
    const hostname = hn ? hn.getAttribute("name") || "" : "";
    const key = ip || hostname;
    if (!key) continue;
    const h = hosts[key] || (hosts[key] = newHost(ip, hostname));
    h.mac = mac || h.mac; h.vendor = vendor || h.vendor;
    const osm = host.querySelector("os > osmatch");
    if (osm) { const acc = osm.getAttribute("accuracy") || ""; h.os = (osm.getAttribute("name") || "") + (acc && acc !== "100" ? ` (${acc}%)` : ""); }
    for (const port of host.querySelectorAll("ports > port")) {
      const state = childEls(port, "state")[0];
      if (!state || !(state.getAttribute("state") || "").startsWith("open")) continue;
      const key2 = portKey(parseInt(port.getAttribute("portid") || "0", 10), port.getAttribute("protocol") || "tcp");
      const svc = childEls(port, "service")[0];
      let service = NV, version = "";
      if (svc) {
        service = svc.getAttribute("name") || NV;
        version = ["product", "version", "extrainfo"].map(a => svc.getAttribute(a) || "").filter(Boolean).join(" ");
        if (svc.getAttribute("ostype") && !h.os) h.os = svc.getAttribute("ostype");
      }
      h.ports[key2] = { service, version };
      for (const sc of childEls(port, "script")) h.scripts.push({ port: key2, script: sc.getAttribute("id") || "", output: (sc.getAttribute("output") || "").trim() });
    }
    for (const sc of host.querySelectorAll("hostscript > script")) h.scripts.push({ port: "", script: sc.getAttribute("id") || "", output: (sc.getAttribute("output") || "").trim() });
  }
  return [hosts, meta];
}
function ipSortKey(ip) {
  const m = String(ip || "").trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  return m ? [0, ...m.slice(1).map(Number)] : [1, 999, 999, 999, 999];
}
function ipCompare(a, b) {
  const ka = ipSortKey(a), kb = ipSortKey(b);
  for (let i = 0; i < ka.length; i++) if (ka[i] !== kb[i]) return ka[i] - kb[i];
  return String(a).localeCompare(String(b));
}

const NETWORK_VENDORS = ["cisco", "mikrotik", "ubiquiti", "fortinet", "tp-link", "netgear", "juniper", "huawei", "zyxel", "d-link", "sophos", "palo alto", "checkpoint", "draytek"];
const WIFI_VENDORS = ["aruba", "ruckus", "unifi", "ubiquiti", "cambium", "aerohive", "meraki"];
function inferHostRole(h) {
  const ip = h.ip || "";
  const ports = new Set(Object.keys(h.ports || {}).map(k => splitKey(k)[0]));
  const vendor = (h.vendor || "").toLowerCase(), os = (h.os || "").toLowerCase(), host = (h.hostname || "").toLowerCase();
  const netVendor = NETWORK_VENDORS.some(w => vendor.includes(w));
  const edge = new Set([22, 23, 53, 67, 80, 161, 443, 8080, 8443]);
  const subsetEdge = [...ports].every(p => edge.has(p));
  const any = list => list.some(p => ports.has(p));
  const looksGateway = /\.(1|254)$/.test(ip) || /\b(router|gateway|gw|firewall|fw)\b/.test(host);
  if (any([88, 389, 636, 3268, 3269]) || (ports.has(53) && ports.has(445))) return ["dc", "dc"];
  if (any([1433, 1521, 3306, 5432, 6379, 9200, 27017])) return ["db", "db"];
  if (looksGateway && subsetEdge) return ["gateway", "gateway"];
  if (WIFI_VENDORS.some(w => vendor.includes(w)) && subsetEdge) return ["wifi", "gateway"];
  if (netVendor && subsetEdge) return ["gateway", "gateway"];
  if (any([80, 443, 8000, 8080, 8443])) return ["web", "web"];
  if (any([21, 139, 445, 2049])) return ["files", "files"];
  if (any([22, 3389, 5900, 5985, 5986])) return ["server", "server"];
  if (netVendor) return ["netdev", "gateway"];
  if (ports.size || os.includes("windows") || os.includes("linux")) return ["server_generic", "server"];
  return ["host", "host"];
}

// ----------------------------------------------------------------- ss / netstat
function parseSs(text) {
  const result = {};
  for (const line of String(text).split(/\r?\n/)) {
    if (!/LISTEN|UNCONN|^udp/i.test(line)) continue;
    const toks = line.trim().split(/\s+/);
    if (!toks.length || !["tcp", "tcp6", "udp", "udp6", "tcp4", "udp4"].includes(toks[0].toLowerCase())) continue;
    const proto = toks[0].toLowerCase().startsWith("udp") ? "udp" : "tcp";
    const addrs = toks.slice(1).filter(x => /^\S*:(\d+|\*)$/.test(x));
    if (!addrs.length) continue;
    const idx = addrs[0].lastIndexOf(":");
    const bind = addrs[0].slice(0, idx), port = addrs[0].slice(idx + 1);
    if (!/^\d+$/.test(port)) continue;
    const m = line.match(/users:\(\("([^"]+)"/) || line.match(/\d+\/(\S+)\s*$/);
    result[portKey(parseInt(port, 10), proto)] = { bind: bind.replace(/^\[|\]$/g, "") || "*", process: m ? m[1] : "" };
  }
  return result;
}
function isSsOutput(name, text) {
  if (hasToken(name, ["ss", "netstat", "sockets", "listening"])) return true;
  if (text.includes("Local Address:Port") || /^Netid\s+State\s+Recv-Q/m.test(text)) return true;
  return /^tcp6?\s+\d+\s+\d+\s+\S+:\d+\s+\S+\s+LISTEN/m.test(text);
}
function reachability(bind) { return ["127.0.0.1", "::1", "localhost"].includes(bind) ? "Localhost only" : "Local network"; }

// ----------------------------------------------------------------- Hydra and configuration evidence
function parseHydra(text) {
  const out = { version: "", start: "", target: "", service: "", tries: "", credentials: [], validReported: null };
  let m = text.match(/Hydra\s+v([\d.]+)/i); out.version = m ? m[1] : "";
  m = text.match(/starting at\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}(?::\d{2})?)/i); out.start = m ? m[1] : "";
  m = text.match(/\[DATA\]\s+attacking\s+([^\s\r\n]+)/i) || text.match(/attacking\s+([^\s\r\n]+)/i);
  if (m) { out.target = m[1]; out.service = m[1].includes("://") ? m[1].split("://")[0] : ""; }
  m = text.match(/(\d+)\s+login tries/); out.tries = m ? m[1] : "";
  for (const line of text.split(/\r?\n/)) {
    const c = line.match(/\[(\d+)\]\[([\w-]+)\]\s+host:\s*(\S+)\s+(?:misc:\s*\S+\s+)?login:\s*(\S*)\s+password:\s*(.*)$/);
    if (c) out.credentials.push({ port: c[1], service: c[2], host: c[3], login: c[4], password: c[5].trim() });
  }
  m = text.match(/(\d+)\s+valid passwords?\s+found/); if (m) out.validReported = parseInt(m[1], 10);
  return out;
}
function isHydra(name, text) { return hasToken(name, ["hydra"]) || text.includes("Hydra v") || text.toLowerCase().includes("thc-hydra"); }

function detectConfigEvidence(name, text) {
  const low = text.toLowerCase();
  if (/^\s*#?\s*PermitRootLogin\s+\S+/mi.test(text) || hasToken(name, ["sshd"])) {
    const vals = {};
    for (const key of ["PermitRootLogin", "PasswordAuthentication", "PermitEmptyPasswords", "Protocol", "X11Forwarding"]) {
      const m = text.match(new RegExp(`^\\s*${key}\\s+(\\S+)`, "mi")); if (m) vals[key] = m[1];
    }
    return ["sshd", vals];
  }
  if (text.includes("PASS_MAX_DAYS")) {
    const vals = {};
    for (const key of ["PASS_MAX_DAYS", "PASS_MIN_DAYS", "PASS_WARN_AGE", "PASS_MIN_LEN"]) {
      const m = text.match(new RegExp(`^\\s*${key}\\s+(\\d+)`, "m")); if (m) vals[key] = parseInt(m[1], 10);
    }
    return ["login_defs", vals];
  }
  const mUfw = text.match(/^Status:\s*(active|inactive)/mi), mIpt = text.match(/^Chain INPUT \(policy (\w+)/m);
  if (mUfw || mIpt || hasToken(name, ["ufw", "iptables", "nftables", "firewall"])) {
    let active = null, detail = "";
    if (mUfw) { active = mUfw[1].toLowerCase() === "active"; const d = text.match(/^Default:\s*(.+)$/m); detail = `ufw ${mUfw[1].toLowerCase()}` + (d ? ` (${d[1].trim()})` : ""); }
    else if (mIpt) { const rules = (text.match(/^(ACCEPT|DROP|REJECT)\s/gm) || []).length; active = ["DROP", "REJECT"].includes(mIpt[1].toUpperCase()) || rules > 0; detail = `iptables INPUT policy ${mIpt[1]} (${rules} rule(s))`; }
    return ["firewall", { active, detail }];
  }
  if (low.includes("system clock synchronized") || low.includes("ntp service")) {
    const m = text.match(/System clock synchronized:\s*(\w+)/i);
    return ["ntp", { synced: m ? m[1].toLowerCase() === "yes" : null }];
  }
  if (low.includes("upgradable from") || hasToken(name, ["upgradable", "updates"])) {
    return ["updates", { pending: (text.match(/upgradable from/g) || []).length, security: (text.match(/-security/g) || []).length }];
  }
  if (low.includes("auditd") && (low.includes("active:") || low.includes("loaded:"))) return ["auditd", { running: low.includes("active (running)") }];
  const su = text.match(/^(?:sudo|wheel):x:\d+:(.*)$/m);
  if (su) return ["sudo", { members: su[1].split(",").map(s => s.trim()).filter(Boolean) }];
  if (hasToken(name, ["writable", "world", "perms", "permissions", "escritura", "find"]) && /^\/\S+/m.test(text)) {
    return ["world_writable", { paths: text.split(/\r?\n/).map(l => l.trim()).filter(l => l.startsWith("/")) }];
  }
  if (/^[a-z_][\w-]*::\d*:/m.test(text) && hasToken(name, ["shadow"])) {
    return ["shadow", { empty_password: [...text.matchAll(/^([a-z_][\w-]*)::/gm)].map(m => m[1]) }];
  }
  return [null, null];
}
function isSystemMetadata(name) {
  return hasToken(name, ["hostname", "uname", "issue", "release", "osrelease", "hostnamectl"]) || ["os-release", "os-release.txt"].includes(String(name).toLowerCase());
}

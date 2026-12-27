// =============================================================================
// Infrastructure consolidation, findings, controls, report data and rendering
// (port of netspector.py)
// =============================================================================
function consolidateInfrastructure(netdiscovers, nmapHosts, sockets, extra) {
  const merged = {}, ranges = [];
  const entry = (key, ip) => merged[key] || (merged[key] = { ip: ip || key, hostname: "", mac: "", vendor: "", os: "", ports: {}, sources: new Set() });
  for (const nd of netdiscovers) {
    if (nd.range && !ranges.includes(nd.range)) ranges.push(nd.range);
    for (const [ip, info] of Object.entries(nd.hosts)) {
      const h = entry(ip, ip);
      h.mac = h.mac || info.mac || ""; h.vendor = h.vendor || info.vendor || ""; h.sources.add("Netdiscover");
    }
  }
  for (const [key, info] of Object.entries(nmapHosts)) {
    const h = entry(key, info.ip);
    for (const f of ["hostname", "mac", "vendor", "os"]) if (info[f] && !h[f]) h[f] = info[f];
    Object.assign(h.ports, info.ports || {});
    h.sources.add("Nmap");
  }
  const ordered = Object.keys(merged).sort(ipCompare);
  const macGroups = {};
  for (const ip of ordered) { const mac = (merged[ip].mac || "").trim().toUpperCase(); if (mac) (macGroups[mac] = macGroups[mac] || []).push(ip); }
  const proxyMacs = Object.fromEntries(Object.entries(macGroups).filter(([, ips]) => ips.length >= 4));
  const collapsed = {}, hidden = new Set();
  for (const [mac, ips] of Object.entries(proxyMacs)) {
    let primary = ips.filter(ip => Object.keys(merged[ip].ports).length);
    if (!primary.length) { const pref = ips.filter(ip => /\.(254|1)$/.test(ip)); primary = [pref.length ? pref[pref.length - 1] : ips[ips.length - 1]]; }
    const secondary = ips.filter(ip => !primary.includes(ip));
    if (secondary.length >= 3) {
      secondary.forEach(ip => hidden.add(ip));
      collapsed[mac] = { primary, secondary, total: ips.length, vendor: merged[primary[0]].vendor || rt("infra.network_device") };
    }
  }
  const devices = [], inventory = [];
  for (const ip of ordered) {
    if (hidden.has(ip)) continue;
    const h = merged[ip];
    const [role, roleType] = inferHostRole(h);
    const keys = sortedPortKeys(h.ports);
    const mac = (h.mac || "").trim().toUpperCase();
    const notes = [];
    if (proxyMacs[mac]) notes.push(rt("infra.note_shared_mac", { n: proxyMacs[mac].length, vendor: h.vendor || rt("infra.gateway_word") }));
    if (keys.some(k => (h.ports[k].service || "").includes("?"))) notes.push(rt("infra.note_unconfirmed"));
    if ((h.os || "").toLowerCase().includes("estimated")) notes.push(rt("infra.note_os_estimated"));
    devices.push({ ip: h.ip, hostname: h.hostname || NV, mac: h.mac || NV, vendor: h.vendor || NV, os: h.os || NV, role, role_type: roleType,
      ports: h.ports, port_list: keys, port_summary: keys.length ? keys.join(", ") : rt("infra.no_open_ports"), port_count: keys.length,
      sources: [...h.sources].sort().join(" + "), notes: notes.length ? notes.join(" ") : rt("infra.verified"), is_proxy_range: false });
    if (collapsed[mac] && ip === collapsed[mac].primary[collapsed[mac].primary.length - 1]) {
      const info = collapsed[mac], sec = info.secondary, bcast = sec.some(x => /\.(0|255)$/.test(x));
      devices.push({ ip: `${sec[0]} - ${sec[sec.length - 1]} (${sec.length} IPs)`, hostname: rt("infra.arp_alias", { n: sec.length }), mac,
        vendor: info.vendor || NV, os: rt("infra.proxy_os"), role: "proxy", role_type: "files", ports: {}, port_list: [],
        port_summary: rt("infra.proxy_ports", { n: sec.length }), port_count: 0, sources: "Netdiscover + Nmap",
        notes: rt("infra.proxy_note", { mac, total: info.total, bcast: bcast ? rt("infra.incl_bcast") : "" }), is_proxy_range: true });
    }
    const hostLabel = h.hostname && h.hostname !== h.ip ? `${h.ip} (${h.hostname})` : h.ip;
    for (const k of keys) {
      const n = h.ports[k], s = Object.keys(merged).length === 1 ? (sockets[k] || {}) : {};
      const e = extra[`${h.ip}:${k}`] || extra[k] || {};
      const service = n.service || NV, software = n.version || NV;
      const def = service.includes("?") ? rt("inv.svc_unconfirmed", { port: k, ip: h.ip, svc: service })
        : (software !== NV ? rt("inv.svc_version", { svc: service, sw: software, ip: h.ip }) : rt("inv.svc_on", { svc: service, ip: h.ip }));
      inventory.push({ host_label: hostLabel, port: k, service, software, process: s.process || NV,
        reachable: s.bind ? reachability(s.bind) : "Local network", required: e.required || NV, notes: e.notes || def });
    }
  }
  const subnets = [];
  for (const ip of ordered) { const m = ip.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$/); if (m) pushUnique(subnets, `${m[1]}.0/24`); }
  const mainRange = ranges.length ? ranges.join(", ") : (subnets.length ? subnets.join(", ") : rt("infra.local_segment"));
  const obs = [];
  for (const [mac, info] of Object.entries(collapsed)) {
    const sec = info.secondary, bcast = sec.some(x => /\.(0|255)$/.test(x));
    obs.push(rt("infra.obs_proxy", { n: obs.length + 1, mac, vendor: info.vendor, total: info.total, first: sec[0], last: sec[sec.length - 1],
      bcast: bcast ? rt("infra.obs_bcast") : "", primary: info.primary.join(", ") }));
  }
  for (const ip of ordered) {
    if (hidden.has(ip)) continue;
    const h = merged[ip];
    const unknown = Object.entries(h.ports).filter(([, i]) => (i.service || "").includes("?")).map(([k, i]) => `${k} (${i.service})`);
    const est = (h.os || "").toLowerCase().includes("estimated");
    if (unknown.length || est) {
      const details = [];
      if (est) details.push(rt("infra.amb_os", { os: h.os }));
      if (unknown.length) details.push(rt("infra.amb_ports", { list: unknown.join(", ") }));
      obs.push(rt("infra.obs_ambiguous", { n: obs.length + 1, ip, vendor: h.vendor || "Host", details: details.join(rt("common.and")) }));
    }
  }
  if (!obs.length && devices.length) obs.push(rt("infra.obs_summary", { n: devices.length, range: mainRange, ports: inventory.length }));
  return [devices, inventory, {
    range: mainRange, subnets, total_ips: ordered.length, unique_macs: Object.keys(macGroups).length || devices.length, proxy_ips: hidden.size,
    proxy_active: Object.keys(proxyMacs).length > 0, hosts_with_ports: devices.filter(d => d.port_count > 0).length,
    total_ports: inventory.length, auto_notes: obs.join("\n\n"),
  }];
}

function buildTopologySvg(devices, summary) {
  if (!devices.length) return `<p style="color:var(--text-muted);">${escRaw(rt("topo.empty"))}</p>`;
  const proxy = summary.proxy_active, phys = summary.unique_macs;
  const devicesKpi = proxy ? rt("topo.phys_proxy", { phys, ips: summary.total_ips }) : String(phys);
  const cols = Math.min(4, Math.max(1, devices.length));
  const rows = [];
  for (let i = 0; i < devices.length; i += cols) rows.push(devices.slice(i, i + cols));
  const W = 920, CW = 204, CH = 128, GX = 18, RG = 168, TB = 92, H = TB + rows.length * RG + 20, CX = W / 2;
  const colors = { gateway: "#0284c7", dc: "#7c3aed", db: "#0d9488", web: "#2563eb", files: "#d97706", server: "#1b3a5f", host: "#475569" };
  const short = (s, n) => { s = String(s); return s.length <= n ? s : s.slice(0, n - 2) + ".."; };
  const els = [];
  els.push(`<line x1="${CX}" y1="58" x2="${CX}" y2="${TB + (rows.length - 1) * RG}" class="svg-line" stroke-width="2.5" stroke-dasharray="5,3"/>`);
  els.push(`<g><rect x="${CX - 195}" y="12" width="390" height="46" rx="7" fill="#1b3a5f" stroke="#2563eb" stroke-width="1.8"/>
    <text x="${CX}" y="31" text-anchor="middle" fill="#ffffff" font-size="11.5" font-weight="700" font-family="Segoe UI, Arial, sans-serif">${escRaw(rt("topo.segment"))}: ${escRaw(short(summary.range, 34))}</text>
    <text x="${CX}" y="47" text-anchor="middle" fill="#93c5fd" font-size="10" font-family="Consolas, monospace">${escRaw(rt("topo.kpi_line", { devices: devicesKpi, srv: summary.hosts_with_ports, ports: summary.total_ports }))}</text></g>`);
  rows.forEach((row, r) => {
    const n = row.length, startX = (W - (n * CW + (n - 1) * GX)) / 2, busY = TB + r * RG, cardY = busY + 20;
    const firstCx = startX + CW / 2, lastCx = startX + (n - 1) * (CW + GX) + CW / 2;
    els.push(`<line x1="${Math.min(firstCx, CX).toFixed(1)}" y1="${busY}" x2="${Math.max(lastCx, CX).toFixed(1)}" y2="${busY}" class="svg-line" stroke-width="2"/>`);
    els.push(`<circle cx="${CX}" cy="${busY}" r="4" fill="#2563eb"/>`);
    row.forEach((d, c) => {
      const x = startX + c * (CW + GX), cx = x + CW / 2, color = colors[d.role_type] || "#475569";
      els.push(`<line x1="${cx.toFixed(1)}" y1="${busY}" x2="${cx.toFixed(1)}" y2="${cardY}" class="svg-line" stroke-width="1.8"/><circle cx="${cx.toFixed(1)}" cy="${busY}" r="3.2" fill="${color}"/>`);
      const sub = ![NV, d.ip].includes(d.hostname) ? d.hostname : (d.vendor !== NV ? d.vendor : rt("topo.host_detected"));
      let pts, fill, bg;
      if (d.port_list.length) { pts = rt("topo.ports_n", { n: d.port_list.length, list: d.port_list.slice(0, 4).join(", ") + (d.port_list.length > 4 ? ` (+${d.port_list.length - 4})` : "") }); fill = "#15803d"; bg = "#dcfce7"; }
      else if (d.is_proxy_range) { pts = rt("topo.proxy_card"); fill = "#b45309"; bg = "#fef3c7"; }
      else { pts = rt("topo.arp_only"); fill = "#475569"; bg = "#f1f5f9"; }
      els.push(`<g><rect x="${x.toFixed(1)}" y="${cardY}" width="${CW}" height="${CH}" rx="6" class="svg-card" stroke="${color}" stroke-width="1.6"/>
        <rect x="${x.toFixed(1)}" y="${cardY}" width="${CW}" height="22" rx="5" fill="${color}"/>
        <text x="${cx.toFixed(1)}" y="${cardY + 14.5}" text-anchor="middle" fill="#ffffff" font-size="9.5" font-weight="700" font-family="Segoe UI, Arial, sans-serif">${escRaw(short(rt("role." + d.role), 28).toUpperCase())}</text>
        <text x="${cx.toFixed(1)}" y="${cardY + 39}" text-anchor="middle" class="svg-text-main" font-size="11.5" font-weight="700" font-family="Consolas, monospace">${escRaw(short(d.ip, 26))}</text>
        <text x="${cx.toFixed(1)}" y="${cardY + 55}" text-anchor="middle" class="svg-text-muted" font-size="10" font-family="Segoe UI, Arial, sans-serif">${escRaw(short(sub, 27))}</text>
        <text x="${cx.toFixed(1)}" y="${cardY + 71}" text-anchor="middle" class="svg-text-muted" font-size="9.5" font-family="Consolas, monospace">${escRaw(short(d.mac !== NV ? d.mac : rt("topo.no_mac"), 24))}</text>
        <text x="${cx.toFixed(1)}" y="${cardY + 86}" text-anchor="middle" class="svg-text-muted" font-size="9.5" font-family="Segoe UI, Arial, sans-serif">${escRaw(short(d.os !== NV ? d.os : rt("topo.no_os"), 27))}</text>
        <rect x="${(x + 10).toFixed(1)}" y="${cardY + 96}" width="${CW - 20}" height="22" rx="4" fill="${bg}"/>
        <text x="${cx.toFixed(1)}" y="${cardY + 110.5}" text-anchor="middle" fill="${fill}" font-size="9.5" font-weight="700" font-family="Consolas, monospace">${escRaw(short(pts, 29))}</text></g>`);
    });
  });
  const kpi = (l, v) => `<div class="topo-kpi"><span class="topo-kpi-label">${escRaw(l)}</span><span class="topo-kpi-val">${escRaw(v)}</span></div>`;
  return `<div class="topo-box"><div class="topo-kpis">${kpi(rt("topo.kpi.subnet"), summary.range)}${kpi(rt(proxy ? "topo.kpi.devices_phys" : "topo.kpi.devices"), devicesKpi)}
    ${kpi(rt("topo.kpi.with_services"), summary.hosts_with_ports)}${kpi(rt("topo.kpi.total_ports"), summary.total_ports)}</div>
    <div class="topo-svg-container"><svg viewBox="0 0 ${W} ${H}" width="100%" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="${escRaw(rt("topo.aria"))}">
    <rect x="0" y="0" width="${W}" height="${H}" rx="8" class="svg-bg"/>${els.join("")}</svg></div></div>`;
}

function buildHostInventory(ports, sockets, extra) {
  const keys = [...new Set([...Object.keys(ports), ...Object.keys(sockets)])].sort((a, b) => splitKey(a)[0] - splitKey(b)[0]);
  return keys.map(k => {
    const n = ports[k] || {}, s = sockets[k] || {}, e = extra[k] || {}, service = n.service || NV;
    return { host_label: "", port: k, service, software: n.version || NV, process: s.process || NV,
      reachable: s.bind ? reachability(s.bind) : "Local network", required: e.required || NV,
      notes: e.notes || (service !== NV ? rt("inv.detected", { svc: service }) : "") };
  });
}

function makeFinding(title, severity, component, description, detection, evidence, recommendation, o = {}) {
  return { title, cve: o.cve || NV, cvss: o.cvss || "", component, description, detection, evidence, severity,
    likelihood_impact: rt("common.likelihood", { sev: label(severity, "severity") }), exploit: o.exploit || NV, status: "Open",
    recommendation, action: recommendation ? recommendation.split(". ")[0].replace(/\.$/, "") + "." : "",
    mitigation: o.mitigation || rt("common.mitigation_default"), owner: o.owner || rt("owner.sysadmin"), due_date: "",
    effort: SEVERITY_EFFORT[severity] || "Low", plan_status: "Pending", priority: o.priority || SEVERITY_PRIORITY[severity] || "3", source: o.source || "network" };
}

function buildNseFindings(nmapHosts) {
  const out = [];
  for (const key of Object.keys(nmapHosts).sort(ipCompare)) {
    const h = nmapHosts[key];
    for (const sc of h.scripts || []) {
      const name = sc.script, text = sc.output || "", port = sc.port;
      if (!text || text.startsWith("ERROR")) continue;
      const svc = port ? (h.ports[port] || {}) : {};
      const comp = port ? `${h.ip}:${port}` : h.ip;
      const snippet = text.length <= 600 ? text : text.slice(0, 597) + "...";
      const det = rt("nse.detection", { script: name });
      const web = { owner: rt("owner.web") };
      if (name === "vulners" || name === "vulscan") {
        const seen = new Map();
        for (const m of text.matchAll(/(CVE-\d{4}-\d{4,})\s+(\d+(?:\.\d)?)/g)) seen.set(m[1], Math.max(seen.get(m[1]) || 0, parseFloat(m[2])));
        if (!seen.size) continue;
        const scores = [...seen.entries()].sort((a, b) => b[1] - a[1]);
        const top = scores[0][1];
        const product = [svc.service, svc.version].filter(Boolean).join(" ") || comp;
        out.push(makeFinding(rt("nse.vulners.title", { product }), severityFromCvss(top), comp, rt("nse.vulners.desc", { n: scores.length, top }), det,
          scores.slice(0, 8).map(([c, s]) => `${c} (${s})`).join(", "), rt("nse.vulners.rec"),
          { cve: scores.slice(0, 5).map(x => x[0]).join(", "), cvss: top.toFixed(1), exploit: text.includes("*EXPLOIT*") ? rt("nse.exploit_public") : NV }));
      } else if (/State:\s*(?:LIKELY\s+)?VULNERABLE/.test(text)) {
        const mt = text.match(/VULNERABLE:\s*\n\s*(.+)/), mr = text.match(/Risk factor:\s*(\w+)/i);
        const ids = [...new Set([...text.matchAll(/CVE[:-](\d{4}-\d{4,})/g)].map(m => `CVE-${m[1]}`))];
        out.push(makeFinding(mt ? mt[1].trim() : name, mr ? severityNorm(mr[1]) : "High", comp, rt("nse.vuln.desc", { script: name }), det, snippet,
          rt("nse.vuln.rec"), { cve: ids.join(", ") || NV }));
      } else if (name === "http-cookie-flags" && text.includes("flag not set")) {
        out.push(makeFinding(rt("nse.cookie.title"), "Low", comp, rt("nse.cookie.desc"), det, snippet, rt("nse.cookie.rec"), { cve: "CWE-1004 / CWE-614", ...web }));
      } else if (name === "http-csrf" && text.includes("Found the following possible CSRF")) {
        out.push(makeFinding(rt("nse.csrf.title"), "Medium", comp, rt("nse.csrf.desc", { n: (text.match(/Path:\s*\S+/g) || []).length }), det, snippet, rt("nse.csrf.rec"), { cve: "CWE-352", ...web }));
      } else if (name === "http-enum" && /directory listing|w\/ listing/i.test(text)) {
        out.push(makeFinding(rt("nse.listing.title"), "Low", comp, rt("nse.listing.desc", { n: (text.match(/listing/gi) || []).length }), det, snippet, rt("nse.listing.rec"), { cve: "CWE-548", ...web }));
      } else if (name === "http-internal-ip-disclosure" && text.includes("Leaked")) {
        out.push(makeFinding(rt("nse.iplead.title"), "Low", comp, rt("nse.iplead.desc"), det, snippet, rt("nse.iplead.rec"), { cve: "CWE-200", ...web }));
      } else if (name === "ftp-anon" && text.includes("Anonymous FTP login allowed")) {
        out.push(makeFinding(rt("nse.ftpanon.title"), "High", comp, rt("nse.ftpanon.desc"), det, snippet, rt("nse.ftpanon.rec"), { cve: "CWE-284" }));
      } else if (name === "ssl-enum-ciphers") {
        const weak = text.match(/least strength:\s*([C-F])/);
        const old = ["SSLv3", "TLSv1.0", "TLSv1.1"].filter(p => new RegExp(`^\\s*${p.replace(".", "\\.")}:`, "m").test(text));
        if (weak || old.length) out.push(makeFinding(rt("nse.tls.title"), "Medium", comp, rt("nse.tls.desc", { protos: old.join(", ") || "-", grade: weak ? weak[1] : "-" }), det, snippet, rt("nse.tls.rec"), { cve: "CWE-326" }));
      } else if ((name === "smb-security-mode" || name === "smb2-security-mode") && /not required|disabled/i.test(text)) {
        out.push(makeFinding(rt("nse.smb.title"), "Medium", comp, rt("nse.smb.desc"), det, snippet, rt("nse.smb.rec"), { cve: "CWE-300" }));
      } else if (name === "http-methods" && text.includes("Potentially risky methods")) {
        const m = text.match(/Potentially risky methods:\s*(.+)/);
        out.push(makeFinding(rt("nse.methods.title"), "Low", comp, rt("nse.methods.desc", { methods: m ? m[1].trim() : "" }), det, snippet, rt("nse.methods.rec"), { cve: "CWE-650", ...web }));
      }
    }
  }
  return out;
}

function buildHydraFindings(runs, showSecrets) {
  return runs.filter(r => r.credentials.length).map(run => {
    const creds = run.credentials;
    const shown = creds.slice(0, 10).map(c => `${c.login}:${showSecrets ? c.password : maskSecret(c.password)}`).join(", ");
    const targets = [...new Set(creds.map(c => `${c.host}:${c.port} (${c.service})`))].sort();
    return makeFinding(rt("hydra.title"), "Critical", targets.join(", "), rt("hydra.desc", { n: creds.length }),
      rt("hydra.detection", { target: run.target || targets.join(", "), tries: run.tries || "?" }), rt("hydra.evidence", { file: run.file, creds: shown }),
      rt("hydra.rec"), { cve: "CWE-521 / CWE-1391", exploit: rt("hydra.exploit"), mitigation: rt("hydra.mitigation") });
  });
}

function buildHostControls(ev) {
  const cfg = ev.config, A = [], N = [], F = [], U = [], L = [];
  const sshd = cfg.sshd;
  if (sshd && sshd.PermitRootLogin) {
    const v = sshd.PermitRootLogin;
    A.push([rt("ctl.root_ssh"), "grep PermitRootLogin /etc/ssh/sshd_config", `PermitRootLogin ${v}`, ["no", "prohibit-password", "without-password", "forced-commands-only"].includes(v.toLowerCase()) ? "Pass" : "Fail"]);
  } else A.push([rt("ctl.root_ssh"), "grep PermitRootLogin /etc/ssh/sshd_config", NV, NV]);
  if (sshd && sshd.PasswordAuthentication) A.push([rt("ctl.ssh_pwd"), "grep PasswordAuthentication /etc/ssh/sshd_config", `PasswordAuthentication ${sshd.PasswordAuthentication}`, sshd.PasswordAuthentication.toLowerCase() === "no" ? "Pass" : "Partial"]);
  const ld = cfg.login_defs;
  if (ld) {
    const mx = ld.PASS_MAX_DAYS, mn = ld.PASS_MIN_DAYS, wa = ld.PASS_WARN_AGE;
    const ok = mx !== undefined && mx <= 90 && (mn || 0) >= 1 && (wa || 0) >= 7;
    A.push([rt("ctl.pwd_policy"), "/etc/login.defs", `PASS_MAX_DAYS: ${mx} / PASS_MIN_DAYS: ${mn} / PASS_WARN_AGE: ${wa}`, ok ? "Pass" : "Fail"]);
  } else A.push([rt("ctl.pwd_policy"), "/etc/login.defs, /etc/security/pwquality.conf", NV, NV]);
  const awk = "awk -F: '($2==\"\"){print $1}' /etc/shadow";
  if (cfg.shadow) A.push([rt("ctl.empty_pwd"), awk, cfg.shadow.empty_password.join(", ") || rt("common.none"), cfg.shadow.empty_password.length ? "Fail" : "Pass"]);
  else A.push([rt("ctl.empty_pwd"), awk, NV, NV]);
  if (cfg.sudo) A.push([rt("ctl.sudo"), "getent group sudo", cfg.sudo.members.join(", ") || rt("common.none"), cfg.sudo.members.length <= 2 ? "Pass" : "Partial"]);
  else A.push([rt("ctl.sudo"), "getent group sudo", NV, NV]);
  if (ev.hydra.length) {
    const found = ev.hydra.reduce((n, r) => n + r.credentials.length, 0);
    const tries = ev.hydra.map(r => r.tries).filter(Boolean).join(", ") || "?";
    A.push([rt("ctl.weak_creds"), "THC-Hydra", found ? rt("ctl.weak_creds_bad", { n: found }) : rt("ctl.weak_creds_ok", { tries }), found ? "Fail" : "Pass"]);
  }
  A.push([rt("ctl.mfa"), rt("ctl.mfa_how"), NV, NV]);
  const fw = cfg.firewall;
  N.push(fw && fw.active !== null ? [rt("ctl.firewall"), "ufw status verbose / iptables -L -n", fw.detail, fw.active ? "Pass" : "Fail"] : [rt("ctl.firewall"), "ufw status verbose / iptables -L -n", NV, NV]);
  const sk = Object.entries(ev.sockets);
  if (sk.length) {
    const exposed = sk.filter(([, v]) => reachability(v.bind) !== "Localhost only").length;
    N.push([rt("ctl.listening"), "ss -tulpn", rt("ctl.listening_val", { exposed, local: sk.length - exposed }), exposed <= 3 ? "Pass" : "Partial"]);
  } else N.push([rt("ctl.listening"), "ss -tulpn", NV, NV]);
  if (Object.keys(ev.ports).length) {
    const clear = Object.keys(ev.ports).filter(k => [21, 23, 69, 110, 143, 512, 513, 514].includes(splitKey(k)[0]));
    N.push([rt("ctl.cleartext"), "nmap -sV", clear.join(", ") || rt("common.none"), clear.length ? "Fail" : "Pass"]);
  }
  const ww = cfg.world_writable;
  F.push(ww ? [rt("ctl.world_writable"), "find / -xdev -type f -perm -0002", ww.paths.length ? rt("ctl.n_files", { n: ww.paths.length }) : rt("common.none"), ww.paths.length ? "Fail" : "Pass"]
    : [rt("ctl.world_writable"), "find / -xdev -type f -perm -0002", NV, NV]);
  F.push([rt("ctl.mounts"), "mount, /etc/fstab", NV, NV]);
  const up = cfg.updates;
  U.push(up ? [rt("ctl.updated"), "apt list --upgradable", rt("ctl.updates_val", { n: up.pending, s: up.security }), up.pending === 0 ? "Pass" : (up.security ? "Fail" : "Partial")]
    : [rt("ctl.updated"), "apt list --upgradable", NV, NV]);
  U.push([rt("ctl.auto_updates"), "unattended-upgrades", NV, NV]);
  const au = cfg.auditd, ntp = cfg.ntp;
  L.push([rt("ctl.auditd"), "systemctl status auditd", au ? rt(au.running ? "ctl.running" : "ctl.not_running") : NV, au ? (au.running ? "Pass" : "Fail") : NV]);
  L.push([rt("ctl.central_logs"), "/etc/rsyslog.d/", NV, NV]);
  const ntpOk = ntp && ntp.synced !== null;
  L.push([rt("ctl.ntp"), "timedatectl", ntpOk ? rt(ntp.synced ? "ctl.synced" : "ctl.not_synced") : NV, ntpOk ? (ntp.synced ? "Pass" : "Fail") : NV]);
  L.push([rt("ctl.backups"), rt("ctl.backups_how"), NV, NV]);
  const sections = [{ title: rt("ctl.s1"), rows: A }, { title: rt("ctl.s2"), rows: N }, { title: rt("ctl.s3"), rows: F }, { title: rt("ctl.s4"), rows: U }, { title: rt("ctl.s5"), rows: L }];
  const webPorts = Object.entries(ev.ports).filter(([k, v]) => [80, 443, 8000, 8080, 8443].includes(splitKey(k)[0]) || (v.service || "").includes("http"));
  if (webPorts.length) {
    const banners = webPorts.filter(([, v]) => v.version && /\d/.test(v.version)).map(([k, v]) => `${k}: ${v.version}`);
    const https = webPorts.some(([k, v]) => [443, 8443].includes(splitKey(k)[0]) || /https|ssl/.test(v.service || ""));
    sections.push({ title: rt("ctl.s6"), rows: [
      [rt("ctl.web_version"), "nmap -sV / curl -I", banners.join(", ") || rt("ctl.web_version_ok"), banners.length ? "Fail" : "Pass"],
      [rt("ctl.web_https"), "nmap --script ssl-enum-ciphers -p 443", rt(https ? "ctl.https_on" : "ctl.https_off"), https ? "Pass" : "Fail"],
      [rt("ctl.web_headers"), "curl -I https://<host>", NV, NV],
    ] });
  }
  return sections;
}

function buildInfraControlsAndFindings(inventory, summary) {
  const proxyIps = summary.proxy_ips, plain = [], banners = [], risky = [];
  let hasHttps = false;
  for (const it of inventory) {
    const p = it.port, host = it.host_label, sw = it.software, srv = it.service.toLowerCase();
    if (["443/tcp", "8443/tcp"].includes(p) || srv.includes("https") || srv.includes("ssl")) hasHttps = true;
    if (["80/tcp", "8080/tcp"].includes(p) && !srv.includes("https")) plain.push(`${host} (${p} - ${sw !== NV ? sw : it.service})`);
    if (sw && sw !== NV && /\d/.test(sw)) banners.push(`${host} (${p}: ${sw})`);
    if (/^(21|23|2000|5060)\//.test(p)) risky.push(`${host} (${p} ${it.service})`);
  }
  const controls = [
    { title: rt("ictl.s1"), rows: [
      [rt("ictl.proxy"), rt("ictl.proxy_how"), proxyIps ? rt("ictl.proxy_bad", { n: proxyIps }) : rt("ictl.proxy_ok"), proxyIps ? "Fail" : "Pass"],
      [rt("ictl.macs"), rt("ictl.macs_how"), rt("ictl.macs_val", { macs: summary.unique_macs, ips: summary.total_ips }), proxyIps === 0 ? "Pass" : NV],
    ] },
    { title: rt("ictl.s2"), rows: [
      [rt("ictl.surface"), "nmap -sV", rt("ictl.surface_val", { hosts: summary.hosts_with_ports, ports: summary.total_ports }), summary.total_ports <= 5 ? "Pass" : "Partial"],
      [rt("ictl.cleartext"), "nmap -sV", risky.length ? rt("ictl.exposed", { list: risky.join(", ") }) : rt("ictl.cleartext_ok"), risky.length ? "Fail" : "Pass"],
    ] },
    { title: rt("ictl.s3"), rows: [
      [rt("ictl.https"), "nmap -p 80,443,8080", plain.length ? rt("ictl.http_bad", { list: plain.join(", ") }) : rt(hasHttps ? "ictl.https_on" : "ictl.no_web"),
        plain.length && !hasHttps ? "Fail" : (plain.length ? "Partial" : "Pass")],
      [rt("ictl.banners"), "nmap -sV", banners.length ? rt("ictl.exposed", { list: banners.join(", ") }) : rt("ictl.banners_ok"), banners.length ? "Fail" : "Pass"],
    ] },
  ];
  const findings = [], net = { owner: rt("owner.network") };
  if (plain.length || banners.length) {
    const comp = (plain.length ? plain : banners).join(", ");
    findings.push(makeFinding(rt("ifind.http.title"), "Medium", comp, rt("ifind.http.desc"), rt("ifind.nmap_detection"), rt("ifind.nmap_evidence", { comp }),
      rt("ifind.http.rec"), { cve: "CWE-319 / CWE-200", exploit: rt("ifind.http.exploit"), mitigation: rt("ifind.http.mitigation"), priority: "1", ...net }));
  }
  if (risky.length) {
    const comp = risky.join(", ");
    findings.push(makeFinding(rt("ifind.risky.title"), "Medium", comp, rt("ifind.risky.desc"), rt("ifind.nmap_detection"), rt("ifind.open_ports", { comp }),
      rt("ifind.risky.rec"), { cve: "CWE-284", mitigation: rt("ifind.risky.mitigation"), ...net }));
  }
  if (proxyIps) {
    findings.push(makeFinding(rt("ifind.proxy.title"), "Low", rt("ifind.proxy.comp", { range: summary.range, n: proxyIps }), rt("ifind.proxy.desc"),
      rt("ifind.proxy.detection"), summary.auto_notes || rt("ifind.proxy.evidence"), rt("ifind.proxy.rec"),
      { cve: "CWE-706", exploit: rt("ifind.proxy.exploit"), mitigation: rt("ifind.proxy.mitigation"), ...net }));
  }
  return [controls, findings];
}

// ----------------------------------------------------------------- Evidence scanning
function mergeNmapHosts(ev, hosts) {
  const isPlaceholder = v => !v || !v.version || /^(Web application|Aplicación web)/.test(v.version);
  for (const [key, info] of Object.entries(hosts)) {
    ev.scanned_hosts.add(key);
    const cur = ev.nmap_hosts[key] || (ev.nmap_hosts[key] = newHost(info.ip, info.hostname || ""));
    for (const f of ["hostname", "mac", "vendor", "os"]) if (info[f] && !cur[f]) cur[f] = info[f];
    for (const [pk, pv] of Object.entries(info.ports)) {
      if (isPlaceholder(cur.ports[pk])) cur.ports[pk] = { ...pv };
      if (isPlaceholder(ev.ports[pk])) ev.ports[pk] = { ...pv };
    }
    cur.scripts.push(...(info.scripts || []));
  }
  const vals = Object.values(hosts);
  if (vals.length) {
    const first = vals[0];
    if (!ev.auto.host) ev.auto.host = first.hostname || first.ip;
    const ipMac = first.ip + (first.mac ? ` / ${first.mac}` : "");
    if (!ev.auto.ip_mac || (ipMac.includes("/") && !ev.auto.ip_mac.includes("/"))) ev.auto.ip_mac = ipMac;
    if (first.os && !ev.auto.os) ev.auto.os = first.os;
  }
}

function scanEvidence(filesMap, showSecrets) {
  const ev = { auto: {}, ports: {}, sockets: {}, annexes: [], netdiscovers: [], nmap_hosts: {}, scanned_hosts: new Set(), tools: [], web_scans: [], config: {}, hydra: [] };
  const setAuto = (k, v) => { if (v && !ev.auto[k]) ev.auto[k] = v; };
  for (const name of [...filesMap.keys()].sort()) {
    const lower = name.toLowerCase();
    if (RESERVED_FILES.has(lower) || lower.endsWith(".bak")) continue;
    const text = filesMap.get(name);
    if (!text || isOwnReport(name, text)) continue;
    const ext = (lower.match(/\.[^.]+$/) || [""])[0];

    if (isZapReport(name, text) || isBurpReport(name, text)) {
      const data = isZapReport(name, text) ? parseZapReport(text, name) : parseBurpReport(text, name);
      ev.web_scans.push(data);
      const sites = data.sites.slice(0, 2).join(", ") || name;
      ev.tools.push([data.tool, data.version, rt(data.tool === "OWASP ZAP" ? "tool.zap_usage" : "tool.burp_usage", { n: data.alerts.length }), `${data.tool} -> ${sites} (${name})`, data.date]);
      for (const hw of data.hosts) {
        const port = parseInt(hw.port, 10) || 80, srv = hw.ssl || [443, 8443].includes(port) ? "https" : "http";
        const ver = rt("tool.webapp", { url: hw.url || hw.host }), k = portKey(port, "tcp");
        if (!ev.ports[k]) ev.ports[k] = { service: srv, version: ver };
        if (hw.host) {
          setAuto("host", hw.hostname || hw.host); setAuto("ip_mac", hw.host);
          const hh = ev.nmap_hosts[hw.host] || (ev.nmap_hosts[hw.host] = newHost(hw.host, hw.hostname || hw.host));
          if (!hh.ports[k]) hh.ports[k] = { service: srv, version: ver };
        }
      }
      ev.annexes.push([name, text, rt("annex.rel.web", { tool: data.tool })]);
      continue;
    }
    if (ext === ".xml" && isNmapXml(text)) {
      const [hosts, meta] = parseNmapXml(text);
      mergeNmapHosts(ev, hosts);
      ev.tools.push(["Nmap", meta.version || NV, rt("tool.nmap_usage", { n: Object.keys(hosts).length }), meta.args || `nmap -oX (${name})`, meta.start]);
      ev.annexes.push([name, text, rt("annex.rel.nmap")]);
      continue;
    }
    if ([".html", ".htm", ".json", ".xml"].includes(ext)) continue;
    if (isNetdiscover(name, text)) {
      const nd = parseNetdiscover(text);
      if (Object.keys(nd.hosts).length) { ev.netdiscovers.push(nd); ev.tools.push(["Netdiscover", NV, rt("tool.netdiscover_usage"), `netdiscover (${name})`, ""]); }
      ev.annexes.push([name, stripAnsi(text), rt("annex.rel.netdiscover")]);
      continue;
    }
    if (lower.includes("nmap") || text.includes("Nmap scan report") || /^PORT\s+STATE\s+SERVICE/m.test(text)) {
      const hosts = parseNmapHosts(text, name);
      mergeNmapHosts(ev, hosts);
      const mv = text.match(/Nmap\s+([\d.]+)/), mc = text.match(/Nmap .* as:\s*([^\r\n]+)/), md = text.match(/Starting Nmap [\d.]+ .* at (\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2})/);
      const mk = text.match(/OS details:\s*(Linux\s+[\d.X]+[^\r\n]*)/i), mu = text.match(/Uptime guess:\s*([^\r\n]+)/i);
      if (mk) setAuto("kernel", mk[1].trim());
      if (mu) setAuto("last_boot", mu[1].trim());
      ev.tools.push(["Nmap", mv ? mv[1] : NV, rt("tool.nmap_usage", { n: Object.keys(hosts).length }), mc ? mc[1].trim() : `nmap (${name})`, md ? md[1] : ""]);
      ev.annexes.push([name, text, rt("annex.rel.nmap")]);
      continue;
    }
    if (isHydra(name, text)) {
      const run = parseHydra(text);
      run.file = name;
      ev.hydra.push(run);
      ev.tools.push(["THC-Hydra", run.version || NV, rt("tool.hydra_usage"), `hydra -> ${run.target || name} (${name})`, run.start]);
      const shown = showSecrets ? text : text.replace(/(login:\s*\S*\s+password:\s*)(.+)$/gm, (m, a, b) => a + maskSecret(b.trim()));
      ev.annexes.push([name, shown, rt("annex.rel.hydra")]);
      continue;
    }
    const [kind, parsed] = detectConfigEvidence(name, text);
    if (kind) { ev.config[kind] = parsed; ev.annexes.push([name, text, rt("annex.rel.config")]); continue; }
    if (isSsOutput(name, text)) {
      Object.assign(ev.sockets, parseSs(text));
      ev.tools.push(["ss / netstat", NV, rt("tool.ss_usage"), `ss -tulpn (${name})`, ""]);
      ev.annexes.push([name, text, rt("annex.rel.ss")]);
      continue;
    }
    if (isSystemMetadata(name)) {
      const first = text.trim().split(/\r?\n/)[0] || "";
      if (first.includes("Linux ")) setAuto("kernel", first);
      const mp = text.match(/^PRETTY_NAME="?([^"\n]+)/m), md = text.match(/(Ubuntu|Debian|CentOS|Red Hat|Fedora|Arch|Kali|Rocky|AlmaLinux|Windows)[^\n\r"]*/i);
      setAuto("os", mp ? mp[1].trim() : (md ? md[0].trim() : ""));
      if (hasToken(name, ["hostname"]) && first && !first.includes(" ")) setAuto("host", first);
      ev.annexes.push([name, text, rt("annex.rel.system")]);
      continue;
    }
    ev.annexes.push([name, text, rt("annex.rel.other")]);
  }
  return ev;
}

// ----------------------------------------------------------------- Report data
function parseDate(v) {
  const s = String(v || "").trim().slice(0, 10);
  let m = s.match(/^(\d{1,2})[\/-](\d{1,2})[\/-](\d{4})$/);
  if (m) return new Date(+m[3], +m[2] - 1, +m[1]);
  m = s.match(/^(\d{4})[\/-](\d{1,2})[\/-](\d{1,2})$/);
  if (m) return new Date(+m[1], +m[2] - 1, +m[3]);
  return null;
}
function formatDate(d) {
  const dd = String(d.getDate()).padStart(2, "0"), mm = String(d.getMonth() + 1).padStart(2, "0"), yy = d.getFullYear();
  return reportLanguage === "es" ? `${dd}/${mm}/${yy}` : `${yy}-${mm}-${dd}`;
}
function dueDateFor(auditDate, sev) {
  const d = parseDate(auditDate);
  if (!d) return auditDate || NV;
  d.setDate(d.getDate() + (DUE_DAYS[sev] || 90));
  return formatDate(d);
}
function findInput(filesMap, kind) {
  for (const n of INPUT_FILES[kind]) for (const [name, text] of filesMap) if (name.toLowerCase() === n) return text;
  return null;
}
function loadManualFindings(text) {
  return parseBlocks(text).map(b => {
    const f = applyAliases(b, FINDING_ALIASES);
    const score = parseCvss(f.cvss);
    const sev = f.severity ? severityNorm(f.severity) : (score !== null ? severityFromCvss(score) : "Medium");
    return { title: f.title || NV, cve: f.cve || NV, cvss: score !== null ? score.toFixed(1) : "", component: f.component || NV,
      description: f.description || NV, detection: f.detection || NV, evidence: f.evidence || NV, severity: sev,
      likelihood_impact: f.likelihood_impact || rt("common.likelihood", { sev: label(sev, "severity") }), exploit: f.exploit || NV,
      status: f.status || "Open", recommendation: f.recommendation || NV, action: f.action || "", mitigation: f.mitigation || NV,
      owner: f.owner || rt("owner.sysadmin"), due_date: f.due_date || "", effort: f.effort || SEVERITY_EFFORT[sev] || "Medium",
      plan_status: f.plan_status || "Pending", priority: f.priority || SEVERITY_PRIORITY[sev] || "3", source: "manual" };
  });
}

function collectReportData(filesMap, overrides = {}) {
  let g = {};
  const generalText = findInput(filesMap, "general");
  if (generalText) g = applyAliases(parseKv(generalText), GENERAL_ALIASES);
  reportLanguage = overrides.report_lang || (["en", "es"].includes((g.language || "").slice(0, 2)) ? g.language.slice(0, 2) : null) || reportLanguage;
  const ev = scanEvidence(filesMap, overrides.show_secrets);
  const extra = {};
  const servicesText = findInput(filesMap, "services");
  if (servicesText) for (const [port, required, notes] of parseTable(servicesText, 3)) extra[port] = { required: required || NV, notes };
  const [devices, inventoryInfra, net] = consolidateInfrastructure(ev.netdiscovers, ev.nmap_hosts, ev.sockets, extra);
  const modeCfg = norm(overrides.mode || g.mode || "auto");
  let mode;
  if (["infra", "infrastructure", "infraestructura", "red", "network"].includes(modeCfg)) mode = "infra";
  else if (["host", "equipo", "single", "individual"].includes(modeCfg)) mode = "host";
  else mode = ev.netdiscovers.length || ev.scanned_hosts.size > 1 ? "infra" : "host";  // web reports alone stay in host mode
  const now = new Date();
  if (overrides.date) g.date = overrides.date;
  if (!g.date) g.date = formatDate(now);
  const web = consolidateWebAudit(ev.web_scans);
  const auto = { ...ev.auto };
  if (mode === "infra" && devices.length) {
    const macsTxt = rt("sum.macs", { n: net.unique_macs }) + (net.proxy_ips ? rt("sum.macs_proxy", { n: net.total_ips }) : "");
    auto.asset = rt("auto.asset_infra", { range: net.range, macs: macsTxt });
    auto.analysis_type = rt("auto.analysis_infra");
    let sample = devices.filter(d => !d.is_proxy_range).slice(0, 6).map(d => d.ip).join(", ");
    if (net.proxy_ips) sample += rt("auto.proxy_sample", { n: net.proxy_ips });
    auto.host = rt("auto.segment", { range: net.range, macs: macsTxt });
    auto.ip_mac = sample;
    const oses = [...new Set(devices.filter(d => d.os !== NV && !d.is_proxy_range).map(d => d.os))].sort();
    if (oses.length) auto.os = oses.slice(0, 4).join(" / ");
    const roles = [...new Set(devices.filter(d => !d.is_proxy_range).map(d => rt("role." + d.role)))].sort();
    auto.device_type = rt("auto.device_infra", { roles: roles.slice(0, 3).join(", ") });
    auto.role = rt("auto.role_infra", { hosts: net.hosts_with_ports, ports: net.total_ports });
    auto.network_notes = net.auto_notes;
    auto.summary = rt("sum.infra", { range: net.range, ips: net.total_ips, macs: net.unique_macs,
      proxy: net.proxy_ips ? rt("sum.infra_proxy", { n: net.proxy_ips }) : ". ", ports: net.total_ports, hosts: net.hosts_with_ports });
  }
  if (web.active) {
    const sites = web.sites.slice(0, 3).join(", ") || "HTTP/HTTPS", tools = web.tools.join(" / ");
    if (mode === "host") {
      auto.asset = rt("auto.asset_web", { sites }); auto.device_type = rt("auto.device_web");
      auto.role = rt("auto.role_web", { tools, sites }); auto.summary = rt("sum.web_host", { sites }) + " " + web.summary;
    } else auto.summary = `${auto.summary || ""} ${web.summary}`.trim();
  }
  for (const [k, v] of Object.entries(auto)) if (!g[k]) g[k] = v;
  if (overrides.title) g.title = overrides.title;
  if (overrides.auditor) { g.auditor = overrides.auditor; g.auditor_signature = overrides.auditor; }
  if (overrides.code) g.code = overrides.code;
  if (!g.code) { const d = now; g.code = `AUD-${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}-0`; }
  const inventory = mode === "infra" ? inventoryInfra : buildHostInventory(ev.ports, ev.sockets, extra);
  const controlsText = findInput(filesMap, "controls");
  const [infraControls, infraFindings] = buildInfraControlsAndFindings(inventoryInfra, net);
  let controls;
  if (controlsText) controls = parseControls(controlsText);
  else if (mode === "infra") { controls = [...infraControls]; if (web.controls) controls.push({ ...web.controls, title: rt("webctl.title_infra", { tools: web.tools.join(" / ") }) }); }
  else { controls = buildHostControls(ev); if (web.controls) controls = controls.filter(c => !c.title.startsWith("5.6")).concat([web.controls]); }
  let findings = [];
  const findingsText = findInput(filesMap, "findings");
  if (findingsText) findings.push(...loadManualFindings(findingsText));
  if (!["no", "false", "0", "off"].includes(norm(g.auto_findings || "yes"))) {
    findings.push(...buildHydraFindings(ev.hydra, overrides.show_secrets), ...buildNseFindings(ev.nmap_hosts));
    if (mode === "infra") findings.push(...infraFindings);
    findings.push(...web.findings);
  }
  findings.sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 5) - (SEVERITY_ORDER[b.severity] ?? 5) || String(a.title).toLowerCase().localeCompare(String(b.title).toLowerCase()));
  findings.forEach((f, i) => {
    f.id = `VUL-${String(i + 1).padStart(2, "0")}`;
    if (!f.due_date) f.due_date = dueDateFor(g.date, f.severity);
    if (!f.action) f.action = f.recommendation || "";
  });
  const toolsText = findInput(filesMap, "tools");
  const tools = toolsText ? parseTable(toolsText, 5) : ev.tools;
  const dated = tools.filter(r => String(r[4] || "").trim()).map(r => r[4]);
  tools.forEach(r => { r[1] = r[1] || NV; if (!String(r[4] || "").trim()) r[4] = dated[0] || g.date; });
  const counts = Object.fromEntries(SEVERITIES.map(s => [s, findings.filter(f => f.severity === s).length]));
  if (!g.summary) {
    g.summary = rt("sum.host", { host: g.host || g.ip_mac || NV, n: findings.length, ports: inventory.length,
      breakdown: SEVERITIES.filter(s => counts[s]).map(s => `${counts[s]} ${label(s, "severity").toLowerCase()}`).join(", ") || "0" });
  }
  return { general: g, mode, language: reportLanguage, devices, inventory, network: net, controls, findings, tools, annexes: ev.annexes, counts,
    web: { sites: web.sites, tools: web.tools }, generated: now.toISOString().slice(0, 16).replace("T", " ") };
}

// ----------------------------------------------------------------- Rendering (editable report)
function renderReportBody(data, logos) {
  const g = data.general, mode = data.mode;
  const gv = (k, d = NV) => g[k] || d;
  const ce = ' contenteditable="true"';
  const th = (...cols) => "<tr>" + cols.map(c => `<th>${escRaw(rt(c))}</th>`).join("") + "</tr>";
  const kv = rows => `<div class="table-container"><table class="pdf-table"><thead><tr><th style="width:32%;">${escRaw(rt("col.field"))}</th><th>${escRaw(rt("col.value"))}</th></tr></thead><tbody>` +
    rows.map(([k, v, id]) => `<tr><td class="field-key">${escRaw(rt(k))}</td><td class="field-val"${ce} data-field="${id || ""}">${esc(v)}</td></tr>`).join("") + "</tbody></table></div>";
  const empty = (cols, key) => `<tr><td colspan="${cols}" style="text-align:center; color:var(--text-muted);">${escRaw(rt(key))}</td></tr>`;
  const title = gv("title", rt("default_title"));
  const out = [];
  out.push(`<div class="report-header"><div class="report-header-flex"><div class="report-header-text">
    <h1${ce} data-field="title">${escRaw(title)}</h1><p class="subtitle">${escRaw(rt(mode === "infra" ? "subtitle.infra" : "subtitle.host"))}</p>
    <p class="meta-line">${escRaw(rt("f.code"))}: <strong>${esc(gv("code"))}</strong> · ${escRaw(rt("f.date"))}: <strong>${esc(gv("date"))}</strong> · ${escRaw(rt("f.auditor"))}: <strong>${esc(gv("auditor"))}</strong></p>
    </div><div class="report-header-brand"><img src="${logos.report}" alt="NetSpector" class="brand-report-logo" id="mainReportLogo"></div></div></div>
    <nav class="toc no-print"><strong>${escRaw(rt("toc"))}</strong><ol>${Array.from({ length: 10 }, (_, i) => `<li><a href="#sec-${i + 1}">${escRaw(rt(`s${i + 1}.short`))}</a></li>`).join("")}</ol></nav>`);
  out.push(`<section class="section" id="sec-1"><div class="section-title">${escRaw(rt("s1.title"))}</div>` + kv([
    ["f.title", title, "title"], ["f.code", gv("code"), "code"], ["f.date", gv("date"), "date"], ["f.auditor", gv("auditor"), "auditor"],
    ["f.requester", gv("requester"), "requester"], ["f.version", gv("version", "V1.0"), "version"], ["f.confidentiality", gv("confidentiality", rt("default.confidential")), "confidentiality"],
  ]) + "</section>");
  out.push(`<section class="section" id="sec-2"><div class="section-title">${escRaw(rt("s2.title"))}</div>` + kv([
    ["f.asset", gv("asset"), "asset"], ["f.out_of_scope", gv("out_of_scope"), "out_of_scope"], ["f.analysis_type", gv("analysis_type"), "analysis_type"], ["f.authorization", gv("authorization"), "authorization"],
  ]) + "</section>");
  let infra = "";
  if (mode === "infra") {
    const rows = data.devices.map(d => {
      const badge = d.is_proxy_range ? '<span class="badge badge-partial">Proxy ARP</span>'
        : (d.port_count ? `<span class="badge badge-pass">${escRaw(rt("ports.open_n", { n: d.port_count }))}</span>` : `<span class="badge badge-nv">${escRaw(rt("ports.none"))}</span>`);
      return `<tr><td class="mono" style="font-weight:700;">${esc(d.ip)}</td><td class="mono">${esc(d.mac)}</td><td>${esc(d.vendor)}</td><td style="font-weight:600;">${esc(d.hostname)}</td>
        <td>${esc(d.os)}</td><td>${escRaw(rt("role." + d.role))}</td><td>${badge} <span style="font-size:11.5px; color:var(--text-muted);">${esc(d.port_summary)}</span></td><td style="font-size:12px;"${ce}>${esc(d.notes)}</td></tr>`;
    }).join("");
    infra = `<div class="subsection-title" style="margin-top:24px;">${escRaw(rt("s3.1"))}</div>${buildTopologySvg(data.devices, data.network)}
      <div class="subsection-title">${escRaw(rt("s3.2"))}</div><div class="table-container"><table class="pdf-table"><thead>${th("c.ip", "c.mac", "c.vendor", "c.hostname", "c.os", "c.role", "c.open_ports", "c.notes")}</thead>
      <tbody>${rows || empty(8, "s3.no_hosts")}</tbody></table></div>
      <div class="subsection-title">${escRaw(rt("s3.3"))}</div><div class="notes-box"><div class="notes-head">${escRaw(rt("s3.notes_head"))}</div>
      <div class="notes-body"${ce} data-field="network_notes">${escRaw(gv("network_notes", rt("s3.no_anomalies")))}</div></div>`;
  }
  out.push(`<section class="section" id="sec-3"><div class="section-title">${escRaw(rt("s3.title." + mode))}</div>` + kv([
    [mode === "infra" ? "f.segment" : "f.hostname", gv("host"), "host"], [mode === "infra" ? "f.ips_detected" : "f.ip_mac", gv("ip_mac"), "ip_mac"],
    ["f.os", gv("os"), "os"], ["f.kernel", gv("kernel"), "kernel"], ["f.device_type", gv("device_type"), "device_type"], ["f.role", gv("role"), "role"],
    ["f.owner", gv("owner"), "owner"], ["f.last_boot", gv("last_boot"), "last_boot"],
  ]) + infra + "</section>");
  const cols = (mode === "infra" ? ["c.host"] : []).concat(["c.port", "c.service", "c.software", "c.process", "c.reachable", "c.required", "c.notes"]);
  const inv = data.inventory.map(it => `<tr>${mode === "infra" ? `<td class="mono" style="font-weight:700;">${esc(it.host_label)}</td>` : ""}<td style="font-weight:600;">${esc(it.port)}</td>
    <td>${esc(it.service)}</td><td>${esc(it.software)}</td><td${ce}>${esc(it.process)}</td><td>${esc(label(it.reachable))}</td><td${ce}>${esc(it.required)}</td><td${ce}>${esc(it.notes)}</td></tr>`).join("");
  out.push(`<section class="section" id="sec-4"><div class="section-title">${escRaw(rt("s4.title." + mode))}</div><div class="table-container"><table class="pdf-table">
    <thead>${th(...cols)}</thead><tbody>${inv || empty(cols.length, "s4.empty." + mode)}</tbody></table></div></section>`);
  const cfg = data.controls.map(sec => `<div class="subsection-title">${esc(sec.title)}</div><div class="table-container"><table class="pdf-table"><thead>${th("c.control", "c.how", "c.found", "c.status")}</thead><tbody>` +
    sec.rows.map(r => `<tr><td style="font-weight:500;">${esc(r[0])}</td><td class="mono">${esc(r[1])}</td><td${ce}>${esc(r[2])}</td>
    <td style="text-align:center;"><span class="badge ${statusClass(r[3])}"${ce}>${escRaw(label(r[3], "status"))}</span></td></tr>`).join("") + "</tbody></table></div>").join("");
  out.push(`<section class="section" id="sec-5"><div class="section-title">${escRaw(rt("s5.title"))}</div><p class="section-intro">${escRaw(rt("s5.intro"))}</p>${cfg}</section>`);
  let cards = "", summary = "";
  for (const f of data.findings) {
    const badge = `<span class="badge ${severityClass(f.severity)}">${escRaw(label(f.severity, "severity"))}</span>`;
    const rows = [["f.finding_id", `<strong>${escRaw(f.id)}</strong>`, false], ["f.ftitle", `<strong>${esc(f.title)}</strong>`, true], ["f.cve", esc(f.cve), true],
      ["f.component", esc(f.component), true], ["f.description", esc(f.description), true], ["f.detection", esc(f.detection), true],
      ["f.evidence", `<span style="white-space:pre-wrap;">${esc(f.evidence)}</span>`, true], ["f.severity", badge + (f.cvss ? ` · CVSS ${escRaw(f.cvss)}` : ""), false],
      ["f.likelihood", esc(f.likelihood_impact), true], ["f.exploit", esc(f.exploit), true], ["f.fstatus", escRaw(label(f.status, "fstatus")), true],
      ["f.recommendation", esc(f.recommendation), true]];
    cards += `<div class="vuln-card" id="${escRaw(f.id)}"><table class="pdf-table"><thead><tr><th style="width:32%;">${escRaw(rt("col.field"))}</th><th>${escRaw(rt("col.value"))}</th></tr></thead><tbody>` +
      rows.map(([k, v, e]) => `<tr><td class="field-key">${escRaw(rt(k))}</td><td${e ? ce : ""}>${v}</td></tr>`).join("") + "</tbody></table></div>";
    summary += `<tr><td style="font-weight:700;"><a href="#${escRaw(f.id)}">${escRaw(f.id)}</a></td><td>${esc(f.title)}</td><td>${esc(f.component)}</td><td>${badge}</td>
      <td>${escRaw(f.cvss || "-")}</td><td>${escRaw(label(f.status, "fstatus"))}</td><td style="text-align:center; font-weight:700;">${escRaw(f.priority)}</td></tr>`;
  }
  out.push(`<section class="section" id="sec-6"><div class="section-title">${escRaw(rt("s6.title"))}</div>${cards || `<p style="color:var(--text-muted);">${escRaw(rt("s6.empty"))}</p>`}
    <div class="subsection-title">${escRaw(rt("s6.summary"))}</div><div class="table-container"><table class="pdf-table"><thead>${th("c.id", "c.ftitle", "c.component", "c.severity", "c.cvss", "c.fstatus", "c.priority")}</thead>
    <tbody>${summary || empty(7, "s6.none")}</tbody></table></div></section>`);
  const c = data.counts, total = Math.max(SEVERITIES.reduce((n, s) => n + c[s], 0), 1);
  const bars = SEVERITIES.map(s => `<div class="sev-bar"><span>${escRaw(label(s, "severity"))}</span><div class="sev-track"><div class="sev-fill" style="width:${Math.round(c[s] * 100 / total)}%; background:${SEVERITY_COLORS[s]};"></div></div><strong>${c[s]}</strong></div>`).join("");
  const risk = SEVERITIES.find(s => c[s]);
  out.push(`<section class="section" id="sec-7"><div class="section-title">${escRaw(rt("s7.title"))}</div>
    <div class="risk-box">${escRaw(rt("risk.overall"))}: ${risk ? `<span class="badge ${severityClass(risk)}">${escRaw(label(risk, "severity"))}</span>` : `<span class="badge badge-pass">${escRaw(rt("risk.none"))}</span>`}</div>
    <div class="sev-bars">${bars}</div><p style="margin-top:12px; line-height:1.6;"${ce} data-field="summary">${esc(gv("summary"))}</p></section>`);
  const plan = [...data.findings].sort((a, b) => (parseInt(a.priority, 10) || 9) - (parseInt(b.priority, 10) || 9)).map(f =>
    `<tr><td style="text-align:center; font-weight:700;"${ce}>${escRaw(f.priority)}</td><td style="font-weight:600;"><a href="#${escRaw(f.id)}">${escRaw(f.id)}</a></td>
    <td${ce}>${esc(f.action)}</td><td${ce}>${esc(f.mitigation)}</td><td${ce}>${esc(f.owner)}</td><td${ce}>${esc(f.due_date)}</td><td${ce}>${escRaw(label(f.effort, "effort"))}</td>
    <td><span class="badge badge-partial"${ce}>${escRaw(label(f.plan_status, "plan"))}</span></td></tr>`).join("");
  out.push(`<section class="section" id="sec-8"><div class="section-title">${escRaw(rt("s8.title"))}</div><p class="section-intro">${escRaw(rt("s8.intro"))}</p>
    <div class="table-container"><table class="pdf-table"><thead>${th("c.priority", "c.related", "c.action", "c.mitigation", "c.owner", "c.due", "c.effort", "c.plan_status")}</thead>
    <tbody>${plan || empty(8, "s8.empty")}</tbody></table></div></section>`);
  const tools = data.tools.map(r => `<tr><td style="font-weight:600;">${esc(r[0])}</td><td${ce}>${esc(r[1])}</td><td>${esc(r[2])}</td><td class="mono">${esc(r[3])}</td><td${ce}>${esc(r[4])}</td></tr>`).join("");
  out.push(`<section class="section" id="sec-9"><div class="section-title">${escRaw(rt("s9.title"))}</div><div class="table-container"><table class="pdf-table">
    <thead>${th("c.tool", "c.version", "c.usage", "c.command", "c.datetime")}</thead><tbody>${tools || empty(5, "s9.empty")}</tbody></table></div></section>`);
  let idx = "", bodies = "";
  data.annexes.forEach(([name, raw, rel], i) => {
    idx += `<tr><td style="font-weight:700;">${escRaw(rt("annex.n", { n: i + 1 }))}</td><td>${escRaw(name)}</td><td>${escRaw(rel)}</td></tr>`;
    const body = raw.length <= MAX_ANNEX_CHARS ? raw : raw.slice(0, MAX_ANNEX_CHARS) + "\n" + rt("annex.truncated");
    bodies += `<details class="annex-details"><summary>${escRaw(rt("annex.n", { n: i + 1 }))} · ${escRaw(name)}</summary><pre>${escRaw(body)}</pre></details>`;
  });
  const aud = esc(gv("auditor")), date = esc(gv("date"));
  out.push(`<section class="section" id="sec-10"><div class="section-title">${escRaw(rt("s10.title"))}</div>
    <div class="subsection-title">${escRaw(rt("s10.index"))}</div><div class="table-container"><table class="pdf-table"><thead>${th("c.annex", "c.content", "c.related_to")}</thead>
    <tbody>${idx || empty(3, "s10.empty")}</tbody></table></div><div style="margin:20px 0;">${bodies}</div>
    <div class="subsection-title">${escRaw(rt("s10.versions"))}</div><div class="table-container"><table class="pdf-table"><thead>${th("c.version", "c.date", "c.author", "c.changes")}</thead>
    <tbody><tr><td${ce}>${esc(gv("version", "V1.0"))}</td><td${ce}>${date}</td><td${ce}>${aud}</td><td${ce}>${escRaw(rt("ver.initial"))}</td></tr></tbody></table></div>
    <div class="subsection-title">${escRaw(rt("s10.signatures"))}</div><div class="table-container"><table class="pdf-table"><thead>${th("c.sig_role", "c.name", "c.date", "c.signature")}</thead><tbody>
    <tr><td class="field-key">${escRaw(rt("sig.auditor"))}</td><td${ce}>${aud}</td><td${ce}>${date}</td><td${ce}>${esc(gv("auditor_signature", gv("auditor")))}</td></tr>
    <tr><td class="field-key">${escRaw(rt("sig.owner"))}</td><td${ce}>&nbsp;</td><td${ce}>&nbsp;</td><td${ce}>&nbsp;</td></tr>
    <tr><td class="field-key">${escRaw(rt("sig.reviewer"))}</td><td${ce}>&nbsp;</td><td${ce}>&nbsp;</td><td${ce}>&nbsp;</td></tr></tbody></table></div></section>
    <footer class="report-footer">${escRaw(rt("footer", { version: NETSPECTOR_VERSION, date: data.generated }))}</footer>`);
  return out.join("\n");
}

// ----------------------------------------------------------------- Exports
const FINDING_CSV_FIELDS = ["id", "title", "severity", "cvss", "cve", "component", "status", "priority", "due_date", "owner", "effort",
  "description", "recommendation", "evidence", "detection", "source"];
function exportJson(data) {
  const payload = { generator: `NetSpector ${NETSPECTOR_VERSION} (web)`, generated: data.generated, language: data.language, mode: data.mode,
    general: data.general, severity_counts: data.counts, network: data.network, devices: data.devices, inventory: data.inventory,
    controls: data.controls, findings: data.findings,
    tools: data.tools.map(r => ({ tool: r[0], version: r[1], usage: r[2], command: r[3], datetime: r[4] })),
    annexes: data.annexes.map(([n, raw, r]) => ({ name: n, related_to: r, characters: raw.length })) };
  return JSON.stringify(payload, null, 2);
}
function exportCsv(data) {
  const q = v => `"${String(v === undefined || v === null ? "" : v).replace(/"/g, '""')}"`;
  return "\uFEFF" + [FINDING_CSV_FIELDS.join(","), ...data.findings.map(f => FINDING_CSV_FIELDS.map(k => q(f[k])).join(","))].join("\r\n");
}

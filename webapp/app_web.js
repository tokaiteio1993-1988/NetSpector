// =============================================================================
// Web application audits: OWASP ZAP and Burp Suite (port of netspector.py)
// =============================================================================
function stripHtml(text) {
  if (!text) return "";
  let s = String(text).replace(/<\s*(?:br|\/p|\/div|\/li|\/tr|\/h\d)\s*\/?>/gi, "\n").replace(/<\s*li[^>]*>/gi, "• ").replace(/<[^>]+>/g, " ");
  const ta = document.createElement("textarea");
  ta.innerHTML = s;
  s = ta.value;
  return s.split(/\r?\n/).map(l => l.replace(/[ \t]+/g, " ").trim()).filter(Boolean).join("\n").trim();
}
function mapWebRisk(riskStr, riskCode = null) {
  if (riskCode !== null && riskCode !== undefined && /^\d+$/.test(String(riskCode).trim())) {
    const rc = Math.min(parseInt(riskCode, 10), 4);
    return { 4: "Critical", 3: "High", 2: "Medium", 1: "Low" }[rc] || "Info";
  }
  const r = String(riskStr || "").toLowerCase();
  if (r.includes("crit") || r.includes("crít")) return "Critical";
  if (r.includes("high") || r.includes("alta") || r.includes("alto")) return "High";
  if (r.includes("med")) return "Medium";
  if (r.includes("low") || r.includes("baja") || r.includes("bajo")) return "Low";
  if (r.includes("info") || r.includes("false") || r.includes("falso")) return "Info";
  return "Medium";
}
function mapWebConfidence(conf) {
  const c = String(conf || "").trim().toLowerCase();
  if (["3", "4", "high", "certain", "alta", "confirmed", "confirmada", "user confirmed"].includes(c)) return "High";
  if (["2", "medium", "firm", "media", "firme"].includes(c)) return "Medium";
  if (["1", "low", "tentative", "baja", "tentativa"].includes(c)) return "Low";
  return "Medium";
}
function splitUrl(urlStr, defaultHost = "", defaultPort = null, defaultSsl = false) {
  const u = String(urlStr || "").trim();
  if (/^https?:\/\//.test(u)) {
    try {
      const p = new URL(u);
      const ssl = p.protocol === "https:";
      const port = p.port ? parseInt(p.port, 10) : (parseInt(defaultPort, 10) || (ssl ? 443 : 80));
      return [p.hostname || defaultHost, port, ssl, `${p.protocol}//${p.host}`];
    } catch (e) { /* fall through */ }
  }
  const ssl = !!defaultSsl;
  const port = /^\d+$/.test(String(defaultPort || "")) ? parseInt(defaultPort, 10) : (ssl ? 443 : 80);
  const scheme = ssl ? "https" : "http";
  const host = defaultHost || u;
  const base = host && ![80, 443].includes(port) ? `${scheme}://${host}:${port}` : (host ? `${scheme}://${host}` : "");
  return [host, port, ssl, base];
}
function isOwnReport(name, text) {
  const n = String(name || "").toLowerCase();
  if (["netspector.html", "report.html", "informe.html", "salida.html"].includes(n) || n.startsWith("report_") || n.startsWith("informe_")) return true;
  return text.includes('<header class="brand-bar">') || text.includes('name="generator" content="NetSpector') || text.includes('id="reportContent"');
}
const NOISE_WEB_DOMAINS = ["zaproxy.org", "owasp.org", "mitre.org", "w3.org", "cve.org", "github.com", "checkmarx.com", "portswigger.net",
  "mozilla.org", "mozilla.com", "firefox.com", "googleapis.com", "gstatic.com", "digicert.com", "letsencrypt.org", "nmap.org", "vulners.com"];
const isNoise = u => NOISE_WEB_DOMAINS.some(d => String(u).toLowerCase().includes(d));

function isZapReport(name, text) {
  if (isOwnReport(name, text)) return false;
  const n = String(name || "").toLowerCase();
  if (n.includes("zaproxy") || n.includes("owasp-zap") || n.includes("owasp_zap") || /(?:^|[_\-\s])zap\d*(?:[_\-\s.]|$)/.test(n)) return true;
  if (text.includes("<OWASPZAPReport") || /"@programName"\s*:\s*"ZAP"/.test(text)) return true;
  if (text.includes('class="zap-logo"') || text.includes("ZAP Versión:") || text.includes("ZAP Version:") || text.includes('class="alerts--site-li"')) return true;
  if (text.includes("ZAP Scanning Report") || text.includes("OWASP ZAP") || (text.includes("Checkmarx") && text.includes("ZAP"))) return true;
  return text.includes("<alertitem>") && text.includes("<riskcode>");
}
function isBurpReport(name, text) {
  if (isOwnReport(name, text)) return false;
  if (String(name || "").toLowerCase().includes("burp")) return true;
  if (text.includes("<issues") && text.includes("burpVersion")) return true;
  if (text.includes("<issue>") && text.includes("<issueBackground>") && text.includes("<remediationBackground>")) return true;
  return text.includes("Burp Suite") && (text.includes("Issue background") || text.includes("Issue remediation") || text.includes("Vulnerability classifications"));
}
function webResult(tool, file, version) { return { tool, file, version, date: "", sites: [], hosts: [], alerts: [] }; }
function addSite(res, base, host, port, ssl, hostname = "") {
  if (base && !res.sites.includes(base)) res.sites.push(base);
  if (host && !res.hosts.some(h => h.host === host && h.port === port && h.url === base)) res.hosts.push({ host, hostname, port, ssl, url: base });
}
function alertObj(title, severity, confidence, cwe, description, solution, uris, evidence, source) {
  return { title, severity, confidence, cwe, description, solution, uris, evidence, source };
}
function cweOf(raw) { raw = String(raw || "").trim(); return /^\d+$/.test(raw) && parseInt(raw, 10) > 0 ? `CWE-${raw}` : NV; }
function pushUnique(arr, v) { if (v && !arr.includes(v)) arr.push(v); }

function parseZapJson(text, res) {
  const data = JSON.parse(text);
  res.version = String(data["@version"] || data.version || res.version);
  res.date = String(data["@generated"] || data.generated || "");
  let sites = data.site || [];
  if (!Array.isArray(sites)) sites = [sites];
  for (const st of sites) {
    const [host, port, ssl, base] = splitUrl(st["@name"] || st.name || "", st["@host"] || st.host || "", st["@port"] || st.port || "",
      String(st["@ssl"] || st.ssl || "").toLowerCase() === "true");
    addSite(res, base, host, port, ssl);
    for (const al of st.alerts || []) {
      let inst = al.instances || [];
      if (!Array.isArray(inst)) inst = [inst];
      const uris = [], evids = [];
      for (const ins of inst) {
        let lu = String(ins.uri || "").trim();
        if (ins.method) lu = `${String(ins.method).trim()} ${lu}`;
        if (ins.param) lu += ` (param: ${String(ins.param).trim()})`;
        pushUnique(uris, lu);
        pushUnique(evids, String(ins.evidence || ins.attack || "").trim());
      }
      if (!uris.length && base) uris.push(base);
      res.alerts.push(alertObj(String(al.name || al.alert || "ZAP web alert").trim(), mapWebRisk(al.riskdesc || "", al.riskcode),
        mapWebConfidence(al.confidence), cweOf(al.cweid), stripHtml(al.desc || ""), stripHtml(al.solution || ""), uris,
        evids.length ? evids.slice(0, 3).join(" | ") : (uris[0] || base), "OWASP ZAP"));
    }
  }
}
function parseZapXml(text, res) {
  const doc = parseXml(text);
  if (!doc) throw new Error("xml");
  const root = doc.documentElement;
  res.version = root.getAttribute("version") || res.version;
  res.date = root.getAttribute("generated") || "";
  const sites = Array.from(doc.getElementsByTagName("site"));
  for (const site of (sites.length ? sites : [root])) {
    const [host, port, ssl, base] = splitUrl(site.getAttribute("name") || "", site.getAttribute("host") || "", site.getAttribute("port") || "",
      (site.getAttribute("ssl") || "").toLowerCase() === "true");
    addSite(res, base, host, port, ssl);
    for (const item of Array.from(site.getElementsByTagName("alertitem"))) {
      const g = tag => stripHtml(childText(item, tag));
      const uris = [], evids = [];
      const instances = Array.from(item.getElementsByTagName("instance"));
      for (const ins of (instances.length ? instances : [item])) {
        const gi = tag => stripHtml(childText(ins, tag));
        let lu = gi("method") ? `${gi("method")} ${gi("uri")}`.trim() : gi("uri");
        if (gi("param")) lu += ` (param: ${gi("param")})`;
        pushUnique(uris, lu);
        pushUnique(evids, gi("evidence") || gi("attack"));
      }
      if (!uris.length && base) uris.push(base);
      res.alerts.push(alertObj(g("alert") || g("name") || "ZAP web alert", mapWebRisk(g("riskdesc"), g("riskcode")), mapWebConfidence(g("confidence")),
        cweOf(g("cweid")), g("desc"), g("solution"), uris, evids.length ? evids.slice(0, 3).join(" | ") : (uris[0] || base), "OWASP ZAP"));
    }
  }
}
function parseZapHtml(text, res) {
  let m = text.match(/ZAP\s+(?:Versión|Version)\s*:\s*([\d.]+)/i); if (m) res.version = m[1].trim();
  m = text.match(/<span>\s*on\s+([^<]+)<\/span>/i); if (m) res.date = m[1].trim();
  for (const ms of text.matchAll(/<span\s+class="site">\s*(https?:\/\/[^<\s]+)\s*<\/span>/gi)) {
    const u = ms[1].trim().replace(/[.,;:]+$/, "");
    if (!isNoise(u)) { const [h, p, s, b] = splitUrl(u); addSite(res, b, h, p, s); }
  }
  const appendixCwe = {};
  for (const ma of text.matchAll(/<li\s+id="(alert-type-\d+)">([\s\S]*?)<\/li>\s*(?=<li\s+id="alert-type-|<\/ol>)/gi)) {
    const mc = ma[2].match(/CWE\s*ID\s*<\/th>\s*<td[^>]*>[\s\S]*?(\d+)/i);
    if (mc) appendixCwe[`#${ma[1]}`] = `CWE-${mc[1]}`;
  }
  if (text.includes('<section class="alerts"') || text.includes('id="alerts--risk-')) {
    for (const mr of text.matchAll(/<li\s+id="alerts--risk-(\d+)-confidence-(\d+)">([\s\S]*?)(?=<li\s+id="alerts--risk-|<\/section>|$)/gi)) {
      const [, rcode, ccode, body] = mr;
      const rl = body.match(/<span\s+class="risk-level">([^<]+)<\/span>/i), cl = body.match(/<span\s+class="confidence-level">([^<]+)<\/span>/i);
      const sev = mapWebRisk(rl ? rl[1] : "", rcode), conf = mapWebConfidence(cl ? cl[1] : ccode);
      let blocks = [...body.matchAll(/<li\s+class="alerts--site-li">([\s\S]*?)(?=<li\s+class="alerts--site-li">|$)/gi)].map(x => x[1]);
      if (!blocks.length) blocks = [body];
      for (const sb of blocks) {
        const st = sb.match(/<span\s+class="site">\s*([^<]+)\s*<\/span>/i);
        const siteUrl = st ? st[1].trim() : (res.sites[0] || "");
        if (siteUrl && isNoise(siteUrl)) continue;
        for (const mh of sb.matchAll(/<h5>\s*<a[^>]*href="([^"]*)"[^>]*>([\s\S]*?)<\/a>\s*(?:<span>[^<]*<\/span>)?\s*<\/h5>([\s\S]*?)(?=<h5>|$)/gi)) {
          const aref = mh[1].trim(), title = stripHtml(mh[2]), block = mh[3];
          if (!title) continue;
          const uris = [];
          for (const mq of block.matchAll(/<span\s+class="request-method-n-url">([\s\S]*?)<\/span>/gi)) pushUnique(uris, stripHtml(mq[1]));
          const row = lab => { const mm = block.match(new RegExp(`<th[^>]*>\\s*(?:${lab})\\s*</th>\\s*<td[^>]*>([\\s\\S]*?)</td>`, "i")); return mm ? stripHtml(mm[1]) : ""; };
          const prm = row("Parameter|Parámetro"), atk = row("Attack|Ataque"), evd = row("Evidence|Evidencia");
          const mc = block.match(/CWE-(\d+)/i);
          const parts = [prm && `Parameter: ${prm}`, atk && `Attack: ${atk}`, evd && `Evidence: ${evd}`].filter(Boolean);
          res.alerts.push(alertObj(title, sev, conf, mc ? `CWE-${mc[1]}` : (appendixCwe[aref] || NV), row("Alert description|Description|Descripción"),
            row("Solution|Solución"), uris.length ? uris : [siteUrl || NV], parts.length ? parts.join(" | ") : (uris[0] || siteUrl || NV), "OWASP ZAP"));
        }
      }
    }
    if (res.alerts.length) return;
  }
  if (text.includes('class="alert-type-counts-table"')) {
    for (const mr of text.matchAll(/<th\s+scope="row">\s*<a\s+href="(#alert-type-\d+)">([\s\S]*?)<\/a>\s*<\/th>\s*<td\s+class="risk-level">([\s\S]*?)<\/td>/gi)) {
      res.alerts.push(alertObj(stripHtml(mr[2]), mapWebRisk(stripHtml(mr[3])), "Medium", appendixCwe[mr[1]] || NV, "", "",
        res.sites.length ? [res.sites[0]] : [NV], res.sites[0] || NV, "OWASP ZAP"));
    }
    if (res.alerts.length) return;
  }
  if (!res.sites.length) {
    for (const mu of text.matchAll(/https?:\/\/[^\s"'<>)\]]+/g)) {
      const u = mu[0].replace(/[.,;:]+$/, "");
      if (!isNoise(u)) { const [h, p, s, b] = splitUrl(u); addSite(res, b, h, p, s); }
    }
  }
  const riskWords = "High|Medium|Low|Informational|Alto|Medio|Bajo|Informativo";
  const reTbl = new RegExp(`<th[^>]*>\\s*(${riskWords})\\s*(?:\\([^)]*\\))?\\s*</th>\\s*<th[^>]*>([\\s\\S]*?)</th>([\\s\\S]*?)(?=<table|<th[^>]*>\\s*(?:${riskWords})|</body>|$)`, "gi");
  for (const mt of text.matchAll(reTbl)) {
    const title = stripHtml(mt[2]);
    if (!title || ["alert", "alerta", "risk", "riesgo", "number of instances"].includes(title.toLowerCase())) continue;
    const block = mt[3];
    const md = block.match(/(?:Description|Descripción)\s*<\/t[dh]>\s*<td[^>]*>([\s\S]*?)<\/td>/i);
    const msol = block.match(/(?:Solution|Solución)\s*<\/t[dh]>\s*<td[^>]*>([\s\S]*?)<\/td>/i);
    const mc = block.match(/CWE Id\s*<\/t[dh]>\s*<td[^>]*>\s*(\d+)/i);
    const uris = [];
    for (const mu of block.matchAll(/(?:URL|URI)\s*<\/t[dh]>\s*<td[^>]*>([\s\S]*?)<\/td>/gi)) pushUnique(uris, stripHtml(mu[1]));
    res.alerts.push(alertObj(title, mapWebRisk(mt[1]), "Medium", mc ? `CWE-${mc[1]}` : NV, md ? stripHtml(md[1]) : "", msol ? stripHtml(msol[1]) : "",
      uris.length ? uris : (res.sites.length ? [res.sites[0]] : [NV]), uris[0] || res.sites[0] || NV, "OWASP ZAP"));
  }
  if (!res.alerts.length) {
    const sevWords = "High|Medium|Low|Informational|Critical|Crítica|Alta|Media|Baja|Informativa";
    const reMd = new RegExp(`(?:^|\\n)(?:#{2,4}\\s*\\[?(${sevWords})\\]?\\s*[:\\-]?\\s*([^\\r\\n]+)|(?:Alert|Alerta)\\s*:\\s*([^\\r\\n]+)\\s*\\r?\\n(?:Risk|Riesgo|Severity|Severidad)\\s*:\\s*([^\\r\\n]+))([\\s\\S]*?)(?=\\n#{2,4}\\s|\\n(?:Alert|Alerta)\\s*:|$)`, "gi");
    for (const mm of text.matchAll(reMd)) {
      const body = mm[5] || "";
      const mu = body.match(/(?:URL|URI)\s*:\s*([^\r\n]+)/i), md = body.match(/(?:Description|Descripción)\s*:\s*([^\r\n]+)/i);
      const ms = body.match(/(?:Solution|Solución|Remediation)\s*:\s*([^\r\n]+)/i), mc = body.match(/CWE(?:\s*Id)?\s*[:\-]?\s*(?:CWE-)?(\d+)/i);
      const u = mu ? mu[1].trim() : (res.sites[0] || NV);
      res.alerts.push(alertObj((mm[2] || mm[3] || "").trim(), mapWebRisk(mm[1] || mm[4] || "Medium"), "Medium", mc ? `CWE-${mc[1]}` : NV,
        md ? md[1].trim() : stripHtml(body.slice(0, 350)), ms ? ms[1].trim() : "", [u], u, "OWASP ZAP"));
    }
  }
}
function parseZapReport(text, fileName = "") {
  let res = webResult("OWASP ZAP", fileName, "2.x");
  const stripped = String(text || "").replace(/^\uFEFF/, "").trimStart();
  if (stripped.startsWith("{")) {
    try { parseZapJson(stripped, res); if (res.alerts.length || res.sites.length) return res; } catch (e) { res = webResult("OWASP ZAP", fileName, "2.x"); }
  }
  if (text.includes("<OWASPZAPReport") || (text.includes("<alertitem>") && stripped.startsWith("<"))) {
    try { parseZapXml(stripped, res); if (res.alerts.length || res.sites.length) return res; } catch (e) { res = webResult("OWASP ZAP", fileName, "2.x"); }
  }
  parseZapHtml(text, res);
  return res;
}
function parseBurpReport(text, fileName = "") {
  let res = webResult("Burp Suite", fileName, "Pro / Community");
  if (text.includes("<issues") && text.includes("<issue>")) {
    const doc = parseXml(text);
    if (doc) {
      const root = doc.documentElement;
      res.version = root.getAttribute("burpVersion") || res.version;
      res.date = root.getAttribute("exportTime") || "";
      for (const issue of childEls(root, "issue")) {
        const g = tag => childText(issue, tag);
        const hostEl = childEls(issue, "host")[0];
        const ipAttr = hostEl ? hostEl.getAttribute("ip") || "" : "";
        const hostUrl = hostEl ? (hostEl.textContent || "").trim() : "";
        const path = g("path") || g("location");
        const [host, port, ssl, base] = splitUrl(hostUrl, ipAttr || hostUrl);
        addSite(res, base, ipAttr || host, port, ssl, host !== ipAttr ? host : "");
        const full = base && path.startsWith("/") ? base + path : (base && path ? `${base}/${path}` : (base || path || NV));
        const mc = g("vulnerabilityClassifications").match(/CWE-(\d+)/i);
        res.alerts.push(alertObj(stripHtml(g("name")) || "Burp Suite web finding", mapWebRisk(g("severity")), mapWebConfidence(g("confidence")),
          mc ? `CWE-${mc[1]}` : NV, [stripHtml(g("issueDetail")), stripHtml(g("issueBackground"))].filter(Boolean).join("\n"),
          [stripHtml(g("remediationDetail")), stripHtml(g("remediationBackground"))].filter(Boolean).join("\n"), [full], full, "Burp Suite"));
      }
      if (res.alerts.length || res.sites.length) return res;
      res = webResult("Burp Suite", fileName, "Pro / Community");
    }
  }
  for (const mu of text.matchAll(/https?:\/\/[^\s"'<>)\]]+/g)) {
    const u = mu[0].replace(/[.,;:]+$/, "");
    if (!isNoise(u)) { const [h, p, s, b] = splitUrl(u); addSite(res, b, h, p, s); }
  }
  const re = /(?:<h[123][^>]*>([\s\S]*?)<\/h[123]>|(?:Issue|Name|Título|Vulnerabilidad)\s*:\s*([^\r\n]+))[\s\S]*?Severity\s*:\s*<\/b>\s*(High|Medium|Low|Information|Informational)|(?:Severity|Severidad)\s*:\s*(High|Medium|Low|Information|Informational|Alta|Media|Baja|Informativa)([\s\S]*?)(?=<h[123]|(?:Issue|Name|Título)\s*:|$)/gi;
  for (const g of text.matchAll(re)) {
    const body = g[5] || "";
    const mh = body.match(/Host\s*:\s*(?:<\/?[a-z]+[^>]*>\s*)*(https?:\/\/[^\s<"\r\n]+)/i), mp = body.match(/Path\s*:\s*(?:<\/?[a-z]+[^>]*>\s*)*([^\s<"\r\n]+)/i);
    const mc = body.match(/CWE-(\d+)/i);
    const u = (mh ? mh[1] : (res.sites[0] || "")) + (mp ? mp[1] : "");
    res.alerts.push(alertObj(stripHtml(g[1] || g[2] || "Burp Suite finding"), mapWebRisk(g[3] || g[4] || "Medium"), "Medium", mc ? `CWE-${mc[1]}` : NV,
      stripHtml(body.slice(0, 450)), "", [u || NV], u || NV, "Burp Suite"));
  }
  return res;
}

const WEB_CONTROL_KEYWORDS = {
  version: ["server leaks", "version information", "x-powered-by", "banner", "information disclosure", "divulgación de versión",
    "filtra información de versión", "divulga información", 'campo "server"'],
  tls: ["strict-transport-security", "hsts", "ssl", "tls", "cleartext", "https"],
  headers: ["content security policy", "csp", "clickjacking", "x-frame-options", "x-content-type-options", "permissions-policy",
    "referrer-policy", "header not set", "header missing", "cabecera", "encabezado x-"],
  cookies: ["cookie", "httponly", "samesite", "csrf", "cross-site request forgery"],
  injection: ["sql", "xss", "cross-site scripting", "injection", "inyección", "traversal", "lfi", "rfi", "command", "cors", "cross-domain",
    "open redirect", "redirección", "directory browsing", "exploración de directorios", "error de aplicación", "application error"],
};
function consolidateWebAudit(webScans) {
  if (!webScans.length) return { active: false, sites: [], hosts: [], tools: [], findings: [], controls: null, summary: "" };
  const sites = [], hosts = [], tools = [], grouped = new Map();
  for (const ws of webScans) {
    pushUnique(tools, ws.tool);
    ws.sites.forEach(s => pushUnique(sites, s));
    ws.hosts.forEach(h => { if (!hosts.some(x => JSON.stringify(x) === JSON.stringify(h))) hosts.push(h); });
    for (const al of ws.alerts) {
      const key = `${norm(al.title || "alert")}|${al.severity}`;
      if (!grouped.has(key)) grouped.set(key, { title: al.title || "Web alert", severity: al.severity, confidence: al.confidence, cwe: al.cwe || NV,
        description: al.description, solution: al.solution, uris: [], evidence: [], sources: [] });
      const it = grouped.get(key);
      if (it.cwe === NV && al.cwe && al.cwe !== NV) it.cwe = al.cwe;
      it.description = it.description || al.description;
      it.solution = it.solution || al.solution;
      al.uris.forEach(u => pushUnique(it.uris, u));
      pushUnique(it.evidence, al.evidence);
      pushUnique(it.sources, al.source);
    }
  }
  const items = [...grouped.values()].sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 5) - (SEVERITY_ORDER[b.severity] ?? 5) || a.title.toLowerCase().localeCompare(b.title.toLowerCase()));
  const findings = items.map(it => {
    const sample = it.uris.slice(0, 3).join(", ") + (it.uris.length > 3 ? rt("web.more_paths", { n: it.uris.length - 3 }) : "");
    const component = sample || (sites.length ? sites.slice(0, 2).join(", ") : rt("web.app_audited"));
    let desc = it.description || rt("web.desc_default", { tool: it.sources.join(" + ") });
    let rec = it.solution || rt("web.rec_default");
    if (desc.length > 750) desc = desc.slice(0, 747) + "...";
    if (rec.length > 600) rec = rec.slice(0, 597) + "...";
    const sev = it.severity;
    return {
      title: it.title, cve: it.cwe, cvss: "", component, description: desc,
      detection: rt("web.detection", { tools: it.sources.join(" + "), conf: label(it.confidence, "confidence") }),
      evidence: it.evidence.length ? it.evidence.slice(0, 3).join(" | ") : component, severity: sev,
      likelihood_impact: rt("web.likelihood", { sev: label(sev, "severity"), conf: label(it.confidence, "confidence"), n: it.uris.length }),
      exploit: ["Critical", "High", "Medium"].includes(sev) ? rt("web.exploit_direct") : rt("common.na_info"), status: "Open",
      recommendation: rec, action: rec ? rec.split(/\r?\n/)[0] : rt("web.action_default", { title: it.title }),
      mitigation: rt("web.mitigation"), owner: rt("owner.web"), due_date: "", effort: SEVERITY_EFFORT[sev] || "Low",
      plan_status: "Pending", priority: SEVERITY_PRIORITY[sev] || "3", source: "web",
    };
  });
  const matches = kind => items.filter(it => WEB_CONTROL_KEYWORDS[kind].some(k => it.title.toLowerCase().includes(k))).map(it => it.title);
  const toolsStr = tools.join(" / ");
  const [leaks, tlsA, hdr, cookies, inj] = ["version", "tls", "headers", "cookies", "injection"].map(matches);
  const plain = sites.some(s => s.startsWith("http://")), https = sites.some(s => s.startsWith("https://"));
  let tlsStatus, tlsVal;
  if (plain && !https) { tlsStatus = "Fail"; tlsVal = rt("webctl.tls_plain", { sites: sites.slice(0, 2).join(", ") }); }
  else if (tlsA.length) { tlsStatus = "Fail"; tlsVal = rt("webctl.tls_issues", { list: tlsA.slice(0, 2).join(", ") }); }
  else { tlsStatus = "Pass"; tlsVal = rt("webctl.tls_ok"); }
  const P = { tools: toolsStr };
  const controls = { title: rt("webctl.title", P), rows: [
    [rt("webctl.version"), rt("webctl.how_passive", P), leaks.length ? rt("webctl.version_bad", { list: leaks.slice(0, 2).join(", ") }) : rt("webctl.version_ok"), leaks.length ? "Fail" : "Pass"],
    [rt("webctl.tls"), rt("webctl.how_transport", P), tlsVal, tlsStatus],
    [rt("webctl.headers"), rt("webctl.how_headers", P), hdr.length ? rt("webctl.headers_bad", { list: hdr.slice(0, 3).join(", ") }) : rt("webctl.headers_ok"), hdr.length ? "Fail" : "Pass"],
    [rt("webctl.cookies"), rt("webctl.how_session", P), cookies.length ? rt("webctl.cookies_bad", { list: cookies.slice(0, 3).join(", ") }) : rt("webctl.cookies_ok"), cookies.length ? "Fail" : "Pass"],
    [rt("webctl.injection"), rt("webctl.how_active", P), inj.length ? rt("webctl.injection_bad", { list: inj.slice(0, 3).join(", ") }) : rt("webctl.injection_ok"), inj.length ? "Fail" : "Pass"],
  ] };
  const counts = Object.fromEntries(SEVERITIES.map(s => [s, findings.filter(f => f.severity === s).length]));
  const parts = SEVERITIES.filter(s => counts[s]).map(s => `${counts[s]} ${label(s, "severity").toLowerCase()}`);
  const summary = rt("web.summary", { tools: toolsStr, sites: sites.length ? sites.slice(0, 3).join(", ") : rt("web.target_default"), n: findings.length, breakdown: parts.join(", ") || "0" });
  return { active: true, sites, hosts, tools, findings, controls, summary };
}

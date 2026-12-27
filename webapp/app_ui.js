// =============================================================================
// NetSpector web app - user interface
// =============================================================================
const UI_TEXT = {
  en: {
    "doc.title": "NetSpector - Security Audit Report Generator",
    "btn.folder": "Select folder", "btn.folder.title": "Select the folder that contains your evidence files",
    "btn.mode.auto": "Mode: Auto", "btn.mode.host": "Mode: Host", "btn.mode.infra": "Mode: Infrastructure",
    "btn.mode.title": "Switch between automatic, single-host and network infrastructure mode",
    "btn.today": "Today's date", "btn.today.title": "Set today's date in every date field",
    "btn.pdf": "Export PDF", "btn.html": "Save HTML", "btn.html.title": "Download the report (including your edits) as a standalone HTML file",
    "btn.json": "JSON", "btn.json.title": "Download the report data as JSON", "btn.csv": "CSV", "btn.csv.title": "Download the findings as CSV (Excel)",
    "btn.txt": "general.txt", "btn.txt.title": "Download general.txt with the edited values to reuse them with the Python CLI",
    "btn.clear": "Clear", "btn.theme.dark": "Dark mode", "btn.theme.light": "Light mode", "btn.lang.title": "Interface and report language",
    "drop.title": "Select or drop your evidence folder here",
    "drop.text": "Put your tool outputs in the folder (netdiscover, nmap text or XML, ss/netstat, THC-Hydra, OWASP ZAP and Burp Suite reports in .xml/.json/.html/.txt, Linux config dumps...) and NetSpector builds the report automatically. Everything is processed locally in your browser: nothing is uploaded.",
    "drop.btn.folder": "Choose a folder", "drop.btn.files": "Choose files",
    "status.folder": "Active folder:", "status.none": "None", "status.files": "{n} file(s) processed", "status.reload": "Analyze again",
    "edit.hint": "Click any highlighted cell to edit it before printing or saving the report. Changing the language or mode regenerates the report and discards manual edits.",
    "survey.q": "Did NetSpector help you with your report?", "survey.yes": "Yes, it helped", "survey.no": "No, it didn't",
    "survey.thanks": "Thank you very much for using NetSpector! If you like it, give it a star on GitHub.",
    "survey.sorry": "We're sorry it didn't meet your expectations.", "survey.sorry2": "Please tell us how to improve it on GitHub:",
    "survey.link": "Open an issue on GitHub",
    "n.loaded": "{n} evidence file(s) loaded and analyzed.", "n.none": "No supported files (.txt, .xml, .json, .html, .log, .md, .out) were found.",
    "n.errors": "{n} file(s) processed; {e} could not be read.", "n.reanalyzed": "Folder data analyzed again.",
    "n.mode": "Mode changed: {mode}.", "n.lang": "Language changed. The report was regenerated.", "n.saved": "{file} downloaded.",
    "n.error": "Error: {msg}", "n.picker": "Native folder picker not available; opening the alternative selector...",
    "confirm.clear": "Reset the report to an empty template?",
  },
  es: {
    "doc.title": "NetSpector - Generador de Informes de Auditoría de Seguridad",
    "btn.folder": "Seleccionar carpeta", "btn.folder.title": "Selecciona la carpeta que contiene tus evidencias",
    "btn.mode.auto": "Modo: Auto", "btn.mode.host": "Modo: Equipo", "btn.mode.infra": "Modo: Infraestructura",
    "btn.mode.title": "Cambiar entre modo automático, equipo único e infraestructura de red",
    "btn.today": "Fecha de hoy", "btn.today.title": "Poner la fecha de hoy en todos los campos de fecha",
    "btn.pdf": "Exportar PDF", "btn.html": "Guardar HTML", "btn.html.title": "Descargar el informe (con tus cambios) como HTML autónomo",
    "btn.json": "JSON", "btn.json.title": "Descargar los datos del informe en JSON", "btn.csv": "CSV", "btn.csv.title": "Descargar los hallazgos en CSV (Excel)",
    "btn.txt": "general.txt", "btn.txt.title": "Descargar general.txt con los valores editados para reutilizarlos con la CLI de Python",
    "btn.clear": "Limpiar", "btn.theme.dark": "Modo oscuro", "btn.theme.light": "Modo claro", "btn.lang.title": "Idioma de la interfaz y del informe",
    "drop.title": "Selecciona o arrastra aquí tu carpeta de evidencias",
    "drop.text": "Mete en la carpeta las salidas de tus herramientas (netdiscover, nmap en texto o XML, ss/netstat, THC-Hydra, reportes de OWASP ZAP y Burp Suite en .xml/.json/.html/.txt, volcados de configuración Linux...) y NetSpector genera el informe automáticamente. Todo se procesa en tu navegador: no se sube nada.",
    "drop.btn.folder": "Elegir carpeta", "drop.btn.files": "Elegir archivos",
    "status.folder": "Carpeta activa:", "status.none": "Ninguna", "status.files": "{n} archivo(s) procesados", "status.reload": "Volver a analizar",
    "edit.hint": "Haz clic en cualquier celda resaltada para editarla antes de imprimir o guardar el informe. Cambiar el idioma o el modo regenera el informe y descarta los cambios manuales.",
    "survey.q": "¿Te ha servido NetSpector para tu informe?", "survey.yes": "Sí, me ha servido", "survey.no": "No me ha servido",
    "survey.thanks": "¡Muchas gracias por utilizar NetSpector! Si te gusta, dale una estrella en GitHub.",
    "survey.sorry": "Lamentamos que no haya cumplido tus expectativas.", "survey.sorry2": "Cuéntanos cómo mejorarla en GitHub:",
    "survey.link": "Abrir una incidencia en GitHub",
    "n.loaded": "{n} archivo(s) de evidencias cargados y analizados.", "n.none": "No se encontraron archivos compatibles (.txt, .xml, .json, .html, .log, .md, .out).",
    "n.errors": "{n} archivo(s) procesados; {e} no se pudieron leer.", "n.reanalyzed": "Datos de la carpeta analizados de nuevo.",
    "n.mode": "Modo cambiado: {mode}.", "n.lang": "Idioma cambiado. Se ha regenerado el informe.", "n.saved": "{file} descargado.",
    "n.error": "Error: {msg}", "n.picker": "Selector nativo no disponible; abriendo el selector alternativo...",
    "confirm.clear": "¿Reiniciar el informe a una plantilla vacía?",
  },
};
const LOGO_PATHS = { dark: "Logo/logo_main_dark.png", light: "Logo/logo_full_light.png", icon: "Logo/icon_dark.png",
  faviconDark: "Logo/icon_app_32_dark.png", faviconLight: "Logo/icon_app_32_light.png" };
const SUPPORTED_EXT = [".txt", ".log", ".out", ".md", ".xml", ".json", ".html", ".htm", ".nmap", ".gnmap"];
const MODES = ["auto", "host", "infra"];

const App = { files: new Map(), folder: "", mode: "auto", lang: "en", date: "", data: null };

function ui(key, params) {
  let s = (UI_TEXT[App.lang] || UI_TEXT.en)[key] || UI_TEXT.en[key] || key;
  if (params) s = s.replace(/\{(\w+)\}/g, (m, k) => (params[k] !== undefined ? params[k] : m));
  return s;
}
function $(id) { return document.getElementById(id); }
function isDark() { return document.documentElement.getAttribute("data-theme") === "dark"; }

function notify(message, type = "info") {
  let n = $("appNotification");
  if (!n) { n = document.createElement("div"); n.id = "appNotification"; document.body.appendChild(n); }
  n.textContent = message;
  n.className = `app-notification no-print notif-${type} active`;
  clearTimeout(n._timer);
  n._timer = setTimeout(() => n.classList.remove("active"), 5000);
}

function applyUiLanguage() {
  document.documentElement.lang = App.lang;
  document.title = ui("doc.title");
  document.querySelectorAll("[data-i18n]").forEach(el => { el.textContent = ui(el.dataset.i18n); });
  document.querySelectorAll("[data-i18n-title]").forEach(el => { el.title = ui(el.dataset.i18nTitle); });
  $("modeLabel").textContent = ui("btn.mode." + App.mode);
  $("themeLabel").textContent = ui(isDark() ? "btn.theme.light" : "btn.theme.dark");
  $("langSelect").value = App.lang;
  $("currentFolderName").textContent = App.folder || ui("status.none");
  $("filesCountBadge").textContent = ui("status.files", { n: App.files.size });
}

function renderAll() {
  reportLanguage = App.lang;
  try {
    App.data = collectReportData(App.files, { mode: App.mode === "auto" ? null : App.mode, report_lang: App.lang, date: App.date || null });
  } catch (err) {
    console.error(err);
    notify(ui("n.error", { msg: err.message }), "error");
    return;
  }
  $("reportContent").innerHTML = renderReportBody(App.data, { report: isDark() ? LOGO_PATHS.dark : LOGO_PATHS.light });
}

function updateStatusBar() {
  $("statusBar").style.display = App.files.size ? "block" : "none";
  $("currentFolderName").textContent = App.folder || ui("status.none");
  $("filesCountBadge").textContent = ui("status.files", { n: App.files.size });
  const tags = $("fileTagsList");
  tags.innerHTML = "";
  for (const name of [...App.files.keys()].sort()) {
    const t = document.createElement("span");
    t.className = "file-tag";
    t.textContent = name;
    tags.appendChild(t);
  }
}

async function loadFiles(fileList, folderName) {
  const files = new Map();
  let errors = 0;
  for (const f of Array.from(fileList)) {
    const lower = f.name.toLowerCase();
    if (!SUPPORTED_EXT.some(e => lower.endsWith(e)) && lower.includes(".")) continue;
    try {
      const text = await f.text();
      if (!isOwnReport(f.name, text)) files.set(f.name, text);
    } catch (e) { console.error(e); errors++; }
  }
  App.files = files;
  App.folder = folderName;
  updateStatusBar();
  if (!files.size) notify(ui("n.none"), "warn");
  else if (errors) notify(ui("n.errors", { n: files.size, e: errors }), "warn");
  else notify(ui("n.loaded", { n: files.size }), "success");
  renderAll();
}

async function selectFolder() {
  if ("showDirectoryPicker" in window) {
    try {
      const dir = await window.showDirectoryPicker();
      const list = [];
      for await (const entry of dir.values()) if (entry.kind === "file") list.push(await entry.getFile());
      await loadFiles(list, dir.name);
      return;
    } catch (err) {
      if (err.name === "AbortError") return;
      notify(ui("n.picker"), "info");
    }
  }
  $("inputFolder").click();
}

function download(name, content, type) {
  const blob = new Blob([content], { type });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  notify(ui("n.saved", { file: name }), "success");
}
function safeName(s) { return norm(s || "report") || "report"; }

function fieldValue(name) {
  const el = document.querySelector(`#reportContent [data-field="${name}"]`);
  return el ? el.innerText.replace(/\r?\n/g, " ").trim() : "";
}

function saveHtml() {
  const clone = $("reportContent").cloneNode(true);
  clone.querySelectorAll("[contenteditable]").forEach(el => el.removeAttribute("contenteditable"));
  clone.querySelectorAll(".no-print").forEach(el => el.remove());
  const title = fieldValue("title") || "report";
  const css = document.getElementById("appStyles").textContent;
  const html = `<!DOCTYPE html><html lang="${App.lang}" ${isDark() ? 'data-theme="dark"' : ""}><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="NetSpector ${NETSPECTOR_VERSION} (web)"><title>${escRaw(title)} - NetSpector</title><style>${css}</style></head>
<body><main class="report-wrapper"><div class="report-sheet">${clone.innerHTML}</div></main></body></html>`;
  download(`report_${safeName(title)}.html`, html, "text/html;charset=utf-8");
}

function exportGeneralTxt() {
  const keys = ["title", "code", "date", "auditor", "requester", "version", "confidentiality", "asset", "out_of_scope", "analysis_type",
    "authorization", "host", "ip_mac", "os", "kernel", "device_type", "role", "owner", "last_boot", "network_notes", "summary"];
  const lines = [`# NetSpector - general.txt exported from the web app (${new Date().toISOString().slice(0, 10)})`, `language: ${App.lang}`, `mode: ${App.mode}`];
  for (const k of keys) { const v = fieldValue(k); if (v) lines.push(`${k}: ${v}`); }
  download("general.txt", lines.join("\n") + "\n", "text/plain;charset=utf-8");
}

function setTodayDate() {
  reportLanguage = App.lang;
  App.date = formatDate(new Date());
  renderAll();
}

function applyTheme(theme) {
  if (theme === "dark") document.documentElement.setAttribute("data-theme", "dark");
  else document.documentElement.removeAttribute("data-theme");
  try { localStorage.setItem("netspector_theme", theme); } catch (e) { /* private mode */ }
  $("themeLabel").textContent = ui(theme === "dark" ? "btn.theme.light" : "btn.theme.dark");
  const logo = $("mainReportLogo");
  if (logo) logo.src = theme === "dark" ? LOGO_PATHS.dark : LOGO_PATHS.light;
  const fav = document.querySelector('link[rel="icon"]');
  if (fav) fav.href = theme === "dark" ? LOGO_PATHS.faviconDark : LOGO_PATHS.faviconLight;
}

document.addEventListener("DOMContentLoaded", () => {
  let saved = null;
  try { saved = localStorage.getItem("netspector_lang"); } catch (e) { /* ignore */ }
  App.lang = ["en", "es"].includes(saved) ? saved : ((navigator.language || "en").toLowerCase().startsWith("es") ? "es" : "en");
  let theme = null;
  try { theme = localStorage.getItem("netspector_theme"); } catch (e) { /* ignore */ }
  applyTheme(theme || (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
  applyUiLanguage();
  renderAll();

  $("btnSelectFolder").addEventListener("click", selectFolder);
  $("btnBrowseFolder").addEventListener("click", selectFolder);
  $("btnBrowseFiles").addEventListener("click", () => $("inputFiles").click());
  $("inputFolder").addEventListener("change", e => {
    const f = e.target.files;
    if (f && f.length) loadFiles(f, f[0].webkitRelativePath ? f[0].webkitRelativePath.split("/")[0] : "folder");
  });
  $("inputFiles").addEventListener("change", e => { if (e.target.files && e.target.files.length) loadFiles(e.target.files, "files"); });
  $("btnReloadFolder").addEventListener("click", () => { renderAll(); notify(ui("n.reanalyzed"), "info"); });
  $("btnToggleMode").addEventListener("click", () => {
    App.mode = MODES[(MODES.indexOf(App.mode) + 1) % MODES.length];
    $("modeLabel").textContent = ui("btn.mode." + App.mode);
    renderAll();
    notify(ui("n.mode", { mode: ui("btn.mode." + App.mode) }), "info");
  });
  $("langSelect").addEventListener("change", e => {
    App.lang = e.target.value;
    try { localStorage.setItem("netspector_lang", App.lang); } catch (err) { /* ignore */ }
    App.date = "";
    applyUiLanguage();
    renderAll();
    notify(ui("n.lang"), "info");
  });
  $("btnSetTodayDate").addEventListener("click", setTodayDate);
  $("btnPrintPdf").addEventListener("click", () => {
    const logo = $("mainReportLogo");
    if (logo) logo.src = LOGO_PATHS.light;
    window.print();
  });
  window.addEventListener("afterprint", () => { const logo = $("mainReportLogo"); if (logo) logo.src = isDark() ? LOGO_PATHS.dark : LOGO_PATHS.light; });
  $("btnDownloadHtml").addEventListener("click", () => { try { saveHtml(); } catch (e) { notify(ui("n.error", { msg: e.message }), "error"); } });
  $("btnExportJson").addEventListener("click", () => App.data && download(`report_${safeName(App.data.general.title)}.json`, exportJson(App.data), "application/json"));
  $("btnExportCsv").addEventListener("click", () => App.data && download(`findings_${safeName(App.data.general.title)}.csv`, exportCsv(App.data), "text/csv;charset=utf-8"));
  $("btnExportTxt").addEventListener("click", exportGeneralTxt);
  $("btnClearForm").addEventListener("click", () => {
    if (!confirm(ui("confirm.clear"))) return;
    App.files = new Map(); App.folder = ""; App.date = ""; App.mode = "auto";
    updateStatusBar(); applyUiLanguage(); renderAll();
  });
  $("btnToggleTheme").addEventListener("click", () => applyTheme(isDark() ? "light" : "dark"));
  const dz = $("dropzone");
  dz.addEventListener("dragover", e => { e.preventDefault(); dz.classList.add("dragover"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", e => {
    e.preventDefault();
    dz.classList.remove("dragover");
    if (e.dataTransfer.files && e.dataTransfer.files.length) loadFiles(e.dataTransfer.files, "drop");
  });
  $("btnSurveyYes").addEventListener("click", () => { $("surveyButtons").style.display = "none"; $("surveyFeedbackYes").style.display = "block"; });
  $("btnSurveyNo").addEventListener("click", () => { $("surveyButtons").style.display = "none"; $("surveyFeedbackNo").style.display = "block"; });
});

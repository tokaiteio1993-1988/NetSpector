#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetSpector - Automated security audit report generator.

Turns the raw output of common security tools (Nmap, Netdiscover, ss/netstat,
THC-Hydra, OWASP ZAP, Burp Suite and Linux configuration dumps) into a complete,
self-contained HTML audit report that follows a 10-section technical template.

Supported scenarios:
    * Single host audits            (one server or workstation)
    * Network infrastructure audits (Netdiscover + multiple Nmap scans + topology map)
    * Web application audits        (OWASP ZAP / Burp Suite reports)

Console and report language: English or Spanish (--lang / --report-lang / --set-lang).

USAGE:
    python netspector.py -d <evidence_folder> [-o report.html] [-a "Auditor"] [-t "Audit title"]
                         [-c CODE] [-D] [-m auto|host|infra] [--report-lang en|es]
                         [--json [PATH]] [--csv [PATH]]

    python netspector.py --init -d <folder>      Create template files
    python netspector.py --set-lang              Choose the console language
    python netspector.py --update                Update NetSpector from GitHub

Run `python netspector.py -h` for the full list of options.
Only the Python standard library is required (Python 3.8+).
"""
import argparse
import csv
import html
import json
import os
import re
import subprocess
import sys
import unicodedata
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

VERSION = "3.0.0"
GITHUB_REPO_URL = "https://github.com/tokaiteio1993-1988/NetSpector"
GITHUB_RAW_SCRIPT_URL = "https://raw.githubusercontent.com/tokaiteio1993-1988/NetSpector/main/netspector.py"

NV = "Not verified"          # Canonical "no data" value (translated when rendered)
MAX_ANNEX_CHARS = 300_000    # Annex bodies longer than this are truncated in the report

# Optional input files (English and legacy Spanish names are both accepted)
INPUT_FILES = {
    "general": ("general.txt",),
    "findings": ("findings.txt", "hallazgos.txt"),
    "controls": ("controls.txt", "controles.txt"),
    "tools": ("tools.txt", "herramientas.txt"),
    "services": ("services.txt", "servicios.txt"),
}
RESERVED_FILES = {name for names in INPUT_FILES.values() for name in names}

# Logo files (new English names first, legacy names as fallback)
LOGOS = {
    "main_dark": ("logo_main_dark.png", "1_logo_principal_fondo_oscuro.png"),
    "full_light": ("logo_full_light.png", "2_logo_completo_fondo_claro.png"),
    "icon_dark": ("icon_dark.png", "3_icono_fondo_oscuro.png"),
    "favicon": ("icon_app_32_dark.png", "4_icono_app_32x32_oscuro.png"),
}


# =============================================================================
# Console language (i18n)
# =============================================================================
# Resolution order for the console language:
#   1. --lang en|es (this run only)
#   2. NETSPECTOR_LANG environment variable
#   3. Saved preference (netspector --set-lang)
#   4. Interactive chooser on first run (real terminal only; the choice is saved)
#   5. Operating system language (Spanish if the OS is Spanish, English otherwise)
SUPPORTED_LANGUAGES = ("en", "es")
DEFAULT_LANGUAGE = "en"
LANGUAGE_NAMES = {"en": "English", "es": "Español"}
ENV_LANG = "NETSPECTOR_LANG"
ENV_CONFIG_DIR = "NETSPECTOR_CONFIG_DIR"

MESSAGES = {
    "en": {
        "lang.saved": "Language set to {name}. Change it anytime with: netspector --set-lang",
        "lang.save_failed": "[!] Could not save the language preference ({error}).",
        "warn.read_perm": "[!] Warning: no read permission on '{name}'.",
        "warn.read_os": "[!] Warning: system error reading '{name}': {error}",
        "err.list_perm": "[!] Permission error: cannot list folder '{path}'.",
        "err.list_os": "[!] System error accessing folder '{path}': {error}",
        "v.exploring": "[*] [Verbose] Scanning evidence folder: {path}",
        "v.analyzing": "    -> Analyzing file: {name} ({chars} characters)",
        "v.zap": "       [+] OWASP ZAP ({name}): {count} web alert(s) on {sites}.",
        "v.burp": "       [+] Burp Suite ({name}): {count} web finding(s) on {sites}.",
        "v.netdiscover": "       [+] {count} active host(s) detected in {name} (Netdiscover).",
        "v.nmap": "       [+] Nmap ({name}): {hosts} host(s), {ports} open port(s), {scripts} NSE result(s).",
        "v.hydra": "       [+] THC-Hydra log detected in {name} ({count} valid credential(s)).",
        "v.ss": "       [+] {count} listening socket(s) detected via ss/netstat.",
        "v.sysmeta": "       [+] System metadata identified in {name}.",
        "v.config": "       [+] Configuration evidence ({kind}) identified in {name}.",
        "v.code": "[*] [Verbose] Report code computed automatically: {code}",
        "v.input_read": "    [+] Loaded {name}.",
        "v.mode": "[*] [Verbose] Report mode: {mode} ({count} host(s) detected). Report language: {lang}.",
        "mode.infra": "Network Infrastructure",
        "mode.host": "Single Host",
        "v.inventory": "[*] [Verbose] Consolidated inventory: {count} services/ports detected.",
        "v.folder": "[*] [Verbose] Selected folder: {path}",
        "v.output": "[*] [Verbose] Planned output file: {path}",
        "upd.title": "      NetSpector - Update",
        "upd.checking": "[*] Checking for updates on GitHub...",
        "upd.http_fail": "[!] Could not check GitHub for updates (HTTP {code}).",
        "upd.network": "[!] Network error while checking for updates: {error}",
        "upd.no_version": "[!] Could not determine the published version on GitHub.",
        "upd.current": "[+] Installed version: v{version}",
        "upd.latest": "[+] Latest version:    v{version}",
        "upd.up_to_date": "[OK] NetSpector is already up to date.",
        "upd.newer_local": "[i] Your local copy is newer than the published version (development copy). Nothing to do.",
        "upd.available": "[*] New version v{version} available. Updating...",
        "upd.git_run": "[*] Git repository detected. Running: {cmd}",
        "upd.git_ok": "[OK] Repository updated with git to v{version}.",
        "upd.git_fail": "[!] git pull failed (code {code}): {error}",
        "upd.git_hint": "[i] If you have local changes, commit or stash them and run --update again.",
        "upd.git_missing": "[!] Git is not available; downloading the file directly instead.",
        "upd.downloading": "[*] Downloading the new netspector.py...",
        "upd.invalid_download": "[!] The downloaded file is not valid; the update was cancelled (nothing was changed).",
        "upd.backup": "[i] Backup of the previous version saved at: {path}",
        "upd.write_fail": "[!] Could not overwrite '{path}': {error}",
        "upd.write_hint": "[i] If NetSpector was installed system-wide, run: sudo netspector --update",
        "upd.file_ok": "[OK] NetSpector updated to v{version}: {path}",
        "upd.manual": "[i] You can always download the latest version from:",
        "upd.timeout": "[!] Timed out while connecting to GitHub.",
        "survey.title": "      Satisfaction Survey",
        "survey.question": "Did NetSpector help you with your report? (y/n): ",
        "survey.thanks1": "\nThank you very much for using NetSpector!",
        "survey.thanks2": "   If you like it, please give it a star on GitHub:",
        "survey.sorry1": "\nWe're sorry the tool didn't meet your expectations.",
        "survey.sorry2": "Please open an issue on GitHub with your suggestion:",
        "folder.title": "      NetSpector - Security Audit Report Generator",
        "folder.opening": "[*] Opening folder picker...",
        "folder.dialog": "NetSpector - Select the folder with your evidence files",
        "folder.current": "\nCurrent directory: {path}",
        "folder.prompt": "\nEnter the evidence folder path [Enter for current folder]: ",
        "folder.creating": "[!] '{path}' does not exist. Creating directory...",
        "arg.usage": "usage: ",
        "arg.positionals": "positional arguments",
        "arg.options": "options",
        "arg.error": "{prog}: error: {message}\n",
        "arg.description": "NetSpector - Automated security audit report generator (single host, network infrastructure and web applications).",
        "arg.examples": "Examples:",
        "help.help": "Show this help message and exit",
        "help.dir": "Evidence folder with the tool outputs (.txt, .xml, .json, .html...)",
        "help.output": "Output HTML file name or full path (default: <folder>/report.html)",
        "help.auditor": "Auditor name (fills the auditor and signature fields)",
        "help.date": "Set every date field to today's date (or to the given date)",
        "help.title": "Audit name / report title",
        "help.code": "Report code (default: auto-incremented AUD-YYYY-MM-DD-N)",
        "help.mode": "Report mode: auto (default), host (single host) or infra (infrastructure + topology)",
        "help.infra": "Shortcut for --mode infra",
        "help.verbose": "Verbose mode: show the analysis step by step",
        "help.version": "Show the installed version and exit",
        "help.update": "Check GitHub for a newer version and update NetSpector",
        "help.init": "Create template input files (general.txt, controls.txt, findings.txt) in the folder",
        "help.no_survey": "Do not show the satisfaction survey at the end",
        "help.no_open": "Do not open the generated report in the browser",
        "help.json": "Also export the report data as JSON (default path: next to the HTML report)",
        "help.csv": "Also export the findings as CSV (default path: next to the HTML report)",
        "help.show_secrets": "Show cracked passwords in clear text in the report (masked by default)",
        "help.lang": "Console language for this run (en = English, es = Spanish)",
        "help.report_lang": "Report language (default: general.txt 'language' key, otherwise the console language)",
        "help.set_lang": "Save the default console language (asks if no value is given) and exit",
        "init.ok": "[NetSpector] Template files created in: {path}",
        "init.skip": "[NetSpector] '{name}' already exists; left unchanged.",
        "init.perm": "[NetSpector] Permission error: cannot create templates in '{path}'. Check write permissions.",
        "init.os": "[NetSpector] System error initializing folder '{path}': {error}",
        "err.folder_missing": "[NetSpector] Error: the folder '{path}' does not exist.\n[*] Check the path or create it before running NetSpector.",
        "err.not_dir": "[NetSpector] Error: '{path}' is not a valid directory (it is a file).\n[*] Provide a folder containing your audit evidence files.",
        "err.out_perm": "[NetSpector] Permission error: cannot create the output folder '{path}'.",
        "err.out_os": "[NetSpector] System error preparing the output path '{path}': {error}",
        "err.process": "[NetSpector] Error processing the report data: {error}\n[*] Run with '-v' to see detailed output.",
        "err.write_perm": "[NetSpector] Permission error: could not save '{path}'.\n[*] Make sure the file is not locked by another application and is writable.",
        "err.write_os": "[NetSpector] System error writing the file '{path}': {error}",
        "done.title": "      NetSpector - Report Generated Successfully",
        "done.folder": "[+] Evidence folder:  {path}",
        "done.file": "[+] HTML report:      {path}",
        "done.json": "[+] JSON export:      {path}",
        "done.csv": "[+] CSV export:       {path}",
        "done.findings": "[+] Findings:         {total} (Critical {c}, High {h}, Medium {m}, Low {l}, Info {i})",
        "done.name": "[+] Audit title:      {name}",
        "done.auditor": "[+] Auditor:          {name}",
        "main.cancelled": "\n[!] Operation cancelled by the user.",
        "main.critical": "\n[NetSpector] Unhandled critical error: {error}",
        "main.verbose_hint": "[*] Run with -v or --verbose for more details.",
    },
    "es": {
        "lang.saved": "Idioma establecido: {name}. Puedes cambiarlo cuando quieras con: netspector --set-lang",
        "lang.save_failed": "[!] No se pudo guardar la preferencia de idioma ({error}).",
        "warn.read_perm": "[!] Advertencia: sin permisos de lectura en '{name}'.",
        "warn.read_os": "[!] Advertencia: error del sistema al leer '{name}': {error}",
        "err.list_perm": "[!] Error de permisos: no se puede listar la carpeta '{path}'.",
        "err.list_os": "[!] Error del sistema al acceder a la carpeta '{path}': {error}",
        "v.exploring": "[*] [Verbose] Explorando carpeta de evidencias: {path}",
        "v.analyzing": "    -> Analizando archivo: {name} ({chars} caracteres)",
        "v.zap": "       [+] OWASP ZAP ({name}): {count} alerta(s) web en {sites}.",
        "v.burp": "       [+] Burp Suite ({name}): {count} hallazgo(s) web en {sites}.",
        "v.netdiscover": "       [+] Detectados {count} equipos activos en {name} (Netdiscover).",
        "v.nmap": "       [+] Nmap ({name}): {hosts} equipo(s), {ports} puerto(s) abiertos, {scripts} resultado(s) NSE.",
        "v.hydra": "       [+] Registro de THC-Hydra detectado en {name} ({count} credencial(es) válida(s)).",
        "v.ss": "       [+] Detectados {count} sockets escuchando por ss/netstat.",
        "v.sysmeta": "       [+] Metadatos del sistema identificados en {name}.",
        "v.config": "       [+] Evidencia de configuración ({kind}) identificada en {name}.",
        "v.code": "[*] [Verbose] Código de informe calculado automáticamente: {code}",
        "v.input_read": "    [+] Leído {name}.",
        "v.mode": "[*] [Verbose] Modo de informe: {mode} ({count} equipo(s) detectados). Idioma del informe: {lang}.",
        "mode.infra": "Infraestructura de Red",
        "mode.host": "Equipo Único",
        "v.inventory": "[*] [Verbose] Inventario consolidado: {count} servicios/puertos detectados.",
        "v.folder": "[*] [Verbose] Carpeta seleccionada: {path}",
        "v.output": "[*] [Verbose] Archivo de salida planificado: {path}",
        "upd.title": "      NetSpector - Actualización",
        "upd.checking": "[*] Comprobando actualizaciones en GitHub...",
        "upd.http_fail": "[!] No se pudieron buscar actualizaciones en GitHub (HTTP {code}).",
        "upd.network": "[!] Error de red al buscar actualizaciones: {error}",
        "upd.no_version": "[!] No se pudo determinar la versión publicada en GitHub.",
        "upd.current": "[+] Versión instalada: v{version}",
        "upd.latest": "[+] Última versión:    v{version}",
        "upd.up_to_date": "[OK] NetSpector ya está actualizado.",
        "upd.newer_local": "[i] Tu copia local es más reciente que la publicada (copia de desarrollo). No hay nada que hacer.",
        "upd.available": "[*] ¡Hay una versión nueva (v{version})! Actualizando...",
        "upd.git_run": "[*] Repositorio Git detectado. Ejecutando: {cmd}",
        "upd.git_ok": "[OK] Repositorio actualizado con git a la v{version}.",
        "upd.git_fail": "[!] git pull falló (código {code}): {error}",
        "upd.git_hint": "[i] Si tienes cambios locales, haz commit o stash y vuelve a ejecutar --update.",
        "upd.git_missing": "[!] Git no está disponible; se descargará el archivo directamente.",
        "upd.downloading": "[*] Descargando el nuevo netspector.py...",
        "upd.invalid_download": "[!] El archivo descargado no es válido; se cancela la actualización (no se ha cambiado nada).",
        "upd.backup": "[i] Copia de seguridad de la versión anterior guardada en: {path}",
        "upd.write_fail": "[!] No se pudo sobrescribir '{path}': {error}",
        "upd.write_hint": "[i] Si NetSpector se instaló para todo el sistema, ejecuta: sudo netspector --update",
        "upd.file_ok": "[OK] NetSpector actualizado a la v{version}: {path}",
        "upd.manual": "[i] Siempre puedes descargar la última versión desde:",
        "upd.timeout": "[!] Tiempo de espera agotado al conectar con GitHub.",
        "survey.title": "      Encuesta de Satisfacción",
        "survey.question": "¿Te ha servido NetSpector para tu informe? (s/n): ",
        "survey.thanks1": "\n¡Muchas gracias por utilizar NetSpector!",
        "survey.thanks2": "   Si te gusta, dale una estrella en GitHub:",
        "survey.sorry1": "\nLamentamos que la herramienta no haya cumplido tus expectativas.",
        "survey.sorry2": "Abre una incidencia en GitHub con tu sugerencia:",
        "folder.title": "      NetSpector - Generador de Informes de Auditoría",
        "folder.opening": "[*] Abriendo selector de carpetas...",
        "folder.dialog": "NetSpector - Selecciona la carpeta con tus evidencias",
        "folder.current": "\nDirectorio actual: {path}",
        "folder.prompt": "\nIntroduce la ruta de la carpeta de evidencias [Enter para la carpeta actual]: ",
        "folder.creating": "[!] '{path}' no existe. Creando directorio...",
        "arg.usage": "uso: ",
        "arg.positionals": "argumentos posicionales",
        "arg.options": "opciones",
        "arg.error": "{prog}: error: {message}\n",
        "arg.description": "NetSpector - Generador automático de informes de auditoría de seguridad (equipo, infraestructura de red y aplicaciones web).",
        "arg.examples": "Ejemplos:",
        "help.help": "Muestra esta ayuda y sale",
        "help.dir": "Carpeta de evidencias con las salidas de las herramientas (.txt, .xml, .json, .html...)",
        "help.output": "Nombre o ruta completa del HTML de salida (por defecto: <carpeta>/report.html)",
        "help.auditor": "Nombre del auditor (rellena los campos de auditor y firma)",
        "help.date": "Pone la fecha de hoy (o la indicada) en todos los campos de fecha",
        "help.title": "Nombre de la auditoría / título del informe",
        "help.code": "Código de informe (por defecto: AUD-AAAA-MM-DD-N auto-incremental)",
        "help.mode": "Modo de informe: auto (por defecto), host (equipo único) o infra (infraestructura + topografía)",
        "help.infra": "Atajo de --mode infra",
        "help.verbose": "Modo detallado: muestra el análisis paso a paso",
        "help.version": "Muestra la versión instalada y sale",
        "help.update": "Busca una versión nueva en GitHub y actualiza NetSpector",
        "help.init": "Crea plantillas de entrada (general.txt, controls.txt, findings.txt) en la carpeta",
        "help.no_survey": "No muestra la encuesta de satisfacción al terminar",
        "help.no_open": "No abre el informe generado en el navegador",
        "help.json": "Exporta también los datos del informe en JSON (por defecto junto al HTML)",
        "help.csv": "Exporta también los hallazgos en CSV (por defecto junto al HTML)",
        "help.show_secrets": "Muestra en claro las contraseñas descubiertas (por defecto se enmascaran)",
        "help.lang": "Idioma de la consola para esta ejecución (en = inglés, es = español)",
        "help.report_lang": "Idioma del informe (por defecto: clave 'language' de general.txt o el idioma de la consola)",
        "help.set_lang": "Guarda el idioma predeterminado de la consola (pregunta si no se indica) y sale",
        "init.ok": "[NetSpector] Plantillas creadas en: {path}",
        "init.skip": "[NetSpector] '{name}' ya existe; no se ha modificado.",
        "init.perm": "[NetSpector] Error de permisos: no se pueden crear las plantillas en '{path}'.",
        "init.os": "[NetSpector] Error del sistema al inicializar la carpeta '{path}': {error}",
        "err.folder_missing": "[NetSpector] Error: la carpeta '{path}' no existe.\n[*] Verifica la ruta o créala antes de ejecutar NetSpector.",
        "err.not_dir": "[NetSpector] Error: '{path}' no es un directorio válido (es un archivo).\n[*] Indica una carpeta que contenga tus evidencias.",
        "err.out_perm": "[NetSpector] Error de permisos: no se puede crear la carpeta de salida '{path}'.",
        "err.out_os": "[NetSpector] Error del sistema al preparar la ruta de salida '{path}': {error}",
        "err.process": "[NetSpector] Error procesando los datos del informe: {error}\n[*] Ejecuta con '-v' para ver el detalle.",
        "err.write_perm": "[NetSpector] Error de permisos: no se pudo guardar '{path}'.\n[*] Comprueba que el archivo no esté bloqueado por otra aplicación y que tengas permisos de escritura.",
        "err.write_os": "[NetSpector] Error del sistema al escribir el archivo '{path}': {error}",
        "done.title": "      NetSpector - Informe Generado con Éxito",
        "done.folder": "[+] Carpeta analizada: {path}",
        "done.file": "[+] Informe HTML:      {path}",
        "done.json": "[+] Exportación JSON:  {path}",
        "done.csv": "[+] Exportación CSV:   {path}",
        "done.findings": "[+] Hallazgos:         {total} (Crítica {c}, Alta {h}, Media {m}, Baja {l}, Informativa {i})",
        "done.name": "[+] Título auditoría:  {name}",
        "done.auditor": "[+] Auditor:           {name}",
        "main.cancelled": "\n[!] Operación cancelada por el usuario.",
        "main.critical": "\n[NetSpector] Error crítico no controlado: {error}",
        "main.verbose_hint": "[*] Ejecuta con -v o --verbose para obtener más detalles.",
    },
}

_active_language = None


def normalize_language(value):
    """Map values such as 'es_ES.UTF-8', 'Spanish_Spain', 'EN' or 'english' to 'es' / 'en'."""
    if not value:
        return None
    v = str(value).strip().lower().replace("-", "_")
    if v.startswith(("es", "spanish", "español", "espanol", "castellano")):
        return "es"
    if v.startswith(("en", "english", "inglés", "ingles")):
        return "en"
    return None


def config_path():
    """Per-user config file: %APPDATA%\\NetSpector on Windows, ~/.config/netspector elsewhere."""
    base = os.environ.get(ENV_CONFIG_DIR)
    if not base:
        if os.name == "nt":
            root = os.environ.get("APPDATA") or os.path.expanduser("~")
            base = os.path.join(root, "NetSpector")
        else:
            root = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
            base = os.path.join(root, "netspector")
    return os.path.join(base, "config.json")


def load_saved_language():
    try:
        with open(config_path(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return normalize_language(data.get("language")) if isinstance(data, dict) else None


def save_language(lang):
    """Persist the preferred language, keeping any other keys in the config file."""
    path = config_path()
    data = {}
    try:
        with open(path, encoding="utf-8") as fh:
            loaded = json.load(fh)
        if isinstance(loaded, dict):
            data = loaded
    except (OSError, ValueError):
        pass
    data["language"] = lang
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)


def detect_system_language():
    """Guess the language from the OS (environment variables, locale, Windows UI language)."""
    for var in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        lang = normalize_language(os.environ.get(var))
        if lang:
            return lang
    if os.name == "nt":
        try:
            import ctypes
            lang_id = ctypes.windll.kernel32.GetUserDefaultUILanguage()
            return "es" if (lang_id & 0x3FF) == 0x0A else "en"  # 0x0A = LANG_SPANISH
        except Exception:
            pass
    try:
        import locale
        lang = normalize_language(locale.getlocale()[0])
        if lang:
            return lang
    except Exception:
        pass
    return DEFAULT_LANGUAGE


def is_interactive():
    return bool(
        hasattr(sys.stdin, "isatty") and sys.stdin.isatty()
        and hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
    )


def choose_language_interactively(default=None):
    """Bilingual prompt asking the user to pick English or Spanish."""
    default = default or detect_system_language()
    default_num = "2" if default == "es" else "1"
    print("\n" + "-" * 60)
    print(" NetSpector - Choose your language / Elige tu idioma")
    print("-" * 60)
    print(" 1. English")
    print(" 2. Español")
    while True:
        try:
            answer = input(f"\nOption / Opción [1/2] ({default_num}): ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return default
        if not answer:
            return default
        if answer == "1":
            return "en"
        if answer == "2":
            return "es"
        lang = normalize_language(answer)
        if lang:
            return lang
        print(" Please type 1 or 2 / Escribe 1 o 2")


def prompt_and_save_language(default=None):
    """Ask for the language, save it and make it active."""
    lang = choose_language_interactively(default)
    set_language(lang)
    try:
        save_language(lang)
        print(t("lang.saved", name=LANGUAGE_NAMES[lang]))
    except OSError as e:
        print(t("lang.save_failed", error=e))
    return lang


def resolve_language(cli_lang=None, allow_prompt=False):
    """Decide the active console language following the documented resolution order."""
    lang = normalize_language(cli_lang) or normalize_language(os.environ.get(ENV_LANG))
    if not lang:
        lang = load_saved_language()
    if not lang:
        if allow_prompt and is_interactive():
            return prompt_and_save_language()
        lang = detect_system_language()
    set_language(lang)
    return lang


def set_language(lang):
    global _active_language
    _active_language = normalize_language(lang) or DEFAULT_LANGUAGE


def get_language():
    if _active_language is None:
        resolve_language()
    return _active_language or DEFAULT_LANGUAGE


def t(key, **kwargs):
    """Translate a console message key into the active console language."""
    template = MESSAGES.get(get_language(), {}).get(key) or MESSAGES[DEFAULT_LANGUAGE].get(key, key)
    return template.format(**kwargs) if kwargs else template


# =============================================================================
# Report language (i18n of the generated HTML report)
# =============================================================================
_report_language = None

REPORT_TEXT = {
    "en": {
        # Layout
        "default_title": "Security Audit Report",
        "subtitle.infra": "Network infrastructure audit (multi-host + topology map)",
        "subtitle.host": "Services, configuration and vulnerabilities — technical audit template",
        "badge.infra": "Infrastructure", "badge.host": "Host", "print": "Print / Save as PDF", "toc": "Contents",
        "col.field": "Field", "col.value": "Value",
        "footer": "Generated with NetSpector v{version} on {date} · https://github.com/tokaiteio1993-1988/NetSpector",
        "s1.short": "General information", "s2.short": "Scope and authorization", "s3.short": "Asset identification",
        "s4.short": "Services and ports", "s5.short": "Configuration review", "s6.short": "Vulnerabilities",
        "s7.short": "Executive summary", "s8.short": "Remediation plan", "s9.short": "Methodology and tools",
        "s10.short": "Annexes and signatures",
        # Section 1-3
        "s1.title": "1. General report information",
        "f.title": "Report title", "f.code": "Code / reference", "f.date": "Audit date", "f.auditor": "Auditor",
        "f.requester": "Requester / asset owner", "f.version": "Version and status", "f.confidentiality": "Confidentiality level",
        "default.confidential": "Confidential",
        "s2.title": "2. Scope and authorization",
        "f.asset": "Audited asset", "f.out_of_scope": "Out of scope", "f.analysis_type": "Type of analysis", "f.authorization": "Authorization",
        "s3.title.host": "3. Host identification", "s3.title.infra": "3. Host / infrastructure identification",
        "f.hostname": "Hostname", "f.segment": "Segment / network name", "f.ip_mac": "IP / MAC address",
        "f.ips_detected": "Detected IP addresses", "f.os": "Operating system and version", "f.kernel": "Kernel version",
        "f.device_type": "Device type", "f.role": "Role / criticality", "f.owner": "Owner", "f.last_boot": "Last boot",
        "s3.1": "3.1 Infrastructure topology (network map)", "s3.2": "3.2 Discovered hosts (Netdiscover / Nmap)",
        "s3.3": "3.3 Infrastructure notes and network anomalies",
        "s3.notes_head": "Auditor notes on topology, addressing and ARP/ICMP responses",
        "s3.no_anomalies": "No link-layer anomalies (Proxy ARP / duplicated MACs) detected. Add your own notes with the 'network_notes' key in general.txt.",
        "s3.no_hosts": "No hosts were found in the network evidence files.",
        "c.ip": "IP address", "c.mac": "MAC address", "c.vendor": "Vendor", "c.hostname": "Hostname", "c.os": "Operating system",
        "c.role": "Inferred role", "c.open_ports": "Open ports", "c.notes": "Notes",
        "ports.open_n": "{n} open", "ports.none": "0 open",
        # Section 4
        "s4.title.host": "4. Services and ports inventory", "s4.title.infra": "4. Services and ports inventory (per host)",
        "s4.empty.host": "No port data. Add nmap or ss output files to the evidence folder.",
        "s4.empty.infra": "No open ports detected on the analyzed hosts.",
        "c.host": "Host / IP", "c.port": "Port / protocol", "c.service": "Service", "c.software": "Software and version",
        "c.process": "Process / user", "c.reachable": "Reachable from", "c.required": "Required?",
        # Section 5
        "s5.title": "5. Configuration review",
        "s5.intro": "Controls are only marked Pass or Fail when the evidence folder contains the matching command output; otherwise they stay 'Not verified'.",
        "c.control": "Control", "c.how": "How to check", "c.found": "Value found", "c.status": "Status",
        # Section 6
        "s6.title": "6. Vulnerabilities found", "s6.empty": "No findings. Add tool reports or a findings.txt file to the evidence folder.",
        "s6.summary": "Vulnerability summary", "s6.none": "No vulnerabilities recorded.",
        "f.finding_id": "Finding ID", "f.ftitle": "Title", "f.cve": "CVE / CWE", "f.component": "Affected component",
        "f.description": "Description", "f.detection": "How it was detected", "f.evidence": "Evidence", "f.severity": "Severity (CVSS)",
        "f.likelihood": "Likelihood and impact", "f.exploit": "Public exploit", "f.fstatus": "Status", "f.recommendation": "Recommendation",
        "c.id": "ID", "c.ftitle": "Title", "c.component": "Component", "c.severity": "Severity", "c.cvss": "CVSS",
        "c.fstatus": "Status", "c.priority": "Fix priority",
        # Section 7-10
        "s7.title": "7. Executive summary and overall rating", "risk.overall": "Overall risk", "risk.none": "No findings",
        "s8.title": "8. Remediation plan and recommendations",
        "s8.intro": "Default deadlines from the audit date: Critical 7 days, High 30, Medium 90, Low 180, Info 365.",
        "s8.empty": "No remediation plan defined.",
        "c.related": "Related finding", "c.action": "Recommended action", "c.mitigation": "Temporary mitigation",
        "c.owner": "Owner", "c.due": "Deadline", "c.effort": "Effort", "c.plan_status": "Status",
        "s9.title": "9. Methodology and tools", "s9.empty": "No tools recorded.",
        "c.tool": "Tool", "c.version": "Version", "c.usage": "Usage", "c.command": "Command or profile", "c.datetime": "Date and time",
        "s10.title": "10. Annexes, evidence and signatures", "s10.index": "Annex and evidence index", "s10.empty": "No evidence attached.",
        "c.annex": "Annex", "c.content": "Content", "c.related_to": "Related to",
        "annex.n": "Annex {n}", "annex.truncated": "[... truncated: file too long ...]",
        "s10.versions": "Version history", "c.date": "Date", "c.author": "Author", "c.changes": "Changes", "ver.initial": "Initial audit version",
        "s10.signatures": "Signatures", "c.sig_role": "Role", "c.name": "Name", "c.signature": "Signature",
        "sig.auditor": "Auditor", "sig.owner": "Asset owner", "sig.reviewer": "Reviewer / management",
        "annex.rel.web": "Sections 4, 5, 6 and 8 (web audit, {tool})", "annex.rel.nmap": "Sections 3, 4 and 6 (hosts, services, NSE)",
        "annex.rel.netdiscover": "Section 3 (topology and host inventory)", "annex.rel.hydra": "Sections 5.1 and 6 (credential testing)",
        "annex.rel.config": "Section 5 (configuration review)", "annex.rel.ss": "Sections 4 and 5.2 (listening sockets)",
        "annex.rel.system": "Section 3 (system identification)", "annex.rel.other": "Supporting evidence",
        # Roles
        "role.wifi": "Wi-Fi controller / access point", "role.gateway": "Gateway / router", "role.dc": "Domain controller",
        "role.db": "Database server", "role.web": "Web / application server", "role.files": "File / FTP server",
        "role.server": "Managed server / host", "role.netdev": "Network device", "role.server_generic": "Server / host with services",
        "role.host": "Active host", "role.proxy": "Proxy ARP range / multi-IP",
        # Common
        "common.none": "None", "common.and": " and ", "common.na_info": "Not applicable / informational",
        "common.likelihood": "Severity {sev}; likelihood and business impact to be confirmed by the auditor.",
        "common.mitigation_default": "Restrict access to the affected service until the fix is applied.",
        "owner.sysadmin": "System administration", "owner.web": "Web development / system administration", "owner.network": "Network administration",
        # Tools
        "tool.zap_usage": "Web vulnerability scan ({n} alert(s))", "tool.burp_usage": "Web security testing ({n} issue(s))",
        "tool.webapp": "Web application ({url})", "tool.nmap_usage": "Network and service scan ({n} host(s))",
        "tool.netdiscover_usage": "ARP host discovery", "tool.hydra_usage": "Credential brute-force testing",
        "tool.ss_usage": "Local listening sockets",
        # Infrastructure
        "infra.network_device": "Network device", "infra.gateway_word": "gateway",
        "infra.note_shared_mac": "MAC shared by {n} IPs in the network (Proxy ARP active on {vendor}).",
        "infra.note_unconfirmed": "Services marked with '?' by Nmap: open port without a confirmed application banner (possible filtering/NAT).",
        "infra.note_os_estimated": "Approximate OS fingerprint (low-confidence Nmap guess).",
        "infra.no_open_ports": "No open ports detected", "infra.verified": "Host verified on the network",
        "infra.arp_alias": "ARP alias ({n} addresses)", "infra.proxy_os": "Delegated L2 response (Proxy ARP)",
        "infra.proxy_ports": "{n} IPs answer with the same MAC (0 ports)",
        "infra.proxy_note": "Anomaly: MAC {mac} answers for {total} IPs{bcast}. They are not {total} physical machines but Proxy ARP / client isolation on the gateway.",
        "infra.incl_bcast": " (including the .0 network and .255 broadcast addresses)",
        "infra.local_segment": "Local segment",
        "infra.obs_proxy": "{n}. Single MAC for many IPs (Proxy ARP / L2 isolation): MAC {mac} ({vendor}) answers as active for {total} different IP addresses ({first} to {last}){bcast}. This does not mean there are {total} physical machines; the gateway/controller ({primary}) has Proxy ARP and/or client isolation enabled and answers ARP requests for the whole subnet.",
        "infra.obs_bcast": " (including the .0 network and .255 broadcast addresses)",
        "infra.amb_os": "approximate OS fingerprint '{os}'", "infra.amb_ports": "services without a verified banner ({list})",
        "infra.obs_ambiguous": "{n}. Ambiguous responses or traffic interception on {ip} ({vendor}): {details} detected. When a network controller, captive portal or intermediate firewall intercepts TCP connections, Nmap receives no real application banners (ports shown with '?') and may guess an inaccurate operating system.",
        "infra.obs_summary": "{n} node(s) identified in segment {range} with {ports} open port(s) in total.",
        "inv.svc_on": "Service {svc} on {ip}.", "inv.svc_version": "Service {svc} ({sw}) exposed on {ip}.",
        "inv.svc_unconfirmed": "Port {port} open on {ip}; service ({svc}) guessed from the port number without banner confirmation.",
        "inv.detected": "Service {svc} detected.",
        # Topology
        "topo.empty": "No active hosts detected to build the topology map.", "topo.segment": "INFRASTRUCTURE SEGMENT",
        "topo.kpi_line": "{devices} hosts | {srv} with ports | {ports} services", "topo.phys_proxy": "{phys} physical ({ips} Proxy ARP IPs)",
        "topo.host_detected": "Host detected", "topo.no_mac": "MAC not available", "topo.no_os": "No OS fingerprint",
        "topo.ports_n": "Ports ({n}): {list}", "topo.proxy_card": "Proxy ARP (repeated MAC)", "topo.arp_only": "ARP only (0 ports)",
        "topo.kpi.subnet": "Subnet / segment", "topo.kpi.devices": "Discovered hosts", "topo.kpi.devices_phys": "Physical hosts (MACs)",
        "topo.kpi.with_services": "Hosts with services", "topo.kpi.total_ports": "Total open ports", "topo.aria": "Network topology map",
        # Auto-filled general data and summaries
        "sum.macs": "{n} physical host(s) (unique MACs)", "sum.macs_proxy": " / {n} IPs answered via Proxy ARP",
        "auto.asset_infra": "Network infrastructure ({range}) — {macs}", "auto.analysis_infra": "Black box / local network scan (ARP and TCP)",
        "auto.proxy_sample": " (+ {n} secondary Proxy ARP IPs)", "auto.segment": "Segment {range} ({macs})",
        "auto.device_infra": "Network infrastructure ({roles})",
        "auto.role_infra": "Gateways and network controllers / {hosts} host(s) with exposed services ({ports} open ports)",
        "sum.infra": "Technical network audit of segment {range}. The initial sweeps returned {ips} apparent IP addresses and link-layer (MAC OUI) analysis showed {macs} real physical host(s){proxy}{ports} open port(s) were found across {hosts} host(s).",
        "sum.infra_proxy": ", because a single MAC address answers via Proxy ARP for {n} additional IP addresses in the range. ",
        "auto.asset_web": "Web server and application ({sites})", "auto.device_web": "Web / application server",
        "auto.role_web": "Web service and application audited with {tools} ({sites})",
        "sum.web_host": "Technical security audit of the system and its exposed web application ({sites}).",
        "sum.host": "Technical security audit of {host}: {ports} service(s)/port(s) inventoried and {n} finding(s) recorded ({breakdown}).",
        # Web
        "web.more_paths": " (+{n} more paths)", "web.app_audited": "Audited web application",
        "web.desc_default": "Alert identified during the analysis with {tool}.",
        "web.rec_default": "Review and apply the web security recommendations for this control (OWASP).",
        "web.detection": "Automated/manual web audit with {tools} (confidence: {conf}).",
        "web.likelihood": "Severity {sev} / confidence {conf} ({n} affected endpoint(s)).",
        "web.exploit_direct": "Direct HTTP/HTTPS vector", "web.action_default": "Fix '{title}' in the web application or server.",
        "web.mitigation": "Apply WAF / reverse proxy filtering rules or HTTP response headers.",
        "web.summary": "The web application audit performed with {tools} on {sites} consolidated {n} unique finding(s) ({breakdown}).",
        "web.target_default": "the target web service",
        "webctl.title": "5.6 Web server and application security ({tools})",
        "webctl.title_infra": "5.4 Web server and application security ({tools})",
        "webctl.version": "Server version and technologies hidden (Server / X-Powered-By)", "webctl.how_passive": "Passive scan {tools}",
        "webctl.version_bad": "Exposed ({list})", "webctl.version_ok": "No version leaks found in HTTP headers",
        "webctl.tls": "HTTPS with TLS 1.2+ and HSTS enabled", "webctl.how_transport": "Transport analysis {tools}",
        "webctl.tls_plain": "Application served over plain HTTP ({sites})", "webctl.tls_issues": "TLS/HSTS issues: {list}",
        "webctl.tls_ok": "HTTPS enabled without transport alerts",
        "webctl.headers": "Security headers (CSP, X-Frame-Options, X-Content-Type-Options)", "webctl.how_headers": "Header scan {tools}",
        "webctl.headers_bad": "Missing or incomplete ({list})", "webctl.headers_ok": "CSP, X-Frame-Options and X-Content-Type-Options present",
        "webctl.cookies": "Cookie security (HttpOnly, Secure, SameSite) and anti-CSRF tokens", "webctl.how_session": "Session analysis {tools}",
        "webctl.cookies_bad": "Issues found ({list})", "webctl.cookies_ok": "Cookies with secure attributes and anti-CSRF protection",
        "webctl.injection": "Protection against injection, XSS and CORS misconfiguration", "webctl.how_active": "Active scan {tools}",
        "webctl.injection_bad": "Exposures found ({list})", "webctl.injection_ok": "No injection, XSS or directory exposure detected",
        # NSE findings
        "nse.detection": "Nmap NSE script '{script}'.",
        "nse.vulners.title": "Software with known vulnerabilities: {product}",
        "nse.vulners.desc": "The detected version matches {n} known CVE(s) in the vulners database (highest CVSS {top}). Version-based matches must be confirmed against vendor backports.",
        "nse.vulners.rec": "Update the affected software to a supported version that fixes the listed CVEs, or apply the vendor patches.",
        "nse.exploit_public": "Yes, public exploit referenced (*EXPLOIT*)",
        "nse.vuln.desc": "The Nmap script '{script}' reported the service as VULNERABLE.",
        "nse.vuln.rec": "Apply the vendor fix for the reported vulnerability and re-run the scan to confirm.",
        "nse.cookie.title": "Session cookies without HttpOnly/Secure flags",
        "nse.cookie.desc": "Session cookies are set without the HttpOnly and/or Secure attributes, so they can be read by scripts (XSS) or sent over plain HTTP.",
        "nse.cookie.rec": "Set the HttpOnly, Secure and SameSite attributes on every session cookie.",
        "nse.csrf.title": "Forms without CSRF protection",
        "nse.csrf.desc": "{n} form(s) were found without an anti-CSRF token, allowing cross-site request forgery.",
        "nse.csrf.rec": "Add per-session anti-CSRF tokens to every state-changing form and validate them on the server.",
        "nse.listing.title": "Directory listing enabled",
        "nse.listing.desc": "{n} directory(ies) expose their file listing, revealing application structure and files.",
        "nse.listing.rec": "Disable directory indexing on the web server (e.g. 'Options -Indexes' in Apache).",
        "nse.iplead.title": "Internal IP address disclosure",
        "nse.iplead.desc": "HTTP responses disclose an internal IP address, which helps attackers map the internal network.",
        "nse.iplead.rec": "Configure the server/proxy so responses do not include internal addresses (Location, Content-Location headers).",
        "nse.ftpanon.title": "Anonymous FTP access allowed",
        "nse.ftpanon.desc": "The FTP server accepts anonymous logins, allowing anyone to list and possibly upload files.",
        "nse.ftpanon.rec": "Disable anonymous FTP access or replace FTP with SFTP.",
        "nse.tls.title": "Weak TLS configuration",
        "nse.tls.desc": "Deprecated protocols ({protos}) or weak cipher suites (lowest grade {grade}) are accepted.",
        "nse.tls.rec": "Allow only TLS 1.2 and 1.3 with strong cipher suites.",
        "nse.smb.title": "SMB signing not required",
        "nse.smb.desc": "SMB message signing is not required, which allows NTLM relay and man-in-the-middle attacks.",
        "nse.smb.rec": "Require SMB signing on servers and clients (Group Policy / smb.conf 'server signing = mandatory').",
        "nse.methods.title": "Potentially risky HTTP methods enabled",
        "nse.methods.desc": "The web server allows potentially risky HTTP methods: {methods}.",
        "nse.methods.rec": "Disable HTTP methods that are not required (TRACE, PUT, DELETE...).",
        # Hydra
        "hydra.title": "Weak or default credentials found by brute force",
        "hydra.desc": "THC-Hydra obtained {n} valid credential(s) by dictionary attack, which gives direct access to the service.",
        "hydra.detection": "Dictionary attack with THC-Hydra against {target} ({tries} login tries).",
        "hydra.evidence": "{file}: {creds} (passwords masked; use --show-secrets to display them)",
        "hydra.rec": "Change the affected passwords immediately, enforce a strong password policy and add login rate limiting / account lockout or MFA.",
        "hydra.exploit": "Yes (valid credentials obtained)",
        "hydra.mitigation": "Block the service from untrusted networks and enable fail2ban or an equivalent lockout mechanism.",
        # Host controls
        "ctl.s1": "5.1 Accounts and authentication", "ctl.s2": "5.2 Network and firewall", "ctl.s3": "5.3 File system and permissions",
        "ctl.s4": "5.4 Updates and patches", "ctl.s5": "5.5 Logging, auditing and backups", "ctl.s6": "5.6 Specific services (web server)",
        "ctl.root_ssh": "Direct SSH root login disabled", "ctl.ssh_pwd": "SSH password authentication disabled (keys only)",
        "ctl.pwd_policy": "Password policy (maximum age, minimum age, warning)", "ctl.empty_pwd": "Accounts without password",
        "ctl.sudo": "Users with sudo privileges", "ctl.weak_creds": "No weak or default credentials (brute-force test)",
        "ctl.weak_creds_bad": "{n} valid credential(s) found", "ctl.weak_creds_ok": "No valid credentials found ({tries} tries)",
        "ctl.mfa": "Multi-factor authentication for remote access", "ctl.mfa_how": "PAM / VPN review",
        "ctl.firewall": "Firewall active with a restrictive default policy", "ctl.listening": "Services listening only where required",
        "ctl.listening_val": "{exposed} socket(s) on network interfaces, {local} localhost-only",
        "ctl.cleartext": "No clear-text protocols exposed (FTP, Telnet, POP3, IMAP, r-services)",
        "ctl.world_writable": "No world-writable files", "ctl.n_files": "{n} file(s)", "ctl.mounts": "Separate partitions / mount options (noexec, nosuid)",
        "ctl.updated": "System up to date", "ctl.updates_val": "{n} pending update(s), {s} security update(s)",
        "ctl.auto_updates": "Automatic security updates", "ctl.auditd": "Audit logging active (auditd)",
        "ctl.running": "Running", "ctl.not_running": "Not running", "ctl.central_logs": "Logs sent to a central server",
        "ctl.ntp": "Time synchronization (NTP)", "ctl.synced": "Synchronized", "ctl.not_synced": "Not synchronized",
        "ctl.backups": "Backups tested", "ctl.backups_how": "Interview and evidence of the last restore",
        "ctl.web_version": "Web server version hidden", "ctl.web_version_ok": "No version banner detected",
        "ctl.web_https": "HTTPS with TLS 1.2 or higher", "ctl.https_on": "HTTPS port detected", "ctl.https_off": "Only plain HTTP detected",
        "ctl.web_headers": "Security headers (HSTS, CSP, X-Frame-Options)",
        # Infrastructure controls and findings
        "ictl.s1": "5.1 Network segmentation and link layer (ARP / VLAN)", "ictl.proxy": "No massive Proxy ARP responses in the segment",
        "ictl.proxy_how": "netdiscover / nmap -sn (ARP table analysis)", "ictl.proxy_bad": "{n} IPs cloned under a single MAC (Proxy ARP active)",
        "ictl.proxy_ok": "Each IP address answers with its own unique MAC address", "ictl.macs": "Physical hosts match IPs (real MACs vs IPs)",
        "ictl.macs_how": "MAC OUI consolidation", "ictl.macs_val": "{macs} unique physical MAC(s) for {ips} active IP(s)",
        "ictl.s2": "5.2 Service exposure and perimeter filtering", "ictl.surface": "Exposed service surface in the subnet",
        "ictl.surface_val": "{hosts} host(s) with open ports ({ports} port(s) in total)",
        "ictl.cleartext": "Clear-text transfer or signaling protocols restricted (FTP, Telnet, SIP, VoIP)",
        "ictl.exposed": "Exposed ({list})", "ictl.cleartext_ok": "No FTP/Telnet/VoIP ports exposed",
        "ictl.s3": "5.3 Encryption and hardening of management services", "ictl.https": "Web management panels only over HTTPS (TLS)",
        "ictl.http_bad": "Plain HTTP active on: {list}", "ictl.https_on": "HTTPS active", "ictl.no_web": "No web panels exposed",
        "ictl.banners": "Server version and software banners hidden", "ictl.banners_ok": "Versions hidden or not disclosed",
        "ifind.nmap_detection": "Port and version scan with Nmap (-sV).", "ifind.nmap_evidence": "Nmap response on {comp}.",
        "ifind.open_ports": "Ports detected in open state: {comp}.",
        "ifind.http.title": "Web management service over plain HTTP and software version disclosure",
        "ifind.http.desc": "An HTTP service without TLS encryption was detected that also publicly exposes the exact web server name and version in its headers.",
        "ifind.http.rec": "Disable administrative access over plain HTTP or force a redirect to HTTPS (443/tcp) with TLS 1.2/1.3, and hide the version banner in the web server configuration.",
        "ifind.http.exploit": "No exploit required for passive capture or fingerprinting",
        "ifind.http.mitigation": "Restrict access to the HTTP port to the management VLAN only.",
        "ifind.risky.title": "Clear-text transfer or voice signaling ports exposed (FTP / Telnet / VoIP)",
        "ifind.risky.desc": "Ports associated with clear-text transfer or telephony/voice signaling are open to the audited segment, increasing the attack surface of the local network.",
        "ifind.risky.rec": "Apply access control lists (ACL) on the device or network controller to block client access to the unnecessary exposed ports.",
        "ifind.risky.mitigation": "Segment management and signaling traffic in a dedicated VLAN.",
        "ifind.proxy.title": "Massive ARP responses (Proxy ARP) / subnet masked behind a single MAC address",
        "ifind.proxy.comp": "Segment {range} ({n} cloned secondary IPs)",
        "ifind.proxy.desc": "A single physical gateway interface answers ARP requests for many addresses of the range (including the .0 network and .255 broadcast addresses when applicable), so network scanners report hundreds of apparent hosts that are actually the same physical device.",
        "ifind.proxy.detection": "Passive/active ARP discovery with Netdiscover and Nmap (-sn).",
        "ifind.proxy.evidence": "Several IPs associated with a single MAC address.",
        "ifind.proxy.rec": "Check whether Proxy ARP is strictly required for client isolation. If it is not required by design, disable Proxy ARP on the gateway interface to stop ARP replies for unassigned IPs.",
        "ifind.proxy.exploit": "Not applicable (layer-2 / Proxy ARP configuration)",
        "ifind.proxy.mitigation": "Document the Proxy ARP / client isolation configuration in the network inventory.",
        # --init templates
        "tpl.general": """# NetSpector - general report data
# Lines are 'key: value'. Empty values are filled automatically from the evidence.
# Indented lines continue the previous value.

# Report language: en or es (overridden by --report-lang)
language: en
# Report mode: auto, host or infra
mode: auto

# 1. General information
title: Security Audit Report
code:
date:
auditor:
requester: Security Department
version: V1.0
confidentiality: Confidential

# 2. Scope and authorization
asset:
out_of_scope: End-user network
analysis_type: White box
authorization: Signed authorization on file

# 3. Host identification (auto-detected when left empty)
host:
ip_mac:
os:
kernel:
device_type: Server
role:
owner: System owner
last_boot:

# Optional
summary:
network_notes:
auditor_signature:
# Set to 'no' to use only findings.txt (disables automatic findings)
auto_findings: yes
""",
        "tpl.controls": """# NetSpector - configuration review (section 5). This file REPLACES the automatic controls.
# Format:  [Section title]
#          control | how to check | value found | status (Pass, Fail, Partial, Not verified)

[5.1 Accounts and authentication]
Direct SSH root login disabled | grep PermitRootLogin /etc/ssh/sshd_config | | Not verified
Password policy (maximum age, minimum age, warning) | /etc/login.defs | | Not verified
Accounts without password | awk -F: '($2==""){print $1}' /etc/shadow | | Not verified
Multi-factor authentication for remote access | PAM / VPN review | | Not verified

[5.2 Network and firewall]
Firewall active with a restrictive default policy | ufw status verbose / iptables -L -n | | Not verified
Services listening only where required | ss -tulpn | | Not verified

[5.3 File system and permissions]
No world-writable files | find / -xdev -type f -perm -0002 | | Not verified

[5.4 Updates and patches]
System up to date | apt list --upgradable | | Not verified

[5.5 Logging, auditing and backups]
Audit logging active (auditd) | systemctl status auditd | | Not verified
Backups tested | Interview and evidence of the last restore | | Not verified
""",
        "tpl.findings": """# NetSpector - manual findings (sections 6 and 8). They are added to the automatic findings.
# One block per finding, separated by a line with ---
# Fields: title, severity (Critical/High/Medium/Low/Info), cvss, cve, component, description, detection,
#         evidence, likelihood_impact, exploit, status, recommendation, action, mitigation, owner,
#         due_date, effort, plan_status, priority
#
# title: Outdated OpenSSH version
# severity: Medium
# cvss: 5.3
# cve: CVE-2023-48795
# component: 192.168.1.10:22/tcp (OpenSSH 8.2p1)
# description: The SSH server is vulnerable to the Terrapin prefix truncation attack.
# evidence: nmap -sV output, annex 1
# recommendation: Update OpenSSH to 9.6 or later.
# ---
""",
    },
    "es": {
        "default_title": "Informe de Auditoría de Seguridad",
        "subtitle.infra": "Auditoría de infraestructura de red (multi-equipo + mapa de topología)",
        "subtitle.host": "Servicios, configuración y vulnerabilidades — plantilla de auditoría técnica",
        "badge.infra": "Infraestructura", "badge.host": "Equipo", "print": "Imprimir / Guardar en PDF", "toc": "Índice",
        "col.field": "Campo", "col.value": "Valor",
        "footer": "Generado con NetSpector v{version} el {date} · https://github.com/tokaiteio1993-1988/NetSpector",
        "s1.short": "Datos generales", "s2.short": "Alcance y autorización", "s3.short": "Identificación del activo",
        "s4.short": "Servicios y puertos", "s5.short": "Revisión de configuración", "s6.short": "Vulnerabilidades",
        "s7.short": "Resumen ejecutivo", "s8.short": "Plan de remediación", "s9.short": "Metodología y herramientas",
        "s10.short": "Anexos y firmas",
        "s1.title": "1. Datos generales del informe",
        "f.title": "Título del informe", "f.code": "Código / referencia", "f.date": "Fecha de la auditoría", "f.auditor": "Auditor",
        "f.requester": "Solicitante / responsable del activo", "f.version": "Versión y estado", "f.confidentiality": "Nivel de confidencialidad",
        "default.confidential": "Confidencial",
        "s2.title": "2. Alcance y autorización",
        "f.asset": "Activo evaluado", "f.out_of_scope": "Fuera de alcance", "f.analysis_type": "Tipo de análisis", "f.authorization": "Autorización",
        "s3.title.host": "3. Identificación del equipo", "s3.title.infra": "3. Identificación del equipo / infraestructura",
        "f.hostname": "Nombre de host", "f.segment": "Segmento / nombre de red", "f.ip_mac": "Dirección IP / MAC",
        "f.ips_detected": "Direcciones IP detectadas", "f.os": "Sistema operativo y versión", "f.kernel": "Versión del kernel",
        "f.device_type": "Tipo de equipo", "f.role": "Función / criticidad", "f.owner": "Propietario", "f.last_boot": "Último arranque",
        "s3.1": "3.1 Topografía de la infraestructura (mapa de red)", "s3.2": "3.2 Equipos descubiertos (Netdiscover / Nmap)",
        "s3.3": "3.3 Observaciones de la infraestructura y anomalías de red",
        "s3.notes_head": "Notas del auditor sobre topología, direccionamiento y respuestas ARP/ICMP",
        "s3.no_anomalies": "No se detectan anomalías de capa de enlace (Proxy ARP / MAC duplicadas). Añade tus notas con la clave 'network_notes' en general.txt.",
        "s3.no_hosts": "No se encontraron equipos en los ficheros de red.",
        "c.ip": "Dirección IP", "c.mac": "Dirección MAC", "c.vendor": "Fabricante", "c.hostname": "Hostname", "c.os": "Sistema operativo",
        "c.role": "Rol inferido", "c.open_ports": "Puertos abiertos", "c.notes": "Observaciones",
        "ports.open_n": "{n} abierto(s)", "ports.none": "0 abiertos",
        "s4.title.host": "4. Inventario de servicios y puertos", "s4.title.infra": "4. Inventario de servicios y puertos (por equipo)",
        "s4.empty.host": "Sin datos de puertos. Añade salidas de nmap o ss a la carpeta de evidencias.",
        "s4.empty.infra": "No se detectaron puertos abiertos en los equipos analizados.",
        "c.host": "Equipo / IP", "c.port": "Puerto / protocolo", "c.service": "Servicio", "c.software": "Software y versión",
        "c.process": "Proceso / usuario", "c.reachable": "Accesible desde", "c.required": "¿Necesario?",
        "s5.title": "5. Revisión de configuración",
        "s5.intro": "Los controles solo se marcan como Cumple o No cumple cuando la carpeta contiene la salida del comando correspondiente; si no, quedan como 'No verificado'.",
        "c.control": "Control", "c.how": "Cómo comprobarlo", "c.found": "Valor encontrado", "c.status": "Estado",
        "s6.title": "6. Vulnerabilidades detectadas", "s6.empty": "Sin hallazgos. Añade reportes de herramientas o un findings.txt a la carpeta.",
        "s6.summary": "Tabla resumen de vulnerabilidades", "s6.none": "Sin vulnerabilidades registradas.",
        "f.finding_id": "ID del hallazgo", "f.ftitle": "Título", "f.cve": "CVE / CWE", "f.component": "Componente afectado",
        "f.description": "Descripción", "f.detection": "Cómo se detectó", "f.evidence": "Evidencia", "f.severity": "Severidad (CVSS)",
        "f.likelihood": "Probabilidad e impacto", "f.exploit": "Exploit público", "f.fstatus": "Estado", "f.recommendation": "Recomendación",
        "c.id": "ID", "c.ftitle": "Título", "c.component": "Componente", "c.severity": "Severidad", "c.cvss": "CVSS",
        "c.fstatus": "Estado", "c.priority": "Prioridad de corrección",
        "s7.title": "7. Resumen ejecutivo y valoración global", "risk.overall": "Riesgo global", "risk.none": "Sin hallazgos",
        "s8.title": "8. Plan de remediación y recomendaciones",
        "s8.intro": "Plazos por defecto desde la fecha de auditoría: Crítica 7 días, Alta 30, Media 90, Baja 180, Informativa 365.",
        "s8.empty": "Sin plan de remediación definido.",
        "c.related": "Hallazgo relacionado", "c.action": "Acción recomendada", "c.mitigation": "Mitigación temporal",
        "c.owner": "Responsable", "c.due": "Fecha límite", "c.effort": "Esfuerzo", "c.plan_status": "Estado",
        "s9.title": "9. Metodología y herramientas utilizadas", "s9.empty": "Sin herramientas registradas.",
        "c.tool": "Herramienta", "c.version": "Versión", "c.usage": "Uso", "c.command": "Comando o perfil", "c.datetime": "Fecha y hora",
        "s10.title": "10. Anexos, evidencias y firmas", "s10.index": "Índice de anexos y evidencias", "s10.empty": "Sin evidencias adjuntas.",
        "c.annex": "Anexo", "c.content": "Contenido", "c.related_to": "Relacionado con",
        "annex.n": "Anexo {n}", "annex.truncated": "[... recortado por longitud ...]",
        "s10.versions": "Control de versiones", "c.date": "Fecha", "c.author": "Autor", "c.changes": "Cambios", "ver.initial": "Versión inicial de la auditoría",
        "s10.signatures": "Firmas", "c.sig_role": "Rol", "c.name": "Nombre", "c.signature": "Firma",
        "sig.auditor": "Auditor", "sig.owner": "Responsable del activo", "sig.reviewer": "Revisor / Dirección",
        "annex.rel.web": "Secciones 4, 5, 6 y 8 (auditoría web, {tool})", "annex.rel.nmap": "Secciones 3, 4 y 6 (equipos, servicios, NSE)",
        "annex.rel.netdiscover": "Sección 3 (topografía e inventario de equipos)", "annex.rel.hydra": "Secciones 5.1 y 6 (prueba de credenciales)",
        "annex.rel.config": "Sección 5 (revisión de configuración)", "annex.rel.ss": "Secciones 4 y 5.2 (sockets en escucha)",
        "annex.rel.system": "Sección 3 (identificación del sistema)", "annex.rel.other": "Evidencia de apoyo",
        "role.wifi": "Controlador Wi-Fi / punto de acceso", "role.gateway": "Gateway / router", "role.dc": "Controlador de dominio",
        "role.db": "Servidor de base de datos", "role.web": "Servidor web / aplicación", "role.files": "Servidor de archivos / FTP",
        "role.server": "Servidor / host administrable", "role.netdev": "Dispositivo de red", "role.server_generic": "Servidor / activo con servicios",
        "role.host": "Equipo activo", "role.proxy": "Rango Proxy ARP / multi-IP",
        "common.none": "Ninguno", "common.and": " y ", "common.na_info": "No aplica / informativo",
        "common.likelihood": "Severidad {sev}; probabilidad e impacto de negocio a confirmar por el auditor.",
        "common.mitigation_default": "Restringir el acceso al servicio afectado hasta aplicar la corrección.",
        "owner.sysadmin": "Administración de sistemas", "owner.web": "Desarrollo web / administración de sistemas", "owner.network": "Administración de red",
        "tool.zap_usage": "Escaneo de vulnerabilidades web ({n} alerta(s))", "tool.burp_usage": "Pruebas de seguridad web ({n} hallazgo(s))",
        "tool.webapp": "Aplicación web ({url})", "tool.nmap_usage": "Escaneo de red y servicios ({n} equipo(s))",
        "tool.netdiscover_usage": "Descubrimiento ARP de equipos", "tool.hydra_usage": "Prueba de fuerza bruta de credenciales",
        "tool.ss_usage": "Sockets locales en escucha",
        "infra.network_device": "Equipo de red", "infra.gateway_word": "la pasarela",
        "infra.note_shared_mac": "MAC compartida por {n} IPs de la red (Proxy ARP activo en {vendor}).",
        "infra.note_unconfirmed": "Servicios marcados con '?' por Nmap: puerto abierto sin banner de aplicación confirmado (posible filtrado/NAT).",
        "infra.note_os_estimated": "Huella de SO aproximada (estimación de Nmap con baja certeza).",
        "infra.no_open_ports": "Sin puertos abiertos detectados", "infra.verified": "Activo verificado en la red",
        "infra.arp_alias": "Alias ARP ({n} direcciones)", "infra.proxy_os": "Respuesta delegada L2 (Proxy ARP)",
        "infra.proxy_ports": "{n} IPs responden con la misma MAC (0 puertos)",
        "infra.proxy_note": "Anomalía: la MAC {mac} responde a {total} IPs{bcast}. No son {total} máquinas físicas, sino Proxy ARP / aislamiento de clientes en la pasarela.",
        "infra.incl_bcast": " (incluye la .0 de red y la .255 de broadcast)",
        "infra.local_segment": "Segmento local",
        "infra.obs_proxy": "{n}. MAC única para múltiples IPs (Proxy ARP / aislamiento L2): la MAC {mac} ({vendor}) responde como activa para {total} direcciones IP distintas ({first} a {last}){bcast}. No significa que existan {total} máquinas físicas; la pasarela/controlador ({primary}) tiene habilitado Proxy ARP y/o aislamiento de clientes y responde a las solicitudes ARP de toda la subred.",
        "infra.obs_bcast": " (incluidas la .0 de red y la .255 de broadcast)",
        "infra.amb_os": "huella de SO aproximada '{os}'", "infra.amb_ports": "servicios sin banner verificado ({list})",
        "infra.obs_ambiguous": "{n}. Respuestas ambiguas o intercepción de tráfico en {ip} ({vendor}): se detectó {details}. Cuando un controlador de red, portal cautivo o cortafuegos intermedio intercepta conexiones TCP, Nmap no recibe banners reales (puertos con '?') y puede estimar un sistema operativo inexacto.",
        "infra.obs_summary": "Se han identificado {n} nodo(s) en el segmento {range} con un total de {ports} puerto(s) abiertos.",
        "inv.svc_on": "Servicio {svc} en {ip}.", "inv.svc_version": "Servicio {svc} ({sw}) expuesto en {ip}.",
        "inv.svc_unconfirmed": "Puerto {port} abierto en {ip}; servicio ({svc}) estimado por el número de puerto sin confirmar el banner.",
        "inv.detected": "Servicio {svc} detectado.",
        "topo.empty": "No se detectaron equipos activos para generar la topografía.", "topo.segment": "SEGMENTO DE INFRAESTRUCTURA",
        "topo.kpi_line": "{devices} equipos | {srv} con puertos | {ports} servicios", "topo.phys_proxy": "{phys} físicos ({ips} IPs Proxy ARP)",
        "topo.host_detected": "Host detectado", "topo.no_mac": "MAC no disponible", "topo.no_os": "SO sin huella",
        "topo.ports_n": "Puertos ({n}): {list}", "topo.proxy_card": "Proxy ARP (MAC repetida)", "topo.arp_only": "Solo ARP (0 puertos)",
        "topo.kpi.subnet": "Subred / segmento", "topo.kpi.devices": "Equipos descubiertos", "topo.kpi.devices_phys": "Equipos físicos (MACs)",
        "topo.kpi.with_services": "Equipos con servicios", "topo.kpi.total_ports": "Puertos abiertos totales", "topo.aria": "Mapa de topología de red",
        "sum.macs": "{n} equipo(s) físico(s) (MACs únicas)", "sum.macs_proxy": " / {n} IPs respondieron por Proxy ARP",
        "auto.asset_infra": "Infraestructura de red ({range}) — {macs}", "auto.analysis_infra": "Caja negra / escaneo de red local (ARP y TCP)",
        "auto.proxy_sample": " (+ {n} IPs secundarias en Proxy ARP)", "auto.segment": "Segmento {range} ({macs})",
        "auto.device_infra": "Infraestructura de red ({roles})",
        "auto.role_infra": "Pasarela y controladores de red / {hosts} equipo(s) con servicios expuestos ({ports} puertos abiertos)",
        "sum.infra": "Auditoría técnica de red sobre el segmento {range}. Los barridos iniciales devolvieron {ips} direcciones IP aparentes y el análisis de capa de enlace (MAC OUI) demostró {macs} equipo(s) físico(s) real(es){proxy}Se identificaron {ports} puerto(s) abierto(s) en {hosts} equipo(s).",
        "sum.infra_proxy": ", debido a que una misma MAC responde por Proxy ARP a {n} direcciones IP adicionales del rango. ",
        "auto.asset_web": "Servidor y aplicación web ({sites})", "auto.device_web": "Servidor web / aplicación",
        "auto.role_web": "Servicio y aplicación web auditada con {tools} ({sites})",
        "sum.web_host": "Auditoría técnica de seguridad del sistema y de su aplicación web expuesta ({sites}).",
        "sum.host": "Auditoría técnica de seguridad de {host}: {ports} servicio(s)/puerto(s) inventariados y {n} hallazgo(s) registrados ({breakdown}).",
        "web.more_paths": " (+{n} rutas adicionales)", "web.app_audited": "Aplicación web auditada",
        "web.desc_default": "Alerta identificada durante el análisis con {tool}.",
        "web.rec_default": "Revisar y aplicar las recomendaciones de seguridad web para este control (OWASP).",
        "web.detection": "Auditoría web automatizada/manual con {tools} (confianza: {conf}).",
        "web.likelihood": "Severidad {sev} / confianza {conf} ({n} endpoint(s) afectados).",
        "web.exploit_direct": "Vector HTTP/HTTPS directo", "web.action_default": "Corregir '{title}' en la aplicación o el servidor web.",
        "web.mitigation": "Aplicar reglas de filtrado en WAF / proxy inverso o cabeceras de respuesta HTTP.",
        "web.summary": "En la auditoría web realizada con {tools} sobre {sites} se consolidaron {n} hallazgo(s) únicos ({breakdown}).",
        "web.target_default": "el servicio web objetivo",
        "webctl.title": "5.6 Seguridad del servidor y aplicación web ({tools})",
        "webctl.title_infra": "5.4 Seguridad del servidor y aplicación web ({tools})",
        "webctl.version": "Versión del servidor y tecnologías ocultas (Server / X-Powered-By)", "webctl.how_passive": "Inspección pasiva {tools}",
        "webctl.version_bad": "Expuesta ({list})", "webctl.version_ok": "No se detectan fugas de versión en cabeceras HTTP",
        "webctl.tls": "HTTPS con TLS 1.2+ y política HSTS activa", "webctl.how_transport": "Análisis de transporte {tools}",
        "webctl.tls_plain": "Aplicación servida sobre HTTP sin cifrar ({sites})", "webctl.tls_issues": "Deficiencias TLS/HSTS: {list}",
        "webctl.tls_ok": "HTTPS habilitado sin alertas de transporte",
        "webctl.headers": "Cabeceras de seguridad (CSP, X-Frame-Options, X-Content-Type-Options)", "webctl.how_headers": "Escaneo de cabeceras {tools}",
        "webctl.headers_bad": "Ausentes o incompletas ({list})", "webctl.headers_ok": "Cabeceras CSP, X-Frame-Options y X-Content-Type-Options presentes",
        "webctl.cookies": "Seguridad de cookies (HttpOnly, Secure, SameSite) y tokens anti-CSRF", "webctl.how_session": "Análisis de sesión {tools}",
        "webctl.cookies_bad": "Incumplimientos detectados ({list})", "webctl.cookies_ok": "Cookies con atributos seguros y protección anti-CSRF",
        "webctl.injection": "Protección frente a inyecciones, XSS y mala configuración CORS", "webctl.how_active": "Escaneo activo {tools}",
        "webctl.injection_bad": "Exposiciones detectadas ({list})", "webctl.injection_ok": "Sin inyecciones, XSS ni exposición de directorios detectada",
        "nse.detection": "Script NSE de Nmap '{script}'.",
        "nse.vulners.title": "Software con vulnerabilidades conocidas: {product}",
        "nse.vulners.desc": "La versión detectada coincide con {n} CVE conocidos en la base de datos vulners (CVSS máximo {top}). Las coincidencias por versión deben confirmarse frente a los parches del fabricante.",
        "nse.vulners.rec": "Actualizar el software afectado a una versión soportada que corrija los CVE indicados, o aplicar los parches del fabricante.",
        "nse.exploit_public": "Sí, exploit público referenciado (*EXPLOIT*)",
        "nse.vuln.desc": "El script de Nmap '{script}' marcó el servicio como VULNERABLE.",
        "nse.vuln.rec": "Aplicar la corrección del fabricante y repetir el escaneo para confirmarlo.",
        "nse.cookie.title": "Cookies de sesión sin atributos HttpOnly/Secure",
        "nse.cookie.desc": "Las cookies de sesión se envían sin los atributos HttpOnly y/o Secure, por lo que pueden leerse desde scripts (XSS) o viajar por HTTP sin cifrar.",
        "nse.cookie.rec": "Establecer los atributos HttpOnly, Secure y SameSite en todas las cookies de sesión.",
        "nse.csrf.title": "Formularios sin protección CSRF",
        "nse.csrf.desc": "Se encontraron {n} formulario(s) sin token anti-CSRF, lo que permite falsificar peticiones entre sitios.",
        "nse.csrf.rec": "Añadir tokens anti-CSRF por sesión a todos los formularios que cambian estado y validarlos en el servidor.",
        "nse.listing.title": "Listado de directorios habilitado",
        "nse.listing.desc": "{n} directorio(s) muestran su listado de ficheros, revelando la estructura de la aplicación.",
        "nse.listing.rec": "Desactivar el indexado de directorios en el servidor web (p. ej. 'Options -Indexes' en Apache).",
        "nse.iplead.title": "Divulgación de dirección IP interna",
        "nse.iplead.desc": "Las respuestas HTTP revelan una dirección IP interna, lo que ayuda a mapear la red interna.",
        "nse.iplead.rec": "Configurar el servidor/proxy para no incluir direcciones internas en las respuestas (cabeceras Location, Content-Location).",
        "nse.ftpanon.title": "Acceso FTP anónimo permitido",
        "nse.ftpanon.desc": "El servidor FTP acepta inicios de sesión anónimos, permitiendo listar y posiblemente subir ficheros.",
        "nse.ftpanon.rec": "Desactivar el acceso FTP anónimo o sustituir FTP por SFTP.",
        "nse.tls.title": "Configuración TLS débil",
        "nse.tls.desc": "Se aceptan protocolos obsoletos ({protos}) o cifrados débiles (nota mínima {grade}).",
        "nse.tls.rec": "Permitir solo TLS 1.2 y 1.3 con suites de cifrado robustas.",
        "nse.smb.title": "Firma SMB no obligatoria",
        "nse.smb.desc": "La firma de mensajes SMB no es obligatoria, lo que permite ataques de retransmisión NTLM y de intermediario.",
        "nse.smb.rec": "Exigir la firma SMB en servidores y clientes (directiva de grupo / smb.conf 'server signing = mandatory').",
        "nse.methods.title": "Métodos HTTP potencialmente peligrosos habilitados",
        "nse.methods.desc": "El servidor web permite métodos HTTP potencialmente peligrosos: {methods}.",
        "nse.methods.rec": "Desactivar los métodos HTTP que no sean necesarios (TRACE, PUT, DELETE...).",
        "hydra.title": "Credenciales débiles o por defecto obtenidas por fuerza bruta",
        "hydra.desc": "THC-Hydra obtuvo {n} credencial(es) válida(s) mediante ataque de diccionario, lo que da acceso directo al servicio.",
        "hydra.detection": "Ataque de diccionario con THC-Hydra contra {target} ({tries} intentos de login).",
        "hydra.evidence": "{file}: {creds} (contraseñas enmascaradas; usa --show-secrets para mostrarlas)",
        "hydra.rec": "Cambiar de inmediato las contraseñas afectadas, aplicar una política de contraseñas robusta y añadir limitación de intentos / bloqueo de cuenta o MFA.",
        "hydra.exploit": "Sí (credenciales válidas obtenidas)",
        "hydra.mitigation": "Bloquear el servicio desde redes no confiables y activar fail2ban o un mecanismo de bloqueo equivalente.",
        "ctl.s1": "5.1 Cuentas y autenticación", "ctl.s2": "5.2 Red y cortafuegos", "ctl.s3": "5.3 Sistema de archivos y permisos",
        "ctl.s4": "5.4 Actualizaciones y parches", "ctl.s5": "5.5 Registro, auditoría y copias de seguridad", "ctl.s6": "5.6 Servicios concretos (servidor web)",
        "ctl.root_ssh": "Acceso SSH directo como root deshabilitado", "ctl.ssh_pwd": "Autenticación SSH por contraseña deshabilitada (solo claves)",
        "ctl.pwd_policy": "Política de contraseñas (caducidad máxima, mínima y aviso)", "ctl.empty_pwd": "Cuentas sin contraseña",
        "ctl.sudo": "Usuarios con privilegios sudo", "ctl.weak_creds": "Sin credenciales débiles o por defecto (prueba de fuerza bruta)",
        "ctl.weak_creds_bad": "{n} credencial(es) válida(s) encontrada(s)", "ctl.weak_creds_ok": "No se encontraron credenciales válidas ({tries} intentos)",
        "ctl.mfa": "Autenticación multifactor en acceso remoto", "ctl.mfa_how": "Revisión de PAM / VPN",
        "ctl.firewall": "Cortafuegos activo con política por defecto restrictiva", "ctl.listening": "Servicios escuchando solo donde corresponde",
        "ctl.listening_val": "{exposed} socket(s) en interfaces de red, {local} solo localhost",
        "ctl.cleartext": "Sin protocolos en texto claro expuestos (FTP, Telnet, POP3, IMAP, servicios r)",
        "ctl.world_writable": "Sin ficheros con escritura global", "ctl.n_files": "{n} fichero(s)", "ctl.mounts": "Particiones separadas / opciones de montaje (noexec, nosuid)",
        "ctl.updated": "Sistema actualizado", "ctl.updates_val": "{n} actualización(es) pendiente(s), {s} de seguridad",
        "ctl.auto_updates": "Actualizaciones automáticas de seguridad", "ctl.auditd": "Registro de auditoría activo (auditd)",
        "ctl.running": "En ejecución", "ctl.not_running": "Detenido", "ctl.central_logs": "Logs enviados a un servidor central",
        "ctl.ntp": "Sincronización horaria (NTP)", "ctl.synced": "Sincronizado", "ctl.not_synced": "No sincronizado",
        "ctl.backups": "Copias de seguridad probadas", "ctl.backups_how": "Entrevista y evidencia de la última restauración",
        "ctl.web_version": "Versión del servidor web oculta", "ctl.web_version_ok": "No se detecta banner de versión",
        "ctl.web_https": "HTTPS con TLS 1.2 o superior", "ctl.https_on": "Puerto HTTPS detectado", "ctl.https_off": "Solo se detecta HTTP sin cifrar",
        "ctl.web_headers": "Cabeceras de seguridad (HSTS, CSP, X-Frame-Options)",
        "ictl.s1": "5.1 Segmentación de red y capa de enlace (ARP / VLAN)", "ictl.proxy": "Ausencia de respuestas Proxy ARP masivas en el segmento",
        "ictl.proxy_how": "netdiscover / nmap -sn (análisis de tabla ARP)", "ictl.proxy_bad": "{n} IPs clonadas bajo una misma MAC (Proxy ARP activo)",
        "ictl.proxy_ok": "Cada dirección IP responde con su propia MAC", "ictl.macs": "Correspondencia de equipos físicos (MACs reales vs IPs)",
        "ictl.macs_how": "Consolidación de direcciones MAC OUI", "ictl.macs_val": "{macs} MAC(s) física(s) única(s) para {ips} IP(s) activas",
        "ictl.s2": "5.2 Exposición de servicios y filtrado perimetral", "ictl.surface": "Superficie de servicios expuestos en la subred",
        "ictl.surface_val": "{hosts} equipo(s) con puertos abiertos ({ports} puerto(s) en total)",
        "ictl.cleartext": "Protocolos en texto claro o de señalización restringidos (FTP, Telnet, SIP, VoIP)",
        "ictl.exposed": "Expuestos ({list})", "ictl.cleartext_ok": "Ningún puerto FTP/Telnet/VoIP expuesto",
        "ictl.s3": "5.3 Cifrado y endurecimiento de servicios de administración", "ictl.https": "Paneles de administración web solo sobre HTTPS (TLS)",
        "ictl.http_bad": "HTTP sin cifrar activo en: {list}", "ictl.https_on": "HTTPS activo", "ictl.no_web": "Sin paneles web expuestos",
        "ictl.banners": "Ocultación de versión de servidor y banners de software", "ictl.banners_ok": "Versiones ocultas o no divulgadas",
        "ifind.nmap_detection": "Escaneo de puertos y versiones con Nmap (-sV).", "ifind.nmap_evidence": "Respuesta de Nmap en {comp}.",
        "ifind.open_ports": "Puertos detectados en estado open: {comp}.",
        "ifind.http.title": "Servicio web de administración sobre HTTP sin cifrar y divulgación de versión de software",
        "ifind.http.desc": "Se ha detectado un servicio HTTP sin cifrado TLS que además expone públicamente el nombre y la versión exacta del servidor web en sus cabeceras.",
        "ifind.http.rec": "Deshabilitar el acceso administrativo sobre HTTP o forzar la redirección a HTTPS (443/tcp) con TLS 1.2/1.3, y ocultar el banner de versión en la configuración del servidor web.",
        "ifind.http.exploit": "No requiere exploit para captura pasiva o fingerprinting",
        "ifind.http.mitigation": "Restringir el acceso al puerto HTTP exclusivamente a la VLAN de gestión.",
        "ifind.risky.title": "Exposición de puertos de transferencia en texto claro o señalización de voz (FTP / Telnet / VoIP)",
        "ifind.risky.desc": "Hay puertos de transferencia en texto claro o de señalización de telefonía/voz abiertos hacia el segmento auditado, aumentando la superficie de ataque de la red local.",
        "ifind.risky.rec": "Aplicar listas de control de acceso (ACL) en el equipo o controlador de red para bloquear el acceso de los clientes a los puertos expuestos innecesarios.",
        "ifind.risky.mitigation": "Segmentar el tráfico de gestión y señalización en una VLAN dedicada.",
        "ifind.proxy.title": "Respuesta ARP masiva (Proxy ARP) / subred enmascarada bajo una única dirección MAC",
        "ifind.proxy.comp": "Segmento {range} ({n} IPs secundarias clonadas)",
        "ifind.proxy.desc": "Una única interfaz física de la pasarela responde a las solicitudes ARP de múltiples direcciones del rango (incluidas la .0 de red y la .255 de broadcast cuando aplica), por lo que los escáneres reportan cientos de equipos aparentes que en realidad son el mismo dispositivo físico.",
        "ifind.proxy.detection": "Descubrimiento ARP pasivo/activo con Netdiscover y Nmap (-sn).",
        "ifind.proxy.evidence": "Múltiples IPs asociadas a una sola dirección MAC.",
        "ifind.proxy.rec": "Verificar si Proxy ARP es estrictamente necesario para el aislamiento de clientes. Si no lo exige el diseño, deshabilitarlo en la interfaz de la pasarela para evitar respuestas ARP sobre IPs no asignadas.",
        "ifind.proxy.exploit": "No aplica (configuración de capa 2 / Proxy ARP)",
        "ifind.proxy.mitigation": "Documentar la configuración de Proxy ARP / aislamiento de clientes en el inventario de red.",
        "tpl.general": """# NetSpector - datos generales del informe
# Líneas 'clave: valor'. Los valores vacíos se rellenan automáticamente con las evidencias.
# Las líneas con sangría continúan el valor anterior.

# Idioma del informe: en o es (lo sustituye --report-lang)
language: es
# Modo del informe: auto, host o infra
mode: auto

# 1. Datos generales
title: Informe de Auditoría de Seguridad
code:
date:
auditor:
requester: Departamento de Seguridad
version: V1.0
confidentiality: Confidencial

# 2. Alcance y autorización
asset:
out_of_scope: Red de usuarios finales
analysis_type: Caja blanca
authorization: Autorización firmada

# 3. Identificación del equipo (se autodetecta si se deja vacío)
host:
ip_mac:
os:
kernel:
device_type: Servidor
role:
owner: Responsable del sistema
last_boot:

# Opcional
summary:
network_notes:
auditor_signature:
# Pon 'no' para usar solo findings.txt (desactiva los hallazgos automáticos)
auto_findings: yes
""",
        "tpl.controls": """# NetSpector - revisión de configuración (sección 5). Este fichero SUSTITUYE a los controles automáticos.
# Formato:  [Título de la sección]
#           control | cómo comprobarlo | valor encontrado | estado (Cumple, No cumple, Parcial, No verificado)

[5.1 Cuentas y autenticación]
Acceso SSH directo como root deshabilitado | grep PermitRootLogin /etc/ssh/sshd_config | | No verificado
Política de contraseñas (caducidad máxima, mínima y aviso) | /etc/login.defs | | No verificado
Cuentas sin contraseña | awk -F: '($2==""){print $1}' /etc/shadow | | No verificado
Autenticación multifactor en acceso remoto | Revisión de PAM / VPN | | No verificado

[5.2 Red y cortafuegos]
Cortafuegos activo con política por defecto restrictiva | ufw status verbose / iptables -L -n | | No verificado
Servicios escuchando solo donde corresponde | ss -tulpn | | No verificado

[5.3 Sistema de archivos y permisos]
Sin ficheros con escritura global | find / -xdev -type f -perm -0002 | | No verificado

[5.4 Actualizaciones y parches]
Sistema actualizado | apt list --upgradable | | No verificado

[5.5 Registro, auditoría y copias de seguridad]
Registro de auditoría activo (auditd) | systemctl status auditd | | No verificado
Copias de seguridad probadas | Entrevista y evidencia de la última restauración | | No verificado
""",
        "tpl.findings": """# NetSpector - hallazgos manuales (secciones 6 y 8). Se añaden a los hallazgos automáticos.
# Un bloque por hallazgo, separados por una línea con ---
# Campos: title, severity (Critical/High/Medium/Low/Info o Crítica/Alta/Media/Baja/Informativa), cvss, cve,
#         component, description, detection, evidence, likelihood_impact, exploit, status, recommendation,
#         action, mitigation, owner, due_date, effort, plan_status, priority
#
# title: Versión de OpenSSH desactualizada
# severity: Media
# cvss: 5.3
# cve: CVE-2023-48795
# component: 192.168.1.10:22/tcp (OpenSSH 8.2p1)
# description: El servidor SSH es vulnerable al ataque Terrapin de truncado de prefijo.
# evidence: salida de nmap -sV, anexo 1
# recommendation: Actualizar OpenSSH a la 9.6 o superior.
# ---
""",
    },
}

VALUE_LABELS_ES = {
    "severity": {"Critical": "Crítica", "High": "Alta", "Medium": "Media", "Low": "Baja", "Info": "Informativa"},
    "status": {"Pass": "Cumple", "Fail": "No cumple", "Partial": "Parcial", NV: "No verificado"},
    "fstatus": {"Open": "Abierta", "Closed": "Cerrada", "Mitigated": "Mitigada", "Accepted": "Aceptada"},
    "plan": {"Pending": "Pendiente", "In progress": "En curso", "Done": "Hecho"},
    "effort": {"Low": "Bajo", "Medium": "Medio", "High": "Alto"},
    "confidence": {"High": "Alta", "Medium": "Media", "Low": "Baja"},
    "generic": {NV: "No verificado", "Local network": "Red local", "Localhost only": "Solo localhost", "(empty)": "(vacía)"},
}


def set_report_language(lang):
    global _report_language
    _report_language = normalize_language(lang) or DEFAULT_LANGUAGE


def get_report_language():
    return _report_language or get_language()


def rt(key, **kwargs):
    """Translate a report text key into the active report language."""
    text = REPORT_TEXT.get(get_report_language(), {}).get(key) or REPORT_TEXT[DEFAULT_LANGUAGE].get(key, key)
    return text.format(**kwargs) if kwargs else text


def label(value, kind="generic"):
    """Display label for a canonical value (severity, status, effort...) in the report language."""
    if value is None:
        return ""
    if get_report_language() != "es":
        return value
    table = VALUE_LABELS_ES.get(kind, {})
    return table.get(value) or VALUE_LABELS_ES["generic"].get(value, value)


# =============================================================================
# Generic utilities
# =============================================================================
def logo_data_uri(kind):
    """
    Locate a logo file (Logo/ folder next to the script or the working directory) and
    return it as a Base64 data URI, so generated reports are fully self-contained.
    """
    import base64
    names = LOGOS.get(kind, (kind,))
    bases = [Path(__file__).resolve().parent, Path.cwd()]
    candidates = [b / "Logo" / n for n in names for b in bases]
    candidates += [b / n for n in names for b in bases]
    candidates += [b / "Logo" / "Logo.png" for b in bases]
    for p in candidates:
        if p.is_file():
            try:
                data = base64.b64encode(p.read_bytes()).decode("ascii")
                ext = p.suffix.lstrip(".").lower() or "png"
                return f"data:image/{ext};base64,{data}"
            except OSError:
                continue
    return ""


def esc(value):
    """HTML-escape a value; empty values become the translated 'Not verified' label."""
    if value in (None, ""):
        value = NV
    return html.escape(label(str(value)))


def esc_raw(value):
    """HTML-escape a value without translating it."""
    return html.escape("" if value is None else str(value))


def norm(s):
    """Lower-case, strip accents and collapse non-alphanumerics to '_' (used for keys)."""
    if not s:
        return ""
    s = unicodedata.normalize("NFD", str(s))
    s = "".join(c for c in s if unicodedata.category(c) != "Mn")
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")


def read_text(path):
    """Read a text file trying the usual encodings of tool outputs."""
    p = Path(path)
    if not p.is_file():
        return ""
    for enc in ("utf-8-sig", "utf-8", "utf-16", "latin-1", "cp1252"):
        try:
            return p.read_text(encoding=enc)
        except (UnicodeDecodeError, UnicodeError):
            continue
        except PermissionError:
            print(t("warn.read_perm", name=p.name), file=sys.stderr)
            return ""
        except OSError as e:
            print(t("warn.read_os", name=p.name, error=e), file=sys.stderr)
            return ""
    return ""


def find_input_file(folder, kind):
    """Return the first existing optional input file of the given kind (English or legacy name)."""
    for name in INPUT_FILES[kind]:
        p = Path(folder) / name
        if p.is_file():
            return p
    return None


def parse_kv(text):
    """Parse 'key: value' lines; indented lines continue the previous value."""
    data, last = {}, None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^([^\s:][^:]{0,60}):\s*(.*)$", line)
        if m and not line.startswith((" ", "\t")):
            last = norm(m.group(1))
            data[last] = m.group(2).strip()
        elif last:
            data[last] += "\n" + line.strip()
    return data


def parse_blocks(text):
    """Parse 'key: value' blocks separated by '---' lines."""
    blocks = re.split(r"^\s*-{3,}\s*$", text, flags=re.M)
    return [b for b in (parse_kv(x) for x in blocks) if b]


def parse_table(text, columns):
    """Parse pipe-separated rows padded/truncated to a fixed number of columns."""
    rows = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        parts += [""] * (columns - len(parts))
        rows.append(parts[:columns])
    return rows


def parse_controls(text):
    """Parse controls.txt: '[Section title]' headers followed by 'control | how | value | status' rows."""
    sections, current = [], None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^\s*\[(.+)\]\s*$", line)
        if m:
            current = {"title": m.group(1).strip(), "rows": []}
            sections.append(current)
        elif current is not None:
            p = [x.strip() for x in line.split("|")]
            p += [""] * (4 - len(p))
            p[3] = status_norm(p[3])
            current["rows"].append(p[:4])
    return sections


def strip_ansi(text):
    """Remove ANSI escape sequences (common when interactive netdiscover output is saved)."""
    return re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", text or "")


def file_tokens(name):
    """Split a file name (without extension) into lower-case word tokens: 'ss_web01.txt' -> {'ss', 'web01'}."""
    stem = Path(name or "").stem.lower()
    return set(t_ for t_ in re.split(r"[^a-z0-9]+", stem) if t_)


def mask_secret(secret):
    """Mask a password for the report: 'admin123' -> 'a*******'."""
    s = str(secret or "")
    if not s:
        return "(empty)"
    return s[0] + "*" * max(len(s) - 1, 3)


# =============================================================================
# Input field aliases (English canonical keys, legacy Spanish keys accepted)
# =============================================================================
GENERAL_ALIASES = {
    "titulo": "title", "codigo": "code", "fecha": "date", "solicitante": "requester",
    "confidencialidad": "confidentiality", "activo": "asset", "fuera_de_alcance": "out_of_scope",
    "tipo_de_analisis": "analysis_type", "autorizacion": "authorization", "so": "os",
    "tipo_de_equipo": "device_type", "funcion": "role", "propietario": "owner",
    "ultimo_arranque": "last_boot", "resumen": "summary", "firma_auditor": "auditor_signature",
    "modo": "mode", "observaciones_red": "network_notes", "idioma": "language", "lang": "language",
    "hostname": "host", "ip": "ip_mac", "operating_system": "os", "function": "role",
}

FINDING_ALIASES = {
    "titulo": "title", "componente": "component", "descripcion": "description",
    "deteccion": "detection", "evidencia": "evidence", "severidad": "severity",
    "probabilidad_e_impacto": "likelihood_impact", "probabilidad": "likelihood_impact",
    "likelihood": "likelihood_impact", "impact": "likelihood_impact", "estado": "status",
    "recomendacion": "recommendation", "accion": "action", "mitigacion": "mitigation",
    "responsable": "owner", "fecha_limite": "due_date", "esfuerzo": "effort",
    "estado_plan": "plan_status", "prioridad": "priority", "cwe": "cve", "score": "cvss",
}


def apply_aliases(data, aliases):
    """Return a copy of a dict with legacy keys renamed to their canonical English names."""
    out = {}
    for k, v in data.items():
        key = aliases.get(k, k)
        if key not in out or not out[key]:
            out[key] = v
    return out


# =============================================================================
# Canonical values: severity, status, CVSS
# =============================================================================
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
SEVERITY_PRIORITY = {"Critical": "1", "High": "1", "Medium": "2", "Low": "3", "Info": "4"}
SEVERITY_EFFORT = {"Critical": "High", "High": "Medium", "Medium": "Low", "Low": "Low", "Info": "Low"}


def severity_norm(value):
    """Normalize English/Spanish severity names (and CVSS numbers) to the canonical English scale."""
    text = norm(value or "")
    if not text:
        return "Info"
    if re.match(r"^\d+(_\d+)?$", text):
        return severity_from_cvss(float(text.replace("_", ".")))
    for prefix, name in (("critic", "Critical"), ("high", "High"), ("alta", "High"), ("alto", "High"),
                         ("med", "Medium"), ("low", "Low"), ("baja", "Low"), ("bajo", "Low"),
                         ("inform", "Info"), ("info", "Info"), ("none", "Info")):
        if text.startswith(prefix):
            return name
    return "Medium"


def severity_from_cvss(score):
    """CVSS v3 qualitative rating."""
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "Info"
    if s >= 9.0:
        return "Critical"
    if s >= 7.0:
        return "High"
    if s >= 4.0:
        return "Medium"
    if s > 0:
        return "Low"
    return "Info"


def parse_cvss(value):
    """Extract a CVSS base score (0-10) from free text, or None."""
    m = re.search(r"(?<![\d.])(10(?:\.0)?|\d(?:\.\d)?)(?![\d.])", str(value or ""))
    return float(m.group(1)) if m else None


def status_norm(value):
    """Normalize control statuses (Pass/Fail/Partial/Not verified, also Spanish) to canonical English."""
    text = norm(value or "")
    if text.startswith(("no_cumple", "fail", "ko", "fallo", "not_compliant", "non_compliant")):
        return "Fail"
    if text.startswith(("cumple", "pass", "ok", "correcto", "compliant", "yes")):
        return "Pass"
    if text.startswith(("parcial", "partial", "revision", "review", "stopped")):
        return "Partial"
    return NV


def severity_class(sev):
    return {"Critical": "badge-critical", "High": "badge-high", "Medium": "badge-medium",
            "Low": "badge-low", "Info": "badge-info"}.get(sev, "badge-nv")


def status_class(status):
    return {"Pass": "badge-pass", "Fail": "badge-fail", "Partial": "badge-partial"}.get(status, "badge-nv")


# =============================================================================
# Network parsers: Netdiscover, Nmap (normal, grepable, XML, NSE), ss/netstat
# =============================================================================
NETDISCOVER_LINE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\s+(\d+)\s+(\d+)\s*(.*)$"
)


def is_netdiscover(name, text):
    """True if a file looks like netdiscover / arp-scan output."""
    tokens = file_tokens(name)
    if tokens & {"netdiscover", "arpscan"} or "arp-scan" in (name or "").lower():
        return True
    clean = strip_ansi(text)
    if "Currently scanning:" in clean or "Captured ARP Req/Rep packets" in clean:
        return True
    if re.search(r"IP\s+At\s+MAC\s+Address\s+Count\s+Len\s+MAC\s+Vendor", clean, re.I):
        return True
    # Headerless dumps: require several matching rows to avoid false positives
    rows = [ln for ln in clean.splitlines() if NETDISCOVER_LINE.match(ln)]
    return len(rows) >= 3


def parse_netdiscover(text):
    """
    Parse netdiscover output (interactive dump or -P passive mode) and arp-scan style tables.
    Returns {"range": str, "hosts": {ip: {"ip", "mac", "vendor"}}}.
    """
    clean = strip_ansi(text)
    hosts, scan_range = {}, ""
    m_scan = re.search(r"Currently scanning:\s*([^\s\r\n(]+)", clean, re.I)
    if m_scan and m_scan.group(1).lower() != "finished!":
        scan_range = m_scan.group(1).strip()

    for raw in clean.splitlines():
        line = raw.strip()
        if not line:
            continue
        m = NETDISCOVER_LINE.match(line)
        if m:
            ip, mac, _count, _length, vendor = m.groups()
            hosts[ip] = {"ip": ip, "mac": mac.upper().replace("-", ":"), "vendor": vendor.strip() or "Unknown vendor"}
            continue
        m_alt = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\s+([^\d].*)$", line)
        if m_alt:
            ip, mac, vendor = m_alt.groups()
            hosts.setdefault(ip, {"ip": ip, "mac": mac.upper().replace("-", ":"), "vendor": vendor.strip() or "Unknown vendor"})
    return {"range": scan_range, "hosts": hosts}


def parse_nmap_ports(text):
    """Extract open ports from Nmap normal output: {(port, proto): {"service", "version"}}."""
    ports = {}
    for line in text.splitlines():
        m = re.match(r"^(\d+)/(tcp|udp)\s+(open\S*)\s+(\S+)\s*(.*)$", line.strip())
        if m:
            port, proto, _state, service, version = m.groups()
            ports[(int(port), proto.lower())] = {"service": service, "version": version.strip()}
    return ports


def _new_host(ip="", hostname=""):
    return {"ip": ip or hostname, "hostname": hostname, "mac": "", "vendor": "", "os": "", "ports": {}, "scripts": []}


def parse_nse_scripts(block):
    """
    Extract NSE script results from an Nmap host block (normal output).
    Returns a list of {"port": "80/tcp" or "", "script": name, "output": text}.
    """
    results, current_port, current = [], "", None
    for raw in block.splitlines():
        line = raw.rstrip()
        m_port = re.match(r"^(\d+/(?:tcp|udp))\s+\S+", line)
        if m_port:
            current_port, current = m_port.group(1), None
            continue
        if line.startswith("Host script results:"):
            current_port, current = "", None
            continue
        m_script = re.match(r"^\|_?\s?([A-Za-z0-9][\w.-]*):\s?(.*)$", line)
        if m_script and not line.startswith(("|   ", "|_  ", "|    ")):
            current = {"port": current_port, "script": m_script.group(1), "output": m_script.group(2).strip()}
            results.append(current)
            continue
        if current is not None and line.startswith("|"):
            current["output"] += "\n" + re.sub(r"^\|_?\s?", "", line)
        elif not line.startswith("|"):
            current = None
    for r in results:
        r["output"] = r["output"].strip()
    return results


def parse_nmap_hosts(text, file_name=""):
    """
    Parse an Nmap text file with one or many hosts (normal output or grepable -oG).
    Returns {host_key: {"ip", "hostname", "mac", "vendor", "os", "ports", "scripts"}}.
    """
    hosts = {}
    for block in re.split(r"(?=^Nmap scan report for )", text, flags=re.M):
        if not block.strip().startswith("Nmap scan report for "):
            continue
        first = block.strip().splitlines()[0]
        if "[host down]" in first.lower():
            continue
        m_hdr = re.match(r"^Nmap scan report for (?:([^\s()]+)\s+\(([\d.]+)\)|([\d.]+)|([^\s()]+))", first.strip())
        if not m_hdr:
            continue
        hostname = m_hdr.group(1) or m_hdr.group(4) or ""
        ip = m_hdr.group(2) or m_hdr.group(3) or ""
        key = ip or hostname
        if not key:
            continue
        h = hosts.setdefault(key, _new_host(ip, hostname))
        if hostname and not h["hostname"]:
            h["hostname"] = hostname
        if ip and h["ip"] == h["hostname"]:
            h["ip"] = ip
        m_mac = re.search(r"MAC Address:\s*([0-9A-Fa-f:]{17})(?:\s*\(([^)]+)\))?", block)
        if m_mac:
            h["mac"] = m_mac.group(1).upper()
            if m_mac.group(2):
                h["vendor"] = m_mac.group(2).strip()
        m_os = re.search(r"(?:OS details|Running|Service Info: OS):\s*([^\r\n;]+)", block)
        if m_os:
            h["os"] = m_os.group(1).strip()
        else:
            m_guess = re.search(r"(?:Running \(JUST GUESSING\)|Aggressive OS guesses):\s*([^\r\n;,]+)", block)
            if m_guess:
                h["os"] = f"{m_guess.group(1).strip()} (estimated)"
        h["ports"].update(parse_nmap_ports(block))
        h["scripts"].extend(parse_nse_scripts(block))

    # Grepable format (-oG)
    if not hosts and "Host:" in text:
        for line in text.splitlines():
            m_g = re.match(r"^Host:\s+(\d{1,3}(?:\.\d{1,3}){3})\s+\(([^)]*)\)", line.strip())
            if not m_g or "Status: Down" in line:
                continue
            ip, hname = m_g.group(1), m_g.group(2).strip()
            h = hosts.setdefault(ip, _new_host(ip, hname))
            m_p = re.search(r"Ports:\s*(.+?)(?:\t|$)", line)
            if m_p:
                for item in m_p.group(1).split(","):
                    fields = [c.strip() for c in item.split("/")]
                    if len(fields) >= 5 and fields[1].startswith("open") and fields[0].isdigit():
                        version = fields[6] if len(fields) > 6 else ""
                        h["ports"][(int(fields[0]), fields[2].lower())] = {"service": fields[4] or NV, "version": version}

    # Port table without a "Nmap scan report" header: infer the IP from the file name
    if not hosts:
        ports = parse_nmap_ports(text)
        if ports:
            m_ip = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", file_name or "")
            ip = m_ip.group(1) if m_ip else (Path(file_name).stem if file_name else "Host")
            h = _new_host(ip, Path(file_name).stem if file_name else "")
            h["ports"] = ports
            h["scripts"] = parse_nse_scripts(text)
            hosts[ip] = h
    return hosts


def is_nmap_xml(text):
    return "<nmaprun" in text[:4000]


def parse_nmap_xml(text):
    """
    Parse Nmap XML output (-oX) with ElementTree.
    Returns (hosts, meta) where meta = {"version", "args", "start"}.
    """
    hosts, meta = {}, {"version": "", "args": "", "start": ""}
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return hosts, meta
    meta["version"] = root.get("version", "")
    meta["args"] = root.get("args", "")
    meta["start"] = root.get("startstr", "")
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        ip = mac = vendor = ""
        for addr in host.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6") and not ip:
                ip = addr.get("addr", "")
            elif addr.get("addrtype") == "mac":
                mac = addr.get("addr", "").upper()
                vendor = addr.get("vendor", "")
        hn = host.find("hostnames/hostname")
        hostname = hn.get("name", "") if hn is not None else ""
        key = ip or hostname
        if not key:
            continue
        h = hosts.setdefault(key, _new_host(ip, hostname))
        h["mac"], h["vendor"] = mac or h["mac"], vendor or h["vendor"]
        osm = host.find("os/osmatch")
        if osm is not None:
            acc = osm.get("accuracy", "")
            h["os"] = osm.get("name", "") + (f" ({acc}%)" if acc and acc != "100" else "")
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or not state.get("state", "").startswith("open"):
                continue
            pnum, proto = int(port.get("portid", "0")), port.get("protocol", "tcp")
            svc = port.find("service")
            service = svc.get("name", NV) if svc is not None else NV
            version = ""
            if svc is not None:
                version = " ".join(x for x in (svc.get("product", ""), svc.get("version", ""), svc.get("extrainfo", "")) if x)
                if svc.get("ostype") and not h["os"]:
                    h["os"] = svc.get("ostype")
            h["ports"][(pnum, proto)] = {"service": service, "version": version}
            for sc in port.findall("script"):
                h["scripts"].append({"port": f"{pnum}/{proto}", "script": sc.get("id", ""), "output": (sc.get("output") or "").strip()})
        for sc in host.findall("hostscript/script"):
            h["scripts"].append({"port": "", "script": sc.get("id", ""), "output": (sc.get("output") or "").strip()})
    return hosts, meta


def ip_sort_key(ip_str):
    m = re.match(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$", (ip_str or "").strip())
    if m:
        return (0, tuple(int(x) for x in m.groups()), ip_str)
    return (1, (999, 999, 999, 999), ip_str or "")


NETWORK_VENDORS = ("cisco", "mikrotik", "ubiquiti", "fortinet", "tp-link", "netgear", "juniper",
                   "huawei", "zyxel", "d-link", "sophos", "palo alto", "checkpoint", "draytek")
WIFI_VENDORS = ("aruba", "ruckus", "unifi", "ubiquiti", "cambium", "aerohive", "meraki")


def infer_host_role(h):
    """
    Deduce the technical role of a host from its open ports, vendor, OS and IP.
    Returns (role_key, color_type). Port evidence always wins over IP heuristics.
    """
    ip = h.get("ip", "")
    ports = {k[0] for k in h.get("ports", {})}
    vendor = (h.get("vendor") or "").lower()
    os_name = (h.get("os") or "").lower()
    host = (h.get("hostname") or "").lower()
    net_vendor = any(w in vendor for w in NETWORK_VENDORS)
    edge_ports = {22, 23, 53, 67, 80, 161, 443, 8080, 8443}
    looks_gateway = ip.endswith((".1", ".254")) or bool(re.search(r"\b(router|gateway|gw|firewall|fw)\b", host))

    if ports & {88, 389, 636, 3268, 3269} or (53 in ports and 445 in ports):
        return ("dc", "dc")
    if ports & {1433, 1521, 3306, 5432, 6379, 9200, 27017}:
        return ("db", "db")
    if looks_gateway and ports <= edge_ports:
        return ("gateway", "gateway")
    if any(w in vendor for w in WIFI_VENDORS) and ports <= edge_ports:
        return ("wifi", "gateway")
    if net_vendor and ports <= edge_ports:
        return ("gateway", "gateway")
    if ports & {80, 443, 8000, 8080, 8443}:
        return ("web", "web")
    if ports & {21, 139, 445, 2049}:
        return ("files", "files")
    if ports & {22, 3389, 5900, 5985, 5986}:
        return ("server", "server")
    if net_vendor:
        return ("netdev", "gateway")
    if ports or "windows" in os_name or "linux" in os_name:
        return ("server_generic", "server")
    return ("host", "host")


def parse_ss(text):
    """Parse 'ss -tulpn' / 'netstat -tulpn' output: {(port, proto): {"bind", "process"}}."""
    result = {}
    for line in text.splitlines():
        if not re.search(r"LISTEN|UNCONN|^udp", line, flags=re.I):
            continue
        toks = line.split()
        if not toks or toks[0].lower() not in ("tcp", "tcp6", "udp", "udp6", "tcp4", "udp4"):
            continue
        proto = "udp" if toks[0].lower().startswith("udp") else "tcp"
        addresses = [x for x in toks[1:] if re.match(r"^\S*:(\d+|\*)$", x)]
        if not addresses:
            continue
        bind, _, port = addresses[0].rpartition(":")
        if not port.isdigit():
            continue
        proc = ""
        m = re.search(r'users:\(\("([^"]+)"', line) or re.search(r"\d+/(\S+)\s*$", line)
        if m:
            proc = m.group(1)
        result[(int(port), proto)] = {"bind": bind.strip("[]") or "*", "process": proc}
    return result


def is_ss_output(name, text):
    """True for ss/netstat dumps (by file-name token or by content), never by substring of the name."""
    if file_tokens(name) & {"ss", "netstat", "sockets", "listening"}:
        return True
    if "Local Address:Port" in text or re.search(r"^Netid\s+State\s+Recv-Q", text, re.M):
        return True
    return bool(re.search(r"^tcp6?\s+\d+\s+\d+\s+\S+:\d+\s+\S+\s+LISTEN", text, re.M))


def reachability(bind):
    if bind in ("127.0.0.1", "::1", "localhost"):
        return "Localhost only"
    return "Local network"


# =============================================================================
# Host configuration evidence (Linux) and THC-Hydra
# =============================================================================
def parse_hydra(text):
    """
    Parse a THC-Hydra log.
    Returns {"version", "start", "target", "service", "tries", "credentials": [{host, port, service, login, password}]}.
    """
    out = {"version": "", "start": "", "target": "", "service": "", "tries": "", "credentials": [], "valid_reported": None}
    m = re.search(r"Hydra\s+v([\d.]+)", text, re.I)
    out["version"] = m.group(1) if m else ""
    m = re.search(r"starting at\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}(?::\d{2})?)", text, re.I)
    out["start"] = m.group(1) if m else ""
    m = re.search(r"\[DATA\]\s+attacking\s+([^\s\r\n]+)", text, re.I) or re.search(r"attacking\s+([^\s\r\n]+)", text, re.I)
    if m:
        out["target"] = m.group(1)
        out["service"] = m.group(1).split("://")[0] if "://" in m.group(1) else ""
    m = re.search(r"(\d+)\s+login tries", text)
    out["tries"] = m.group(1) if m else ""
    for line in text.splitlines():
        mc = re.search(r"\[(\d+)\]\[([\w-]+)\]\s+host:\s*(\S+)\s+(?:misc:\s*\S+\s+)?login:\s*(\S*)\s+password:\s*(.*)$", line)
        if mc:
            port, svc, host, login, pwd = mc.groups()
            out["credentials"].append({"port": port, "service": svc, "host": host, "login": login, "password": pwd.strip()})
    m = re.search(r"(\d+)\s+valid passwords?\s+found", text)
    if m:
        out["valid_reported"] = int(m.group(1))
    return out


def is_hydra(name, text):
    return "hydra" in file_tokens(name) or "Hydra v" in text or "thc-hydra" in text.lower()


def detect_config_evidence(name, text):
    """
    Recognize Linux configuration dumps and return (kind, parsed_dict) or (None, None).
    Supported kinds: sshd, login_defs, firewall, ntp, updates, auditd, sudo, world_writable, shadow.
    """
    tokens = file_tokens(name)
    low = text.lower()
    if re.search(r"^\s*#?\s*PermitRootLogin\s+\S+", text, re.M | re.I) or "sshd" in tokens:
        vals = {}
        for key in ("PermitRootLogin", "PasswordAuthentication", "PermitEmptyPasswords", "Protocol", "X11Forwarding"):
            m = re.search(rf"^\s*{key}\s+(\S+)", text, re.M | re.I)
            if m:
                vals[key] = m.group(1)
        return "sshd", vals
    if "PASS_MAX_DAYS" in text:
        vals = {}
        for key in ("PASS_MAX_DAYS", "PASS_MIN_DAYS", "PASS_WARN_AGE", "PASS_MIN_LEN"):
            m = re.search(rf"^\s*{key}\s+(\d+)", text, re.M)
            if m:
                vals[key] = int(m.group(1))
        return "login_defs", vals
    if re.search(r"^Status:\s*(active|inactive)", text, re.M | re.I) or re.search(r"^Chain INPUT \(policy (\w+)", text, re.M) \
            or tokens & {"ufw", "iptables", "nftables", "firewall"}:
        m_ufw = re.search(r"^Status:\s*(active|inactive)", text, re.M | re.I)
        m_ipt = re.search(r"^Chain INPUT \(policy (\w+)", text, re.M)
        active = None
        detail = ""
        if m_ufw:
            active = m_ufw.group(1).lower() == "active"
            m_def = re.search(r"^Default:\s*(.+)$", text, re.M)
            detail = f"ufw {m_ufw.group(1).lower()}" + (f" ({m_def.group(1).strip()})" if m_def else "")
        elif m_ipt:
            rules = len(re.findall(r"^(ACCEPT|DROP|REJECT)\s", text, re.M))
            active = m_ipt.group(1).upper() in ("DROP", "REJECT") or rules > 0
            detail = f"iptables INPUT policy {m_ipt.group(1)} ({rules} rule(s))"
        return "firewall", {"active": active, "detail": detail}
    if "system clock synchronized" in low or "ntp service" in low:
        m = re.search(r"System clock synchronized:\s*(\w+)", text, re.I)
        return "ntp", {"synced": (m.group(1).lower() == "yes") if m else None}
    if "upgradable from" in low or (text.startswith("Listing...") and "apt" in tokens) or tokens & {"upgradable", "updates"}:
        count = len(re.findall(r"upgradable from", text))
        security = len(re.findall(r"-security", text))
        return "updates", {"pending": count, "security": security}
    if "auditd" in low and ("active:" in low or "loaded:" in low):
        return "auditd", {"running": "active (running)" in low}
    if re.search(r"^sudo:x:\d+:", text, re.M) or re.search(r"^wheel:x:\d+:", text, re.M):
        m = re.search(r"^(?:sudo|wheel):x:\d+:(.*)$", text, re.M)
        members = [u for u in (m.group(1).split(",") if m else []) if u.strip()]
        return "sudo", {"members": members}
    if tokens & {"writable", "world", "perms", "permissions", "escritura", "find"} and re.search(r"^/\S+", text, re.M):
        paths = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("/")]
        return "world_writable", {"paths": paths}
    if re.search(r"^[a-z_][\w-]*::\d*:", text, re.M) and "shadow" in tokens:
        empty = re.findall(r"^([a-z_][\w-]*)::", text, re.M)
        return "shadow", {"empty_password": empty}
    return None, None


def is_system_metadata(name, text):
    tokens = file_tokens(name)
    return bool(tokens & {"hostname", "uname", "issue", "release", "osrelease", "hostnamectl"}) \
        or (name or "").lower() in ("os-release", "os-release.txt")


# =============================================================================
# Web application audits: OWASP ZAP and Burp Suite
# =============================================================================
def strip_html(text):
    """Remove HTML tags from ZAP/Burp descriptions while keeping line breaks and bullets."""
    if not text:
        return ""
    s = str(text)
    s = re.sub(r"<\s*(?:br|/p|/div|/li|/tr|/h\d)\s*/?>", "\n", s, flags=re.I)
    s = re.sub(r"<\s*li[^>]*>", "• ", s, flags=re.I)
    s = re.sub(r"<[^>]+>", " ", s)
    s = html.unescape(s)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in s.splitlines()]
    return "\n".join(ln for ln in lines if ln).strip()


def map_web_risk(risk_str, risk_code=None):
    """Normalize ZAP/Burp risk levels (text or ZAP riskcode 0-3) to the canonical severity scale."""
    if risk_code is not None and str(risk_code).strip().isdigit():
        rc = int(str(risk_code).strip())
        return {4: "Critical", 3: "High", 2: "Medium", 1: "Low"}.get(min(rc, 4), "Info")
    r = (risk_str or "").lower()
    if "crit" in r or "crít" in r:
        return "Critical"
    if "high" in r or "alta" in r or "alto" in r:
        return "High"
    if "med" in r:
        return "Medium"
    if "low" in r or "baja" in r or "bajo" in r:
        return "Low"
    if "info" in r or "false" in r or "falso" in r:
        return "Info"
    return "Medium"


def map_web_confidence(conf_str):
    """Normalize ZAP/Burp confidence values to High / Medium / Low."""
    c = str(conf_str or "").strip().lower()
    if c in ("3", "4", "high", "certain", "alta", "confirmed", "confirmada", "user confirmed"):
        return "High"
    if c in ("2", "medium", "firm", "media", "firme"):
        return "Medium"
    if c in ("1", "low", "tentative", "baja", "tentativa"):
        return "Low"
    return "Medium"


def split_url(url_str, default_host="", default_port=None, default_ssl=False):
    """Return (host, port, is_ssl, base_url) from a URL or from ZAP/Burp site attributes."""
    u = (url_str or "").strip()
    if u.startswith(("http://", "https://")):
        try:
            parsed = urllib.parse.urlparse(u)
            ssl = parsed.scheme.lower() == "https"
            host = parsed.hostname or default_host
            port = parsed.port or default_port or (443 if ssl else 80)
            base = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else u
            return host, int(port), ssl, base
        except ValueError:
            pass
    ssl = bool(default_ssl)
    port = int(default_port) if str(default_port or "").isdigit() else (443 if ssl else 80)
    scheme = "https" if ssl else "http"
    host = default_host or u
    base = f"{scheme}://{host}:{port}" if host and port not in (80, 443) else (f"{scheme}://{host}" if host else "")
    return host, port, ssl, base


def is_own_report(name, text):
    """Skip reports generated by NetSpector itself."""
    n = (name or "").lower()
    if n in ("netspector.html", "report.html", "informe.html", "salida.html") or n.startswith(("report_", "informe_")):
        return True
    return '<header class="brand-bar">' in text or 'name="generator" content="NetSpector' in text or 'id="reportContent"' in text


NOISE_WEB_DOMAINS = (
    "zaproxy.org", "owasp.org", "mitre.org", "w3.org", "cve.org", "github.com", "checkmarx.com",
    "portswigger.net", "mozilla.org", "mozilla.com", "firefox.com", "googleapis.com", "gstatic.com",
    "digicert.com", "letsencrypt.org", "nmap.org", "vulners.com",
)


def is_zap_report(name, text):
    """Detect OWASP ZAP reports (.xml, .json, .html, .md, .txt)."""
    if is_own_report(name, text):
        return False
    n = (name or "").lower()
    if "zaproxy" in n or "owasp-zap" in n or "owasp_zap" in n or re.search(r"(?:^|[_\-\s])zap\d*(?:[_\-\s.]|$)", n):
        return True
    if "<OWASPZAPReport" in text or re.search(r'"@programName"\s*:\s*"ZAP"', text):
        return True
    if 'class="zap-logo"' in text or "ZAP Versión:" in text or "ZAP Version:" in text or 'class="alerts--site-li"' in text:
        return True
    if "ZAP Scanning Report" in text or "OWASP ZAP" in text or ("Checkmarx" in text and "ZAP" in text):
        return True
    return "<alertitem>" in text and "<riskcode>" in text


def is_burp_report(name, text):
    """Detect Burp Suite reports (.xml, .html, .txt, .md)."""
    if is_own_report(name, text):
        return False
    if "burp" in (name or "").lower():
        return True
    if "<issues" in text and "burpVersion" in text:
        return True
    if "<issue>" in text and "<issueBackground>" in text and "<remediationBackground>" in text:
        return True
    return "Burp Suite" in text and ("Issue background" in text or "Issue remediation" in text or "Vulnerability classifications" in text)


def _web_result(tool, file_name, version):
    return {"tool": tool, "file": file_name, "version": version, "date": "", "sites": [], "hosts": [], "alerts": []}


def _add_site(res, base, host, port, ssl, hostname=""):
    if base and base not in res["sites"]:
        res["sites"].append(base)
    if host:
        entry = {"host": host, "hostname": hostname, "port": port, "ssl": ssl, "url": base}
        if entry not in res["hosts"]:
            res["hosts"].append(entry)


def _alert(title, severity, confidence, cwe, description, solution, uris, evidence, source):
    return {"title": title, "severity": severity, "confidence": confidence, "cwe": cwe,
            "description": description, "solution": solution, "uris": uris, "evidence": evidence, "source": source}


def _cwe(raw):
    raw = str(raw or "").strip()
    return f"CWE-{raw}" if raw.isdigit() and int(raw) > 0 else NV


def _parse_zap_json(text, res):
    data = json.loads(text)
    res["version"] = str(data.get("@version") or data.get("version") or res["version"])
    res["date"] = str(data.get("@generated") or data.get("generated") or "")
    sites = data.get("site", [])
    if isinstance(sites, dict):
        sites = [sites]
    for st in sites:
        ssl = str(st.get("@ssl") or st.get("ssl") or "").lower() == "true"
        host, port, ssl, base = split_url(st.get("@name") or st.get("name") or "", st.get("@host") or st.get("host") or "",
                                          st.get("@port") or st.get("port") or "", ssl)
        _add_site(res, base, host, port, ssl)
        for al in st.get("alerts", []):
            instances = al.get("instances", [])
            if isinstance(instances, dict):
                instances = [instances]
            uris, evids = [], []
            for ins in instances:
                label_u = (ins.get("uri") or "").strip()
                if ins.get("method"):
                    label_u = f"{ins['method'].strip()} {label_u}"
                if ins.get("param"):
                    label_u += f" (param: {ins['param'].strip()})"
                if label_u and label_u not in uris:
                    uris.append(label_u)
                ev = (ins.get("evidence") or ins.get("attack") or "").strip()
                if ev and ev not in evids:
                    evids.append(ev)
            if not uris and base:
                uris.append(base)
            res["alerts"].append(_alert(
                (al.get("name") or al.get("alert") or "ZAP web alert").strip(),
                map_web_risk(al.get("riskdesc", ""), al.get("riskcode")), map_web_confidence(al.get("confidence")),
                _cwe(al.get("cweid")), strip_html(al.get("desc") or ""), strip_html(al.get("solution") or ""),
                uris, " | ".join(evids[:3]) if evids else (uris[0] if uris else base), "OWASP ZAP"))


def _parse_zap_xml(text, res):
    root = ET.fromstring(text.lstrip("\ufeff").strip())
    res["version"] = root.get("version", res["version"])
    res["date"] = root.get("generated", "")
    sites = root.findall(".//site") or [root]
    for site in sites:
        host, port, ssl, base = split_url(site.get("name", ""), site.get("host", ""), site.get("port", ""),
                                          site.get("ssl", "").lower() == "true")
        _add_site(res, base, host, port, ssl)
        for item in site.findall(".//alertitem"):
            g = lambda tag, node=item: strip_html((node.findtext(tag) or "").strip())
            uris, evids = [], []
            instances = item.findall(".//instance") or [item]
            for ins in instances:
                gi = lambda tag, node=ins: strip_html((node.findtext(tag) or "").strip())
                label_u = f"{gi('method')} {gi('uri')}".strip() if gi("method") else gi("uri")
                if gi("param"):
                    label_u += f" (param: {gi('param')})"
                if label_u and label_u not in uris:
                    uris.append(label_u)
                ev = gi("evidence") or gi("attack")
                if ev and ev not in evids:
                    evids.append(ev)
            if not uris and base:
                uris.append(base)
            res["alerts"].append(_alert(
                g("alert") or g("name") or "ZAP web alert", map_web_risk(g("riskdesc"), g("riskcode")),
                map_web_confidence(g("confidence")), _cwe(g("cweid")), g("desc"), g("solution"),
                uris, " | ".join(evids[:3]) if evids else (uris[0] if uris else base), "OWASP ZAP"))


def _parse_zap_html(text, res):
    """ZAP HTML reports (2.9 classic tables up to 2.17+ modern/traditional themes) and Markdown/text exports."""
    m = re.search(r"ZAP\s+(?:Versión|Version)\s*:\s*([\d.]+)", text, re.I)
    if m:
        res["version"] = m.group(1).strip()
    m = re.search(r"<span>\s*on\s+([^<]+)</span>", text, re.I)
    if m:
        res["date"] = m.group(1).strip()

    for m_site in re.finditer(r'<span\s+class="site">\s*(https?://[^<\s]+)\s*</span>', text, re.I):
        u = m_site.group(1).strip().rstrip(".,;:")
        if not any(d in u.lower() for d in NOISE_WEB_DOMAINS):
            host, port, ssl, base = split_url(u)
            _add_site(res, base, host, port, ssl)

    appendix_cwe = {}
    for m_app in re.finditer(r'<li\s+id="(alert-type-\d+)">(.*?)</li>\s*(?=<li\s+id="alert-type-|</ol>)', text, flags=re.S | re.I):
        m_c = re.search(r"CWE\s*ID\s*</th>\s*<td[^>]*>.*?(\d+)", m_app.group(2), flags=re.S | re.I)
        if m_c:
            appendix_cwe[f"#{m_app.group(1)}"] = f"CWE-{m_c.group(1)}"

    # Modern layout: <li id="alerts--risk-X-confidence-Y"> ... <li class="alerts--site-li"> ... <h5>
    if '<section class="alerts"' in text or 'id="alerts--risk-' in text:
        for m_rc in re.finditer(r'<li\s+id="alerts--risk-(\d+)-confidence-(\d+)">(.*?)(?=<li\s+id="alerts--risk-|</section>|$)',
                                text, flags=re.S | re.I):
            rcode, ccode, body = m_rc.groups()
            m_rl = re.search(r'<span\s+class="risk-level">([^<]+)</span>', body, re.I)
            m_cl = re.search(r'<span\s+class="confidence-level">([^<]+)</span>', body, re.I)
            sev = map_web_risk(m_rl.group(1) if m_rl else "", rcode)
            conf = map_web_confidence(m_cl.group(1) if m_cl else ccode)
            site_blocks = [b.group(1) for b in re.finditer(r'<li\s+class="alerts--site-li">(.*?)(?=<li\s+class="alerts--site-li">|$)',
                                                           body, flags=re.S | re.I)] or [body]
            for sb in site_blocks:
                m_st = re.search(r'<span\s+class="site">\s*([^<]+)\s*</span>', sb, re.I)
                site_url = m_st.group(1).strip() if m_st else (res["sites"][0] if res["sites"] else "")
                if site_url and any(d in site_url.lower() for d in NOISE_WEB_DOMAINS):
                    continue
                for m_h5 in re.finditer(r'<h5>\s*<a[^>]*href="([^"]*)"[^>]*>(.*?)</a>\s*(?:<span>[^<]*</span>)?\s*</h5>(.*?)(?=<h5>|$)',
                                        sb, flags=re.S | re.I):
                    aref, title_raw, block = m_h5.group(1).strip(), m_h5.group(2), m_h5.group(3)
                    title = strip_html(title_raw)
                    if not title:
                        continue
                    uris = []
                    for m_req in re.finditer(r'<span\s+class="request-method-n-url">(.*?)</span>', block, flags=re.S | re.I):
                        u = strip_html(m_req.group(1))
                        if u and u not in uris:
                            uris.append(u)

                    def row(label_re, blk=block):
                        mm = re.search(rf"<th[^>]*>\s*(?:{label_re})\s*</th>\s*<td[^>]*>(.*?)</td>", blk, flags=re.S | re.I)
                        return strip_html(mm.group(1)) if mm else ""

                    desc, sol = row("Alert description|Description|Descripción"), row("Solution|Solución")
                    prm, atk, evd = row("Parameter|Parámetro"), row("Attack|Ataque"), row("Evidence|Evidencia")
                    m_cwe = re.search(r"CWE-(\d+)", block, re.I)
                    parts = [p for p in (f"Parameter: {prm}" if prm else "", f"Attack: {atk}" if atk else "",
                                         f"Evidence: {evd}" if evd else "") if p]
                    res["alerts"].append(_alert(
                        title, sev, conf, f"CWE-{m_cwe.group(1)}" if m_cwe else appendix_cwe.get(aref, NV),
                        desc, sol, uris or ([site_url] if site_url else [NV]),
                        " | ".join(parts) if parts else (uris[0] if uris else (site_url or NV)), "OWASP ZAP"))
        if res["alerts"]:
            return

    # Summary table only (<table class="alert-type-counts-table">)
    if 'class="alert-type-counts-table"' in text:
        for m_row in re.finditer(r'<th\s+scope="row">\s*<a\s+href="(#alert-type-\d+)">(.*?)</a>\s*</th>\s*<td\s+class="risk-level">(.*?)</td>',
                                 text, flags=re.S | re.I):
            aref, title_raw, risk_raw = m_row.groups()
            res["alerts"].append(_alert(strip_html(title_raw), map_web_risk(strip_html(risk_raw)), "Medium",
                                        appendix_cwe.get(aref, NV), "", "", res["sites"][:1] or [NV],
                                        res["sites"][0] if res["sites"] else NV, "OWASP ZAP"))
        if res["alerts"]:
            return

    if not res["sites"]:
        for m_u in re.finditer(r"https?://[^\s\"'<>)\]]+", text):
            u = m_u.group(0).rstrip(".,;:")
            if not any(d in u.lower() for d in NOISE_WEB_DOMAINS):
                host, port, ssl, base = split_url(u)
                _add_site(res, base, host, port, ssl)

    # Classic ZAP 2.9/2.10 HTML tables
    risk_words = r"High|Medium|Low|Informational|Alto|Medio|Bajo|Informativo"
    for m_tbl in re.finditer(rf"<th[^>]*>\s*({risk_words})\s*(?:\([^)]*\))?\s*</th>\s*<th[^>]*>(.*?)</th>(.*?)(?=<table|<th[^>]*>\s*(?:{risk_words})|</body>|$)",
                             text, flags=re.S | re.I):
        risk_raw, title_raw, block = m_tbl.groups()
        title = strip_html(title_raw)
        if not title or title.lower() in ("alert", "alerta", "risk", "riesgo", "number of instances"):
            continue
        m_desc = re.search(r"(?:Description|Descripción)\s*</t[dh]>\s*<td[^>]*>(.*?)</td>", block, flags=re.S | re.I)
        m_sol = re.search(r"(?:Solution|Solución)\s*</t[dh]>\s*<td[^>]*>(.*?)</td>", block, flags=re.S | re.I)
        m_cwe = re.search(r"CWE Id\s*</t[dh]>\s*<td[^>]*>\s*(\d+)", block, flags=re.S | re.I)
        uris = []
        for m_url in re.finditer(r"(?:URL|URI)\s*</t[dh]>\s*<td[^>]*>(.*?)</td>", block, flags=re.S | re.I):
            u = strip_html(m_url.group(1))
            if u and u not in uris:
                uris.append(u)
        res["alerts"].append(_alert(title, map_web_risk(risk_raw), "Medium", f"CWE-{m_cwe.group(1)}" if m_cwe else NV,
                                    strip_html(m_desc.group(1)) if m_desc else "", strip_html(m_sol.group(1)) if m_sol else "",
                                    uris or res["sites"][:1] or [NV], uris[0] if uris else (res["sites"][0] if res["sites"] else NV),
                                    "OWASP ZAP"))

    # Markdown / plain text exports ("### [High] SQL Injection" or "Alert: ... / Risk: ...")
    if not res["alerts"]:
        sev_words = r"High|Medium|Low|Informational|Critical|Crítica|Alta|Media|Baja|Informativa"
        for m_md in re.finditer(
                rf"(?:^|\n)(?:#{{2,4}}\s*\[?({sev_words})\]?\s*[:\-]?\s*([^\r\n]+)|(?:Alert|Alerta)\s*:\s*([^\r\n]+)\s*\r?\n(?:Risk|Riesgo|Severity|Severidad)\s*:\s*([^\r\n]+))(.*?)(?=\n#{{2,4}}\s|\n(?:Alert|Alerta)\s*:|$)",
                text, flags=re.S | re.I):
            r1, t1, t2, r2, body = m_md.groups()
            m_u = re.search(r"(?:URL|URI)\s*:\s*([^\r\n]+)", body, re.I)
            m_d = re.search(r"(?:Description|Descripción)\s*:\s*([^\r\n]+)", body, re.I)
            m_s = re.search(r"(?:Solution|Solución|Remediation)\s*:\s*([^\r\n]+)", body, re.I)
            m_c = re.search(r"CWE(?:\s*Id)?\s*[:\-]?\s*(?:CWE-)?(\d+)", body, re.I)
            u = m_u.group(1).strip() if m_u else (res["sites"][0] if res["sites"] else NV)
            res["alerts"].append(_alert((t1 or t2 or "").strip(), map_web_risk(r1 or r2 or "Medium"), "Medium",
                                        f"CWE-{m_c.group(1)}" if m_c else NV,
                                        m_d.group(1).strip() if m_d else strip_html(body[:350]),
                                        m_s.group(1).strip() if m_s else "", [u], u, "OWASP ZAP"))


def parse_zap_report(text, file_name=""):
    """
    Parse an OWASP ZAP report in JSON, XML, HTML or Markdown/text format.
    Returns {"tool", "file", "version", "date", "sites", "hosts", "alerts"}.
    """
    res = _web_result("OWASP ZAP", file_name, "2.x")
    stripped = (text or "").lstrip("\ufeff").lstrip()
    if stripped.startswith("{"):
        try:
            _parse_zap_json(stripped, res)
            if res["alerts"] or res["sites"]:
                return res
        except (ValueError, AttributeError, TypeError):
            res = _web_result("OWASP ZAP", file_name, "2.x")
    if "<OWASPZAPReport" in text or ("<alertitem>" in text and stripped.startswith("<")):
        try:
            _parse_zap_xml(stripped, res)
            if res["alerts"] or res["sites"]:
                return res
        except ET.ParseError:
            res = _web_result("OWASP ZAP", file_name, "2.x")
    _parse_zap_html(text, res)
    return res


def _parse_burp_xml(text, res):
    root = ET.fromstring(text.lstrip("\ufeff").strip())
    res["version"] = root.get("burpVersion", res["version"])
    res["date"] = root.get("exportTime", "")
    for issue in root.findall("issue"):
        g = lambda tag, node=issue: (node.findtext(tag) or "").strip()
        host_el = issue.find("host")
        ip_attr = host_el.get("ip", "") if host_el is not None else ""
        host_url = (host_el.text or "").strip() if host_el is not None else ""
        path = g("path") or g("location")
        host, port, ssl, base = split_url(host_url, ip_attr or host_url)
        _add_site(res, base, ip_attr or host, port, ssl, hostname=host if host != ip_attr else "")
        full = f"{base}{path}" if base and path.startswith("/") else (f"{base}/{path}" if base and path else (base or path or NV))
        detail, bg = strip_html(g("issueDetail")), strip_html(g("issueBackground"))
        rem_d, rem_bg = strip_html(g("remediationDetail")), strip_html(g("remediationBackground"))
        m_cwe = re.search(r"CWE-(\d+)", g("vulnerabilityClassifications"), re.I)
        res["alerts"].append(_alert(
            strip_html(g("name")) or "Burp Suite web finding", map_web_risk(g("severity")), map_web_confidence(g("confidence")),
            f"CWE-{m_cwe.group(1)}" if m_cwe else NV, "\n".join(x for x in (detail, bg) if x),
            "\n".join(x for x in (rem_d, rem_bg) if x), [full], full, "Burp Suite"))


def parse_burp_report(text, file_name=""):
    """
    Parse a Burp Suite report (XML issues export, HTML or text).
    Returns {"tool", "file", "version", "date", "sites", "hosts", "alerts"}.
    """
    res = _web_result("Burp Suite", file_name, "Pro / Community")
    if "<issues" in text and "<issue>" in text:
        try:
            _parse_burp_xml(text, res)
            if res["alerts"] or res["sites"]:
                return res
        except ET.ParseError:
            res = _web_result("Burp Suite", file_name, "Pro / Community")

    for m_u in re.finditer(r"https?://[^\s\"'<>)\]]+", text):
        u = m_u.group(0).rstrip(".,;:")
        if not any(d in u.lower() for d in NOISE_WEB_DOMAINS):
            host, port, ssl, base = split_url(u)
            _add_site(res, base, host, port, ssl)

    for m_b in re.finditer(
            r"(?:<h[123][^>]*>(.*?)</h[123]>|(?:Issue|Name|Título|Vulnerabilidad)\s*:\s*([^\r\n]+)).*?Severity\s*:\s*</b>\s*(High|Medium|Low|Information|Informational)"
            r"|(?:Severity|Severidad)\s*:\s*(High|Medium|Low|Information|Informational|Alta|Media|Baja|Informativa)(.*?)(?=<h[123]|(?:Issue|Name|Título)\s*:|$)",
            text, flags=re.S | re.I):
        g = m_b.groups()
        body = g[4] or ""
        m_h = re.search(r"Host\s*:\s*(?:</?[a-z]+[^>]*>\s*)*(https?://[^\s<\"\r\n]+)", body, re.I)
        m_p = re.search(r"Path\s*:\s*(?:</?[a-z]+[^>]*>\s*)*([^\s<\"\r\n]+)", body, re.I)
        m_cwe = re.search(r"CWE-(\d+)", body, re.I)
        u = (m_h.group(1) if m_h else (res["sites"][0] if res["sites"] else "")) + (m_p.group(1) if m_p else "")
        res["alerts"].append(_alert(strip_html(g[0] or g[1] or "Burp Suite finding"), map_web_risk(g[2] or g[3] or "Medium"),
                                    "Medium", f"CWE-{m_cwe.group(1)}" if m_cwe else NV, strip_html(body[:450]), "",
                                    [u or NV], u or NV, "Burp Suite"))
    return res


WEB_CONTROL_KEYWORDS = {
    "version": ("server leaks", "version information", "x-powered-by", "banner", "information disclosure",
                "divulgación de versión", "filtra información de versión", "divulga información", 'campo "server"'),
    "tls": ("strict-transport-security", "hsts", "ssl", "tls", "cleartext", "https"),
    "headers": ("content security policy", "csp", "clickjacking", "x-frame-options", "x-content-type-options",
                "permissions-policy", "referrer-policy", "header not set", "header missing", "cabecera", "encabezado x-"),
    "cookies": ("cookie", "httponly", "samesite", "csrf", "cross-site request forgery"),
    "injection": ("sql", "xss", "cross-site scripting", "injection", "inyección", "traversal", "lfi", "rfi", "command",
                  "cors", "cross-domain", "open redirect", "redirección", "directory browsing", "exploración de directorios",
                  "error de aplicación", "application error"),
}


def consolidate_web_audit(web_scans, due_date):
    """
    Merge every ZAP / Burp report:
      * groups identical alerts affecting several URLs/parameters,
      * builds finding cards (section 6) and remediation rows (section 8) sorted by severity,
      * evaluates the web security controls of section 5.
    """
    empty = {"active": False, "sites": [], "hosts": [], "tools": [], "findings": [], "controls": None, "summary": ""}
    if not web_scans:
        return empty

    sites, hosts, tools, grouped = [], [], [], {}
    for ws in web_scans:
        if ws["tool"] not in tools:
            tools.append(ws["tool"])
        for s in ws["sites"]:
            if s and s not in sites:
                sites.append(s)
        for h in ws["hosts"]:
            if h not in hosts:
                hosts.append(h)
        for al in ws["alerts"]:
            key = (norm(al["title"] or "alert"), al["severity"])
            item = grouped.setdefault(key, {"title": al["title"] or "Web alert", "severity": al["severity"],
                                            "confidence": al["confidence"], "cwe": al["cwe"] or NV,
                                            "description": al["description"], "solution": al["solution"],
                                            "uris": [], "evidence": [], "sources": []})
            if item["cwe"] == NV and al["cwe"] not in ("", NV):
                item["cwe"] = al["cwe"]
            item["description"] = item["description"] or al["description"]
            item["solution"] = item["solution"] or al["solution"]
            for u in al["uris"]:
                if u and u not in item["uris"]:
                    item["uris"].append(u)
            if al["evidence"] and al["evidence"] not in item["evidence"]:
                item["evidence"].append(al["evidence"])
            if al["source"] not in item["sources"]:
                item["sources"].append(al["source"])

    items = sorted(grouped.values(), key=lambda x: (SEVERITY_ORDER.get(x["severity"], 5), x["title"].lower()))
    findings = []
    for it in items:
        uris = it["uris"]
        sample = ", ".join(uris[:3]) + (rt("web.more_paths", n=len(uris) - 3) if len(uris) > 3 else "")
        component = sample or (", ".join(sites[:2]) if sites else rt("web.app_audited"))
        sev = it["severity"]
        desc = it["description"] or rt("web.desc_default", tool=" + ".join(it["sources"]))
        rec = it["solution"] or rt("web.rec_default")
        if len(desc) > 750:
            desc = desc[:747] + "..."
        if len(rec) > 600:
            rec = rec[:597] + "..."
        findings.append({
            "title": it["title"], "cve": it["cwe"], "cvss": "", "component": component, "description": desc,
            "detection": rt("web.detection", tools=" + ".join(it["sources"]), conf=label(it["confidence"], "confidence")),
            "evidence": " | ".join(it["evidence"][:3]) if it["evidence"] else component,
            "severity": sev,
            "likelihood_impact": rt("web.likelihood", sev=label(sev, "severity"), conf=label(it["confidence"], "confidence"), n=len(uris)),
            "exploit": rt("web.exploit_direct") if sev in ("Critical", "High", "Medium") else rt("common.na_info"),
            "status": "Open", "recommendation": rec,
            "action": rec.splitlines()[0] if rec else rt("web.action_default", title=it["title"]),
            "mitigation": rt("web.mitigation"), "owner": rt("owner.web"), "due_date": due_date,
            "effort": SEVERITY_EFFORT.get(sev, "Low"), "plan_status": "Pending", "priority": SEVERITY_PRIORITY.get(sev, "3"),
            "source": "web",
        })

    def matches(kind):
        return [it["title"] for it in items if any(k in it["title"].lower() for k in WEB_CONTROL_KEYWORDS[kind])]

    tools_str = " / ".join(tools)
    leaks, tls_alerts, hdr, cookies, inj = (matches(k) for k in ("version", "tls", "headers", "cookies", "injection"))
    plain_http = any(s.startswith("http://") for s in sites)
    uses_https = any(s.startswith("https://") for s in sites)
    if plain_http and not uses_https:
        tls_status, tls_val = "Fail", rt("webctl.tls_plain", sites=", ".join(sites[:2]))
    elif tls_alerts:
        tls_status, tls_val = "Fail", rt("webctl.tls_issues", list=", ".join(tls_alerts[:2]))
    else:
        tls_status, tls_val = "Pass", rt("webctl.tls_ok")

    controls = {
        "title": rt("webctl.title", tools=tools_str),
        "rows": [
            [rt("webctl.version"), rt("webctl.how_passive", tools=tools_str),
             rt("webctl.version_bad", list=", ".join(leaks[:2])) if leaks else rt("webctl.version_ok"), "Fail" if leaks else "Pass"],
            [rt("webctl.tls"), rt("webctl.how_transport", tools=tools_str), tls_val, tls_status],
            [rt("webctl.headers"), rt("webctl.how_headers", tools=tools_str),
             rt("webctl.headers_bad", list=", ".join(hdr[:3])) if hdr else rt("webctl.headers_ok"), "Fail" if hdr else "Pass"],
            [rt("webctl.cookies"), rt("webctl.how_session", tools=tools_str),
             rt("webctl.cookies_bad", list=", ".join(cookies[:3])) if cookies else rt("webctl.cookies_ok"), "Fail" if cookies else "Pass"],
            [rt("webctl.injection"), rt("webctl.how_active", tools=tools_str),
             rt("webctl.injection_bad", list=", ".join(inj[:3])) if inj else rt("webctl.injection_ok"), "Fail" if inj else "Pass"],
        ],
    }

    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    parts = [f"{v} {label(k, 'severity').lower()}" for k, v in counts.items() if v]
    summary = rt("web.summary", tools=tools_str, sites=", ".join(sites[:3]) if sites else rt("web.target_default"),
                 n=len(findings), breakdown=", ".join(parts) if parts else "0")
    return {"active": True, "sites": sites, "hosts": hosts, "tools": tools, "findings": findings,
            "controls": controls, "summary": summary}


# =============================================================================
# Infrastructure consolidation and topology map
# =============================================================================
def consolidate_infrastructure(netdiscovers, nmap_hosts, sockets, extra):
    """
    Merge every host found by Netdiscover and by any number of Nmap scans (subnet-wide and per-host).
    Collapses Proxy ARP anomalies (one MAC answering for many IPs) so the map is not inflated with
    hundreds of ghost hosts. Returns (devices, inventory_rows, network_summary).
    """
    merged, ranges = {}, []

    def entry(key, ip):
        return merged.setdefault(key, {"ip": ip or key, "hostname": "", "mac": "", "vendor": "", "os": "", "ports": {}, "sources": set()})

    for nd in netdiscovers:
        if nd.get("range") and nd["range"] not in ranges:
            ranges.append(nd["range"])
        for ip, info in nd.get("hosts", {}).items():
            h = entry(ip, ip)
            h["mac"] = h["mac"] or info.get("mac", "")
            h["vendor"] = h["vendor"] or info.get("vendor", "")
            h["sources"].add("Netdiscover")

    for key, info in nmap_hosts.items():
        h = entry(key, info.get("ip"))
        for field in ("hostname", "mac", "vendor", "os"):
            if info.get(field) and not h[field]:
                h[field] = info[field]
        h["ports"].update(info.get("ports", {}))
        h["sources"].add("Nmap")

    ordered = sorted(merged, key=ip_sort_key)
    total_ips = len(ordered)

    mac_groups = {}
    for ip in ordered:
        mac = (merged[ip].get("mac") or "").strip().upper()
        if mac:
            mac_groups.setdefault(mac, []).append(ip)
    proxy_macs = {m: ips for m, ips in mac_groups.items() if len(ips) >= 4}
    collapsed, hidden = {}, set()
    for mac, ips in proxy_macs.items():
        primary = [ip for ip in ips if merged[ip].get("ports")]
        if not primary:
            preferred = [ip for ip in ips if ip.endswith((".254", ".1"))]
            primary = [preferred[-1]] if preferred else [ips[-1]]
        secondary = [ip for ip in ips if ip not in primary]
        if len(secondary) >= 3:
            hidden.update(secondary)
            collapsed[mac] = {"primary": primary, "secondary": secondary, "total": len(ips),
                              "vendor": merged[primary[0]].get("vendor") or rt("infra.network_device")}

    devices, inventory = [], []
    for ip in ordered:
        if ip in hidden:
            continue
        h = merged[ip]
        role, role_type = infer_host_role(h)
        ports = h["ports"]
        port_keys = sorted(ports, key=lambda x: x[0])
        port_list = [f"{p}/{pr}" for p, pr in port_keys]
        mac = (h.get("mac") or "").strip().upper()

        notes = []
        if mac in proxy_macs:
            notes.append(rt("infra.note_shared_mac", n=len(proxy_macs[mac]), vendor=h.get("vendor") or rt("infra.gateway_word")))
        if any("?" in (ports[k].get("service") or "") for k in port_keys):
            notes.append(rt("infra.note_unconfirmed"))
        if "estimated" in (h.get("os") or "").lower():
            notes.append(rt("infra.note_os_estimated"))

        devices.append({
            "ip": h["ip"], "hostname": h["hostname"] or NV, "mac": h["mac"] or NV, "vendor": h["vendor"] or NV,
            "os": h["os"] or NV, "role": role, "role_type": role_type, "ports": ports, "port_list": port_list,
            "port_summary": ", ".join(port_list) if port_list else rt("infra.no_open_ports"), "port_count": len(port_list),
            "sources": " + ".join(sorted(h["sources"])), "notes": " ".join(notes) if notes else rt("infra.verified"),
            "is_proxy_range": False,
        })

        if mac in collapsed and ip == collapsed[mac]["primary"][-1]:
            info = collapsed[mac]
            sec = info["secondary"]
            bcast = any(x.endswith((".0", ".255")) for x in sec)
            devices.append({
                "ip": f"{sec[0]} - {sec[-1]} ({len(sec)} IPs)", "hostname": rt("infra.arp_alias", n=len(sec)), "mac": mac,
                "vendor": info["vendor"] or NV, "os": rt("infra.proxy_os"), "role": "proxy", "role_type": "files",
                "ports": {}, "port_list": [], "port_summary": rt("infra.proxy_ports", n=len(sec)), "port_count": 0,
                "sources": "Netdiscover + Nmap",
                "notes": rt("infra.proxy_note", mac=mac, total=info["total"], bcast=rt("infra.incl_bcast") if bcast else ""),
                "is_proxy_range": True,
            })

        host_label = f"{h['ip']} ({h['hostname']})" if h.get("hostname") and h["hostname"] != h["ip"] else h["ip"]
        for k in port_keys:
            n_info = ports[k]
            s_info = sockets.get(k, {}) if len(merged) == 1 else {}
            key = f"{k[0]}/{k[1]}"
            e_info = extra.get(f"{h['ip']}:{key}") or extra.get(key, {})
            service = n_info.get("service", NV)
            software = n_info.get("version") or NV
            if "?" in service:
                default_note = rt("inv.svc_unconfirmed", port=key, ip=h["ip"], svc=service)
            elif software != NV:
                default_note = rt("inv.svc_version", svc=service, sw=software, ip=h["ip"])
            else:
                default_note = rt("inv.svc_on", svc=service, ip=h["ip"])
            inventory.append({
                "host_label": host_label, "port": key, "service": service, "software": software,
                "process": s_info.get("process") or NV,
                "reachable": reachability(s_info["bind"]) if s_info else "Local network",
                "required": e_info.get("required", NV), "notes": e_info.get("notes") or default_note,
            })

    subnets = []
    for ip in ordered:
        m = re.match(r"^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$", ip)
        if m and f"{m.group(1)}.0/24" not in subnets:
            subnets.append(f"{m.group(1)}.0/24")
    main_range = ", ".join(ranges) if ranges else (", ".join(subnets) if subnets else rt("infra.local_segment"))

    observations = []
    for mac, info in collapsed.items():
        sec = info["secondary"]
        bcast = any(x.endswith((".0", ".255")) for x in sec)
        observations.append(rt("infra.obs_proxy", n=len(observations) + 1, mac=mac, vendor=info["vendor"], total=info["total"],
                               first=sec[0], last=sec[-1], bcast=rt("infra.obs_bcast") if bcast else "",
                               primary=", ".join(info["primary"])))
    for ip in ordered:
        if ip in hidden:
            continue
        h = merged[ip]
        unknown = [f"{p}/{pr} ({i.get('service')})" for (p, pr), i in h.get("ports", {}).items() if "?" in (i.get("service") or "")]
        os_name = h.get("os") or ""
        if unknown or "estimated" in os_name.lower():
            details = []
            if "estimated" in os_name.lower():
                details.append(rt("infra.amb_os", os=os_name))
            if unknown:
                details.append(rt("infra.amb_ports", list=", ".join(unknown)))
            observations.append(rt("infra.obs_ambiguous", n=len(observations) + 1, ip=ip, vendor=h.get("vendor") or "Host",
                                   details=rt("common.and").join(details)))
    if not observations and devices:
        observations.append(rt("infra.obs_summary", n=len(devices), range=main_range, ports=len(inventory)))

    summary = {
        "range": main_range, "subnets": subnets, "total_ips": total_ips,
        "unique_macs": len(mac_groups) if mac_groups else len(devices), "proxy_ips": len(hidden),
        "proxy_active": bool(proxy_macs), "hosts_with_ports": sum(1 for d in devices if d["port_count"] > 0),
        "total_ports": len(inventory), "auto_notes": "\n\n".join(observations),
    }
    return devices, inventory, summary


def build_topology_svg(devices, summary):
    """Build the HTML + inline SVG network topology map (print and dark-mode friendly, no emojis)."""
    if not devices:
        return f"<p style='color:var(--text-muted);'>{esc_raw(rt('topo.empty'))}</p>"

    range_txt = esc_raw(summary.get("range", ""))
    phys = summary.get("unique_macs", len(devices))
    proxy = summary.get("proxy_active", False)
    with_srv = summary.get("hosts_with_ports", 0)
    total_ports = summary.get("total_ports", 0)
    devices_kpi = rt("topo.phys_proxy", phys=phys, ips=summary.get("total_ips", len(devices))) if proxy else str(phys)

    cols = min(4, max(1, len(devices)))
    rows = [devices[i:i + cols] for i in range(0, len(devices), cols)]
    svg_w, card_w, card_h, gap_x, row_gap, top_bus = 920, 204, 128, 18, 168, 92
    svg_h = top_bus + len(rows) * row_gap + 20
    cx_root = svg_w // 2
    colors = {"gateway": "#0284c7", "dc": "#7c3aed", "db": "#0d9488", "web": "#2563eb",
              "files": "#d97706", "server": "#1b3a5f", "host": "#475569"}

    def short(s, n):
        s = str(s)
        return s if len(s) <= n else s[:n - 2] + ".."

    els = []
    last_bus = top_bus + (len(rows) - 1) * row_gap
    els.append(f'<line x1="{cx_root}" y1="58" x2="{cx_root}" y2="{last_bus}" class="svg-line" stroke-width="2.5" stroke-dasharray="5,3"/>')
    root_w = 390
    els.append(f"""
    <g>
      <rect x="{cx_root - root_w // 2}" y="12" width="{root_w}" height="46" rx="7" fill="#1b3a5f" stroke="#2563eb" stroke-width="1.8"/>
      <text x="{cx_root}" y="31" text-anchor="middle" fill="#ffffff" font-size="11.5" font-weight="700" font-family="Segoe UI, Arial, sans-serif">{esc_raw(rt('topo.segment'))}: {esc_raw(short(summary.get('range', ''), 34))}</text>
      <text x="{cx_root}" y="47" text-anchor="middle" fill="#93c5fd" font-size="10" font-family="Consolas, monospace">{esc_raw(rt('topo.kpi_line', devices=devices_kpi, srv=with_srv, ports=total_ports))}</text>
    </g>""")

    for r_idx, row in enumerate(rows):
        n = len(row)
        start_x = (svg_w - (n * card_w + (n - 1) * gap_x)) / 2.0
        bus_y = top_bus + r_idx * row_gap
        card_y = bus_y + 20
        first_cx = start_x + card_w / 2.0
        last_cx = start_x + (n - 1) * (card_w + gap_x) + card_w / 2.0
        els.append(f'<line x1="{min(first_cx, cx_root):.1f}" y1="{bus_y}" x2="{max(last_cx, cx_root):.1f}" y2="{bus_y}" class="svg-line" stroke-width="2"/>')
        els.append(f'<circle cx="{cx_root}" cy="{bus_y}" r="4" fill="#2563eb"/>')
        for c_idx, d in enumerate(row):
            x = start_x + c_idx * (card_w + gap_x)
            cx = x + card_w / 2.0
            color = colors.get(d.get("role_type", "host"), "#475569")
            els.append(f'<line x1="{cx:.1f}" y1="{bus_y}" x2="{cx:.1f}" y2="{card_y}" class="svg-line" stroke-width="1.8"/>')
            els.append(f'<circle cx="{cx:.1f}" cy="{bus_y}" r="3.2" fill="{color}"/>')
            sub = d["hostname"] if d["hostname"] not in (NV, d["ip"]) else (d["vendor"] if d["vendor"] != NV else rt("topo.host_detected"))
            mac = d["mac"] if d["mac"] != NV else rt("topo.no_mac")
            os_name = d["os"] if d["os"] != NV else rt("topo.no_os")
            if d["port_list"]:
                preview = ", ".join(d["port_list"][:4]) + (f" (+{len(d['port_list']) - 4})" if len(d["port_list"]) > 4 else "")
                pts, fill, bg = rt("topo.ports_n", n=len(d["port_list"]), list=preview), "#15803d", "#dcfce7"
            elif d.get("is_proxy_range"):
                pts, fill, bg = rt("topo.proxy_card"), "#b45309", "#fef3c7"
            else:
                pts, fill, bg = rt("topo.arp_only"), "#475569", "#f1f5f9"
            els.append(f"""
            <g>
              <rect x="{x:.1f}" y="{card_y}" width="{card_w}" height="{card_h}" rx="6" class="svg-card" stroke="{color}" stroke-width="1.6"/>
              <rect x="{x:.1f}" y="{card_y}" width="{card_w}" height="22" rx="5" fill="{color}"/>
              <text x="{cx:.1f}" y="{card_y + 14.5}" text-anchor="middle" fill="#ffffff" font-size="9.5" font-weight="700" font-family="Segoe UI, Arial, sans-serif">{esc_raw(short(rt('role.' + d['role']), 28).upper())}</text>
              <text x="{cx:.1f}" y="{card_y + 39}" text-anchor="middle" class="svg-text-main" font-size="11.5" font-weight="700" font-family="Consolas, monospace">{esc_raw(short(d['ip'], 26))}</text>
              <text x="{cx:.1f}" y="{card_y + 55}" text-anchor="middle" class="svg-text-muted" font-size="10" font-family="Segoe UI, Arial, sans-serif">{esc_raw(short(sub, 27))}</text>
              <text x="{cx:.1f}" y="{card_y + 71}" text-anchor="middle" class="svg-text-muted" font-size="9.5" font-family="Consolas, monospace">{esc_raw(short(mac, 24))}</text>
              <text x="{cx:.1f}" y="{card_y + 86}" text-anchor="middle" class="svg-text-muted" font-size="9.5" font-family="Segoe UI, Arial, sans-serif">{esc_raw(short(os_name, 27))}</text>
              <rect x="{x + 10:.1f}" y="{card_y + 96}" width="{card_w - 20}" height="22" rx="4" fill="{bg}"/>
              <text x="{cx:.1f}" y="{card_y + 110.5}" text-anchor="middle" fill="{fill}" font-size="9.5" font-weight="700" font-family="Consolas, monospace">{esc_raw(short(pts, 29))}</text>
            </g>""")

    kpi = lambda lab, val: f'<div class="topo-kpi"><span class="topo-kpi-label">{esc_raw(lab)}</span><span class="topo-kpi-val">{esc_raw(val)}</span></div>'
    return f"""
    <div class="topo-box">
      <div class="topo-kpis">
        {kpi(rt('topo.kpi.subnet'), summary.get('range', ''))}
        {kpi(rt('topo.kpi.devices_phys') if proxy else rt('topo.kpi.devices'), devices_kpi)}
        {kpi(rt('topo.kpi.with_services'), with_srv)}
        {kpi(rt('topo.kpi.total_ports'), total_ports)}
      </div>
      <div class="topo-svg-container">
        <svg viewBox="0 0 {svg_w} {svg_h}" width="100%" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="{esc_raw(rt('topo.aria'))}">
          <rect x="0" y="0" width="{svg_w}" height="{svg_h}" rx="8" class="svg-bg"/>
          {''.join(els)}
        </svg>
      </div>
    </div>"""


def build_host_inventory(ports, sockets, extra):
    """Single-host service inventory: merges Nmap ports with ss/netstat sockets."""
    rows = []
    for k in sorted(set(ports) | set(sockets), key=lambda x: x[0]):
        n, s = ports.get(k, {}), sockets.get(k, {})
        e = extra.get(f"{k[0]}/{k[1]}", {})
        service = n.get("service", NV)
        rows.append({
            "host_label": "", "port": f"{k[0]}/{k[1]}", "service": service, "software": n.get("version") or NV,
            "process": s.get("process") or NV, "reachable": reachability(s["bind"]) if s else "Local network",
            "required": e.get("required", NV),
            "notes": e.get("notes") or (rt("inv.detected", svc=service) if service != NV else ""),
        })
    return rows


# =============================================================================
# Findings from NSE scripts and THC-Hydra
# =============================================================================
def _finding(title, severity, component, description, detection, evidence, recommendation, due_date,
             cve=NV, cvss="", exploit=NV, mitigation="", owner="", source="network"):
    return {
        "title": title, "cve": cve, "cvss": cvss, "component": component, "description": description,
        "detection": detection, "evidence": evidence, "severity": severity,
        "likelihood_impact": rt("common.likelihood", sev=label(severity, "severity")),
        "exploit": exploit, "status": "Open", "recommendation": recommendation,
        "action": recommendation.split(". ")[0].rstrip(".") + "." if recommendation else "",
        "mitigation": mitigation or rt("common.mitigation_default"), "owner": owner or rt("owner.sysadmin"),
        "due_date": due_date, "effort": SEVERITY_EFFORT.get(severity, "Low"), "plan_status": "Pending",
        "priority": SEVERITY_PRIORITY.get(severity, "3"), "source": source,
    }


def build_nse_findings(nmap_hosts, due_date):
    """Turn relevant Nmap NSE script results (vulners, vuln scripts, http-*, ssl-*, ftp-anon, smb) into findings."""
    findings = []
    for key in sorted(nmap_hosts, key=ip_sort_key):
        h = nmap_hosts[key]
        for sc in h.get("scripts", []):
            name, out, port = sc["script"], sc["output"] or "", sc["port"]
            if not out or out.startswith("ERROR"):
                continue
            svc = h["ports"].get((int(port.split("/")[0]), port.split("/")[1]), {}) if port else {}
            comp = f"{h['ip']}:{port}" if port else h["ip"]
            snippet = out if len(out) <= 600 else out[:597] + "..."
            det = rt("nse.detection", script=name)

            if name in ("vulners", "vulscan"):
                cves = re.findall(r"(CVE-\d{4}-\d{4,})\s+(\d+(?:\.\d)?)", out)
                if not cves:
                    continue
                scores = sorted({(c, float(s)) for c, s in cves}, key=lambda x: -x[1])
                top = scores[0][1]
                product = " ".join(x for x in (svc.get("service", ""), svc.get("version", "")) if x) or comp
                findings.append(_finding(
                    rt("nse.vulners.title", product=product), severity_from_cvss(top), comp,
                    rt("nse.vulners.desc", n=len(scores), top=top), det,
                    ", ".join(f"{c} ({s})" for c, s in scores[:8]), rt("nse.vulners.rec"), due_date,
                    cve=", ".join(c for c, _ in scores[:5]), cvss=f"{top:.1f}",
                    exploit=rt("nse.exploit_public") if "*EXPLOIT*" in out else NV))
            elif re.search(r"State:\s*(?:LIKELY\s+)?VULNERABLE", out):
                m_title = re.search(r"VULNERABLE:\s*\n\s*(.+)", out)
                ids = re.findall(r"CVE[:-](\d{4}-\d{4,})", out)
                m_risk = re.search(r"Risk factor:\s*(\w+)", out, re.I)
                findings.append(_finding(
                    (m_title.group(1).strip() if m_title else name), severity_norm(m_risk.group(1)) if m_risk else "High",
                    comp, rt("nse.vuln.desc", script=name), det, snippet, rt("nse.vuln.rec"), due_date,
                    cve=", ".join(f"CVE-{i}" for i in dict.fromkeys(ids)) or NV))
            elif name == "http-cookie-flags" and "flag not set" in out:
                findings.append(_finding(rt("nse.cookie.title"), "Low", comp, rt("nse.cookie.desc"), det, snippet,
                                         rt("nse.cookie.rec"), due_date, cve="CWE-1004 / CWE-614", owner=rt("owner.web")))
            elif name == "http-csrf" and "Found the following possible CSRF" in out:
                n = len(re.findall(r"Path:\s*\S+", out))
                findings.append(_finding(rt("nse.csrf.title"), "Medium", comp, rt("nse.csrf.desc", n=n), det, snippet,
                                         rt("nse.csrf.rec"), due_date, cve="CWE-352", owner=rt("owner.web")))
            elif name == "http-enum" and re.search(r"directory listing|w/ listing", out, re.I):
                n = len(re.findall(r"listing", out, re.I))
                findings.append(_finding(rt("nse.listing.title"), "Low", comp, rt("nse.listing.desc", n=n), det, snippet,
                                         rt("nse.listing.rec"), due_date, cve="CWE-548", owner=rt("owner.web")))
            elif name == "http-internal-ip-disclosure" and "Leaked" in out:
                findings.append(_finding(rt("nse.iplead.title"), "Low", comp, rt("nse.iplead.desc"), det, snippet,
                                         rt("nse.iplead.rec"), due_date, cve="CWE-200", owner=rt("owner.web")))
            elif name == "ftp-anon" and "Anonymous FTP login allowed" in out:
                findings.append(_finding(rt("nse.ftpanon.title"), "High", comp, rt("nse.ftpanon.desc"), det, snippet,
                                         rt("nse.ftpanon.rec"), due_date, cve="CWE-284"))
            elif name == "ssl-enum-ciphers":
                weak = re.search(r"least strength:\s*([C-F])", out)
                old = [p for p in ("SSLv3", "TLSv1.0", "TLSv1.1") if re.search(rf"^\s*{re.escape(p)}:", out, re.M)]
                if weak or old:
                    findings.append(_finding(rt("nse.tls.title"), "Medium", comp,
                                             rt("nse.tls.desc", protos=", ".join(old) or "-", grade=weak.group(1) if weak else "-"),
                                             det, snippet, rt("nse.tls.rec"), due_date, cve="CWE-326"))
            elif name in ("smb-security-mode", "smb2-security-mode") and re.search(r"not required|disabled", out, re.I):
                findings.append(_finding(rt("nse.smb.title"), "Medium", comp, rt("nse.smb.desc"), det, snippet,
                                         rt("nse.smb.rec"), due_date, cve="CWE-300"))
            elif name == "http-methods" and "Potentially risky methods" in out:
                m = re.search(r"Potentially risky methods:\s*(.+)", out)
                findings.append(_finding(rt("nse.methods.title"), "Low", comp, rt("nse.methods.desc", methods=m.group(1).strip() if m else ""),
                                         det, snippet, rt("nse.methods.rec"), due_date, cve="CWE-650", owner=rt("owner.web")))
    return findings


def build_hydra_findings(hydra_runs, due_date, show_secrets=False):
    """One Critical finding per target where THC-Hydra found valid credentials."""
    findings = []
    for run in hydra_runs:
        if not run["credentials"]:
            continue
        creds = run["credentials"]
        shown = ", ".join(f"{c['login']}:{c['password'] if show_secrets else mask_secret(c['password'])}" for c in creds[:10])
        targets = sorted({f"{c['host']}:{c['port']} ({c['service']})" for c in creds})
        findings.append(_finding(
            rt("hydra.title"), "Critical", ", ".join(targets), rt("hydra.desc", n=len(creds)),
            rt("hydra.detection", target=run["target"] or ", ".join(targets), tries=run["tries"] or "?"),
            rt("hydra.evidence", file=run["file"], creds=shown), rt("hydra.rec"), due_date,
            cve="CWE-521 / CWE-1391", exploit=rt("hydra.exploit"), mitigation=rt("hydra.mitigation")))
    return findings


# =============================================================================
# Section 5 controls
# =============================================================================
def build_host_controls(ev, show_secrets=False):
    """
    Single-host configuration review. Every control starts as 'Not verified' and is only
    marked Pass/Fail when the evidence folder contains the matching command output.
    """
    cfg = ev["config"]
    rows_accounts, rows_network, rows_fs, rows_updates, rows_logging = [], [], [], [], []

    sshd = cfg.get("sshd")
    if sshd is not None and "PermitRootLogin" in sshd:
        v = sshd["PermitRootLogin"]
        rows_accounts.append([rt("ctl.root_ssh"), "grep PermitRootLogin /etc/ssh/sshd_config", f"PermitRootLogin {v}",
                              "Pass" if v.lower() in ("no", "prohibit-password", "without-password", "forced-commands-only") else "Fail"])
    else:
        rows_accounts.append([rt("ctl.root_ssh"), "grep PermitRootLogin /etc/ssh/sshd_config", NV, NV])
    if sshd is not None and "PasswordAuthentication" in sshd:
        v = sshd["PasswordAuthentication"]
        rows_accounts.append([rt("ctl.ssh_pwd"), "grep PasswordAuthentication /etc/ssh/sshd_config", f"PasswordAuthentication {v}",
                              "Pass" if v.lower() == "no" else "Partial"])

    ld = cfg.get("login_defs")
    if ld:
        mx, mn, wa = ld.get("PASS_MAX_DAYS"), ld.get("PASS_MIN_DAYS"), ld.get("PASS_WARN_AGE")
        ok = mx is not None and mx <= 90 and (mn or 0) >= 1 and (wa or 0) >= 7
        rows_accounts.append([rt("ctl.pwd_policy"), "/etc/login.defs",
                              f"PASS_MAX_DAYS: {mx} / PASS_MIN_DAYS: {mn} / PASS_WARN_AGE: {wa}", "Pass" if ok else "Fail"])
    else:
        rows_accounts.append([rt("ctl.pwd_policy"), "/etc/login.defs, /etc/security/pwquality.conf", NV, NV])

    sh = cfg.get("shadow")
    if sh is not None:
        empty = sh["empty_password"]
        rows_accounts.append([rt("ctl.empty_pwd"), "awk -F: '($2==\"\"){print $1}' /etc/shadow",
                              ", ".join(empty) if empty else rt("common.none"), "Fail" if empty else "Pass"])
    else:
        rows_accounts.append([rt("ctl.empty_pwd"), "awk -F: '($2==\"\"){print $1}' /etc/shadow", NV, NV])

    su = cfg.get("sudo")
    if su is not None:
        rows_accounts.append([rt("ctl.sudo"), "getent group sudo", ", ".join(su["members"]) or rt("common.none"),
                              "Pass" if len(su["members"]) <= 2 else "Partial"])
    else:
        rows_accounts.append([rt("ctl.sudo"), "getent group sudo", NV, NV])

    if ev["hydra"]:
        found = sum(len(r["credentials"]) for r in ev["hydra"])
        tries = ", ".join(r["tries"] for r in ev["hydra"] if r["tries"]) or "?"
        rows_accounts.append([rt("ctl.weak_creds"), "THC-Hydra",
                              rt("ctl.weak_creds_bad", n=found) if found else rt("ctl.weak_creds_ok", tries=tries),
                              "Fail" if found else "Pass"])
    rows_accounts.append([rt("ctl.mfa"), rt("ctl.mfa_how"), NV, NV])

    fw = cfg.get("firewall")
    if fw is not None and fw["active"] is not None:
        rows_network.append([rt("ctl.firewall"), "ufw status verbose / iptables -L -n", fw["detail"], "Pass" if fw["active"] else "Fail"])
    else:
        rows_network.append([rt("ctl.firewall"), "ufw status verbose / iptables -L -n", NV, NV])
    if ev["sockets"]:
        exposed = [k for k, v in ev["sockets"].items() if reachability(v["bind"]) != "Localhost only"]
        local = len(ev["sockets"]) - len(exposed)
        rows_network.append([rt("ctl.listening"), "ss -tulpn", rt("ctl.listening_val", exposed=len(exposed), local=local),
                             "Pass" if len(exposed) <= 3 else "Partial"])
    else:
        rows_network.append([rt("ctl.listening"), "ss -tulpn", NV, NV])
    if ev["ports"]:
        clear = [f"{p}/{pr}" for (p, pr) in ev["ports"] if p in (21, 23, 69, 110, 143, 512, 513, 514)]
        rows_network.append([rt("ctl.cleartext"), "nmap -sV", ", ".join(clear) if clear else rt("common.none"),
                             "Fail" if clear else "Pass"])

    ww = cfg.get("world_writable")
    if ww is not None:
        rows_fs.append([rt("ctl.world_writable"), "find / -xdev -type f -perm -0002",
                        rt("ctl.n_files", n=len(ww["paths"])) if ww["paths"] else rt("common.none"), "Fail" if ww["paths"] else "Pass"])
    else:
        rows_fs.append([rt("ctl.world_writable"), "find / -xdev -type f -perm -0002", NV, NV])
    rows_fs.append([rt("ctl.mounts"), "mount, /etc/fstab", NV, NV])

    up = cfg.get("updates")
    if up is not None:
        status = "Pass" if up["pending"] == 0 else ("Fail" if up["security"] else "Partial")
        rows_updates.append([rt("ctl.updated"), "apt list --upgradable", rt("ctl.updates_val", n=up["pending"], s=up["security"]), status])
    else:
        rows_updates.append([rt("ctl.updated"), "apt list --upgradable", NV, NV])
    rows_updates.append([rt("ctl.auto_updates"), "unattended-upgrades", NV, NV])

    au = cfg.get("auditd")
    rows_logging.append([rt("ctl.auditd"), "systemctl status auditd",
                         (rt("ctl.running") if au["running"] else rt("ctl.not_running")) if au else NV,
                         ("Pass" if au["running"] else "Fail") if au else NV])
    rows_logging.append([rt("ctl.central_logs"), "/etc/rsyslog.d/", NV, NV])
    ntp = cfg.get("ntp")
    rows_logging.append([rt("ctl.ntp"), "timedatectl",
                         (rt("ctl.synced") if ntp["synced"] else rt("ctl.not_synced")) if ntp and ntp["synced"] is not None else NV,
                         ("Pass" if ntp["synced"] else "Fail") if ntp and ntp["synced"] is not None else NV])
    rows_logging.append([rt("ctl.backups"), rt("ctl.backups_how"), NV, NV])

    sections = [
        {"title": rt("ctl.s1"), "rows": rows_accounts},
        {"title": rt("ctl.s2"), "rows": rows_network},
        {"title": rt("ctl.s3"), "rows": rows_fs},
        {"title": rt("ctl.s4"), "rows": rows_updates},
        {"title": rt("ctl.s5"), "rows": rows_logging},
    ]
    web_ports = {k: v for k, v in ev["ports"].items() if k[0] in (80, 443, 8000, 8080, 8443) or "http" in v.get("service", "")}
    if web_ports:
        banners = [f"{p}/{pr}: {v['version']}" for (p, pr), v in web_ports.items() if v.get("version") and any(c.isdigit() for c in v["version"])]
        https = any(p in (443, 8443) or "https" in v.get("service", "") or "ssl" in v.get("service", "") for (p, _), v in web_ports.items())
        sections.append({"title": rt("ctl.s6"), "rows": [
            [rt("ctl.web_version"), "nmap -sV / curl -I", ", ".join(banners) if banners else rt("ctl.web_version_ok"), "Fail" if banners else "Pass"],
            [rt("ctl.web_https"), "nmap --script ssl-enum-ciphers -p 443", rt("ctl.https_on") if https else rt("ctl.https_off"), "Pass" if https else "Fail"],
            [rt("ctl.web_headers"), "curl -I https://<host>", NV, NV],
        ]})
    return sections


def build_infra_controls_and_findings(inventory, summary, due_date):
    """Network controls (section 5) and automatic findings (sections 6 and 8) for infrastructure audits."""
    proxy_ips = summary.get("proxy_ips", 0)
    plain_http, banners, risky = [], [], []
    has_https = False
    for item in inventory:
        p, host, sw, srv = item["port"], item["host_label"], item["software"], item["service"].lower()
        if p in ("443/tcp", "8443/tcp") or "https" in srv or "ssl" in srv:
            has_https = True
        if p in ("80/tcp", "8080/tcp") and "https" not in srv:
            plain_http.append(f"{host} ({p} - {sw if sw != NV else item['service']})")
        if sw and sw != NV and any(ch.isdigit() for ch in sw):
            banners.append(f"{host} ({p}: {sw})")
        if p.startswith(("21/", "23/", "2000/", "5060/")):
            risky.append(f"{host} ({p} {item['service']})")

    controls = [
        {"title": rt("ictl.s1"), "rows": [
            [rt("ictl.proxy"), rt("ictl.proxy_how"),
             rt("ictl.proxy_bad", n=proxy_ips) if proxy_ips else rt("ictl.proxy_ok"), "Fail" if proxy_ips else "Pass"],
            [rt("ictl.macs"), rt("ictl.macs_how"), rt("ictl.macs_val", macs=summary.get("unique_macs", 0), ips=summary.get("total_ips", 0)),
             "Pass" if proxy_ips == 0 else NV],
        ]},
        {"title": rt("ictl.s2"), "rows": [
            [rt("ictl.surface"), "nmap -sV", rt("ictl.surface_val", hosts=summary.get("hosts_with_ports", 0), ports=summary.get("total_ports", 0)),
             "Pass" if summary.get("total_ports", 0) <= 5 else "Partial"],
            [rt("ictl.cleartext"), "nmap -sV", rt("ictl.exposed", list=", ".join(risky)) if risky else rt("ictl.cleartext_ok"),
             "Fail" if risky else "Pass"],
        ]},
        {"title": rt("ictl.s3"), "rows": [
            [rt("ictl.https"), "nmap -p 80,443,8080",
             rt("ictl.http_bad", list=", ".join(plain_http)) if plain_http else (rt("ictl.https_on") if has_https else rt("ictl.no_web")),
             "Fail" if (plain_http and not has_https) else ("Partial" if plain_http else "Pass")],
            [rt("ictl.banners"), "nmap -sV", rt("ictl.exposed", list=", ".join(banners)) if banners else rt("ictl.banners_ok"),
             "Fail" if banners else "Pass"],
        ]},
    ]

    findings = []
    if plain_http or banners:
        comp = ", ".join(plain_http or banners)
        findings.append(_finding(rt("ifind.http.title"), "Medium", comp, rt("ifind.http.desc"), rt("ifind.nmap_detection"),
                                 rt("ifind.nmap_evidence", comp=comp), rt("ifind.http.rec"), due_date, cve="CWE-319 / CWE-200",
                                 exploit=rt("ifind.http.exploit"), mitigation=rt("ifind.http.mitigation"), owner=rt("owner.network")))
        findings[-1]["priority"] = "1"
    if risky:
        comp = ", ".join(risky)
        findings.append(_finding(rt("ifind.risky.title"), "Medium", comp, rt("ifind.risky.desc"), rt("ifind.nmap_detection"),
                                 rt("ifind.open_ports", comp=comp), rt("ifind.risky.rec"), due_date, cve="CWE-284",
                                 mitigation=rt("ifind.risky.mitigation"), owner=rt("owner.network")))
    if proxy_ips:
        findings.append(_finding(rt("ifind.proxy.title"), "Low", rt("ifind.proxy.comp", range=summary.get("range", NV), n=proxy_ips),
                                 rt("ifind.proxy.desc"), rt("ifind.proxy.detection"),
                                 summary.get("auto_notes") or rt("ifind.proxy.evidence"), rt("ifind.proxy.rec"), due_date,
                                 cve="CWE-706", exploit=rt("ifind.proxy.exploit"), mitigation=rt("ifind.proxy.mitigation"),
                                 owner=rt("owner.network")))
    return controls, findings


# =============================================================================
# Evidence folder scanning
# =============================================================================
def scan_evidence_folder(folder, verbose=False, show_secrets=False):
    """
    Scan the evidence folder and classify every file (ZAP, Burp, Nmap text/XML, Netdiscover, Hydra,
    ss/netstat, Linux configuration dumps, system metadata). Unrecognized text files become annexes.
    """
    ev = {"auto": {}, "ports": {}, "sockets": {}, "annexes": [], "netdiscovers": [], "nmap_hosts": {},
          "tools": [], "web_scans": [], "config": {}, "hydra": []}
    if verbose:
        print(t("v.exploring", path=folder))
    try:
        files = sorted(Path(folder).iterdir())
    except PermissionError:
        print(t("err.list_perm", path=folder), file=sys.stderr)
        return ev
    except OSError as e:
        print(t("err.list_os", path=folder, error=e), file=sys.stderr)
        return ev

    valid_ext = (".txt", ".log", ".md", ".out", ".xml", ".json", ".html", ".htm", ".nmap", ".gnmap", "")
    for f in files:
        if not f.is_file() or f.name.lower() in RESERVED_FILES or f.suffix.lower() not in valid_ext or f.name.endswith(".bak"):
            continue
        text = read_text(f)
        if not text or is_own_report(f.name, text):
            continue
        n = f.name.lower()
        if verbose:
            print(t("v.analyzing", name=f.name, chars=len(text)))

        if is_zap_report(f.name, text) or is_burp_report(f.name, text):
            data = parse_zap_report(text, f.name) if is_zap_report(f.name, text) else parse_burp_report(text, f.name)
            ev["web_scans"].append(data)
            sites = ", ".join(data["sites"][:2]) if data["sites"] else f.name
            usage = rt("tool.zap_usage", n=len(data["alerts"])) if data["tool"] == "OWASP ZAP" else rt("tool.burp_usage", n=len(data["alerts"]))
            ev["tools"].append([data["tool"], data["version"], usage, f"{data['tool']} -> {sites} ({f.name})", data["date"]])
            for hw in data["hosts"]:
                port = int(hw.get("port") or 80)
                srv = "https" if hw.get("ssl") or port in (443, 8443) else "http"
                ver = rt("tool.webapp", url=hw.get("url") or hw.get("host"))
                ev["ports"].setdefault((port, "tcp"), {"service": srv, "version": ver})
                if hw.get("host"):
                    ev["auto"].setdefault("host", hw.get("hostname") or hw["host"])
                    ev["auto"].setdefault("ip_mac", hw["host"])
                    hh = ev["nmap_hosts"].setdefault(hw["host"], _new_host(hw["host"], hw.get("hostname") or hw["host"]))
                    hh["ports"].setdefault((port, "tcp"), {"service": srv, "version": ver})
            if verbose:
                print(t("v.zap" if data["tool"] == "OWASP ZAP" else "v.burp", name=f.name, count=len(data["alerts"]), sites=sites))
            ev["annexes"].append((f.name, text, rt("annex.rel.web", tool=data["tool"])))
            continue

        if f.suffix.lower() == ".xml" and is_nmap_xml(text):
            hosts, meta = parse_nmap_xml(text)
            _merge_nmap_hosts(ev, hosts)
            n_scripts = sum(len(h["scripts"]) for h in hosts.values())
            ev["tools"].append(["Nmap", meta["version"] or NV, rt("tool.nmap_usage", n=len(hosts)), meta["args"] or f"nmap -oX ({f.name})", meta["start"]])
            if verbose:
                print(t("v.nmap", name=f.name, hosts=len(hosts), ports=sum(len(h["ports"]) for h in hosts.values()), scripts=n_scripts))
            ev["annexes"].append((f.name, text, rt("annex.rel.nmap")))
            continue

        if f.suffix.lower() in (".html", ".htm", ".json", ".xml"):
            continue

        if is_netdiscover(f.name, text):
            nd = parse_netdiscover(text)
            if nd["hosts"]:
                ev["netdiscovers"].append(nd)
                ev["tools"].append(["Netdiscover", NV, rt("tool.netdiscover_usage"), f"netdiscover ({f.name})", ""])
                if verbose:
                    print(t("v.netdiscover", count=len(nd["hosts"]), name=f.name))
            ev["annexes"].append((f.name, strip_ansi(text), rt("annex.rel.netdiscover")))
            continue

        if "nmap" in n or "Nmap scan report" in text or re.search(r"^PORT\s+STATE\s+SERVICE", text, re.M):
            hosts = parse_nmap_hosts(text, f.name)
            _merge_nmap_hosts(ev, hosts)
            m_ver = re.search(r"Nmap\s+([\d.]+)", text)
            m_cmd = re.search(r"Nmap .* as:\s*([^\r\n]+)", text)
            m_date = re.search(r"Starting Nmap [\d.]+ .* at (\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2})", text)
            m_kernel = re.search(r"OS details:\s*(Linux\s+[\d.X]+[^\r\n]*)", text, re.I)
            if m_kernel:
                ev["auto"].setdefault("kernel", m_kernel.group(1).strip())
            m_up = re.search(r"Uptime guess:\s*([^\r\n]+)", text, re.I)
            if m_up:
                ev["auto"].setdefault("last_boot", m_up.group(1).strip())
            ev["tools"].append(["Nmap", m_ver.group(1) if m_ver else NV, rt("tool.nmap_usage", n=len(hosts)),
                                m_cmd.group(1).strip() if m_cmd else f"nmap ({f.name})", m_date.group(1) if m_date else ""])
            if verbose:
                print(t("v.nmap", name=f.name, hosts=len(hosts), ports=sum(len(h["ports"]) for h in hosts.values()),
                        scripts=sum(len(h["scripts"]) for h in hosts.values())))
            ev["annexes"].append((f.name, text, rt("annex.rel.nmap")))
            continue

        if is_hydra(f.name, text):
            run = parse_hydra(text)
            run["file"] = f.name
            ev["hydra"].append(run)
            ev["tools"].append(["THC-Hydra", run["version"] or NV, rt("tool.hydra_usage"),
                                f"hydra -> {run['target'] or f.name} ({f.name})", run["start"]])
            if verbose:
                print(t("v.hydra", name=f.name, count=len(run["credentials"])))
            if not show_secrets:
                text = re.sub(r"(login:\s*\S*\s+password:\s*)(.+)$", lambda m: m.group(1) + mask_secret(m.group(2).strip()), text, flags=re.M)
            ev["annexes"].append((f.name, text, rt("annex.rel.hydra")))
            continue

        kind, parsed = detect_config_evidence(f.name, text)
        if kind:
            ev["config"][kind] = parsed
            if verbose:
                print(t("v.config", kind=kind, name=f.name))
            ev["annexes"].append((f.name, text, rt("annex.rel.config")))
            continue

        if is_ss_output(f.name, text):
            sockets = parse_ss(text)
            ev["sockets"].update(sockets)
            ev["tools"].append(["ss / netstat", NV, rt("tool.ss_usage"), f"ss -tulpn ({f.name})", ""])
            if verbose:
                print(t("v.ss", count=len(sockets)))
            ev["annexes"].append((f.name, text, rt("annex.rel.ss")))
            continue

        if is_system_metadata(f.name, text):
            first = text.strip().splitlines()[0] if text.strip() else ""
            if "Linux " in first:
                ev["auto"].setdefault("kernel", first)
            m_name = re.search(r"^PRETTY_NAME=\"?([^\"\n]+)", text, re.M) or \
                re.search(r"(Ubuntu|Debian|CentOS|Red Hat|Fedora|Arch|Kali|Rocky|AlmaLinux|Windows)[^\n\r\"]*", text, re.I)
            if m_name:
                ev["auto"].setdefault("os", m_name.group(1).strip() if m_name.lastindex else m_name.group(0).strip())
            if file_tokens(f.name) & {"hostname"} and first and " " not in first:
                ev["auto"].setdefault("host", first)
            if verbose:
                print(t("v.sysmeta", name=f.name))
            ev["annexes"].append((f.name, text, rt("annex.rel.system")))
            continue

        ev["annexes"].append((f.name, text, rt("annex.rel.other")))
    return ev


def _merge_nmap_hosts(ev, hosts):
    """Merge parsed Nmap hosts into the evidence (per-host data, single-host port table and metadata)."""
    for key, info in hosts.items():
        ev.setdefault("scanned_hosts", set()).add(key)
        cur = ev["nmap_hosts"].setdefault(key, _new_host(info["ip"], info.get("hostname", "")))
        for field in ("hostname", "mac", "vendor", "os"):
            if info.get(field) and not cur.get(field):
                cur[field] = info[field]
        for pk, pv in info["ports"].items():
            old = cur["ports"].get(pk)
            if not old or not old.get("version") or old["version"].startswith(("Web application", "Aplicación web")):
                cur["ports"][pk] = dict(pv)
        cur["scripts"].extend(info.get("scripts", []))
        for pk, pv in info["ports"].items():
            old = ev["ports"].get(pk)
            if not old or not old.get("version") or old["version"].startswith(("Web application", "Aplicación web")):
                ev["ports"][pk] = dict(pv)
    if hosts:
        first = next(iter(hosts.values()))
        ev["auto"].setdefault("host", first.get("hostname") or first["ip"])
        ip_mac = first["ip"] + (f" / {first['mac']}" if first.get("mac") else "")
        if not ev["auto"].get("ip_mac") or ("/" in ip_mac and "/" not in ev["auto"]["ip_mac"]):
            ev["auto"]["ip_mac"] = ip_mac
        if first.get("os"):
            ev["auto"].setdefault("os", first["os"])


def next_report_code(folder, date_iso, verbose=False):
    """AUD-YYYY-MM-DD-0, incremented when reports with the same date already exist in the output folder."""
    prefix = f"AUD-{date_iso}-"
    highest = -1
    p = Path(folder)
    if p.exists():
        directory = p if p.is_dir() else p.parent
        for f in directory.glob("*.html"):
            for source in (f.name, _safe_head(f)):
                for m in re.finditer(re.escape(prefix) + r"(\d+)", source):
                    highest = max(highest, int(m.group(1)))
    code = f"{prefix}{highest + 1}"
    if verbose:
        print(t("v.code", code=code))
    return code


def _safe_head(path, size=200_000):
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            return fh.read(size)
    except OSError:
        return ""


# =============================================================================
# Report stylesheet
# =============================================================================
CSS = """
:root {
  --primary: #1b3a5f; --primary-light: #2c5282; --accent: #2563eb;
  --bg-page: #f8fafc; --bg-card: #ffffff; --text-main: #1e293b; --text-muted: #64748b;
  --border: #cbd5e1; --border-table: #94a3b8; --th-bg: #1b3a5f; --th-text: #ffffff; --td-key-bg: #f8fafc;
  --ok: #15803d; --ok-bg: #dcfce7; --bad: #b91c1c; --bad-bg: #fee2e2; --warn: #b45309; --warn-bg: #fef3c7;
  --nv: #475569; --nv-bg: #f1f5f9; --section: #1b4478; --subsection: #2c5282; --field-val: #1e3a8a;
}
@media (prefers-color-scheme: dark) {
  :root {
    --primary: #0f172a; --primary-light: #1e293b; --accent: #38bdf8;
    --bg-page: #0b1120; --bg-card: #1e293b; --text-main: #f1f5f9; --text-muted: #94a3b8;
    --border: #334155; --border-table: #475569; --th-bg: #0f172a; --th-text: #ffffff; --td-key-bg: #172033;
    --ok: #4ade80; --ok-bg: #064e3b; --bad: #f87171; --bad-bg: #7f1d1d; --warn: #fbbf24; --warn-bg: #78350f;
    --nv: #94a3b8; --nv-bg: #334155; --section: #7dd3fc; --subsection: #93c5fd; --field-val: #bfdbfe;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg-page); color: var(--text-main);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  font-size: 13.5px; line-height: 1.5; }
header.brand-bar { background: var(--primary); color: #fff; padding: 12px 20px; display: flex;
  justify-content: space-between; align-items: center; position: sticky; top: 0; z-index: 5; }
header.brand-bar .brand { font-weight: 700; font-size: 16px; display: flex; align-items: center; gap: 10px; }
.brand-bar-logo-wrap { width: 32px; height: 32px; border-radius: 50%; overflow: hidden; display: inline-flex;
  align-items: center; justify-content: center; border: 1.5px solid rgba(255,255,255,0.45); background: #0a1118; }
.brand-bar-logo-wrap img { width: 100%; height: 100%; object-fit: contain; display: block; }
.btn-print { background: #fff; color: #1b3a5f; border: none; padding: 6px 14px; border-radius: 6px;
  font-weight: 600; cursor: pointer; font-size: 12.5px; }
.btn-print:hover { background: #e2e8f0; }
main.report-wrapper { max-width: 1050px; margin: 25px auto 60px auto; padding: 0 20px; }
.report-sheet { background: var(--bg-card); padding: 45px 55px; border-radius: 8px;
  box-shadow: 0 4px 6px -1px rgba(0,0,0,0.07); border: 1px solid var(--border); }
.report-header { border-bottom: 2px solid var(--accent); padding-bottom: 20px; margin-bottom: 24px; }
.report-header-flex { display: flex; justify-content: space-between; align-items: center; gap: 20px; }
.report-header-text { flex: 1; }
.brand-report-logo { max-width: 195px; max-height: 90px; object-fit: contain; display: block; }
.report-header h1 { margin: 0 0 6px 0; font-size: 26px; color: var(--section); font-weight: 700; }
.report-header p { margin: 0; color: var(--text-muted); font-size: 14px; }
.meta-line { margin-top: 8px !important; font-size: 12.5px !important; }
nav.toc { border: 1px solid var(--border); border-radius: 6px; padding: 12px 18px; margin-bottom: 28px; background: var(--td-key-bg); }
nav.toc strong { display: block; margin-bottom: 6px; }
nav.toc ol { margin: 0; padding-left: 20px; columns: 2; font-size: 13px; }
nav.toc a { color: var(--accent); text-decoration: none; }
.section { margin-bottom: 35px; }
.section-title { color: var(--section); font-size: 17px; font-weight: 700; margin: 24px 0 12px 0; }
.subsection-title { color: var(--subsection); font-size: 14.5px; font-weight: 700; margin: 18px 0 8px 0; }
.table-container { width: 100%; overflow-x: auto; margin-bottom: 15px; }
table.pdf-table { width: 100%; border-collapse: collapse; font-size: 13px; background: var(--bg-card); }
table.pdf-table th, table.pdf-table td { border: 1px solid var(--border-table); padding: 8px 12px; text-align: left; vertical-align: top; }
table.pdf-table th { background: var(--th-bg); color: var(--th-text); font-weight: 600; white-space: nowrap; }
td.field-key { width: 32%; font-weight: 600; background: var(--td-key-bg); }
td.field-val { color: var(--field-val); font-weight: 500; white-space: pre-wrap; }
.mono { font-family: Consolas, monospace; font-size: 12px; }
.badge { display: inline-block; padding: 3px 10px; border-radius: 9999px; font-size: 11.5px; font-weight: 600; white-space: nowrap; }
.badge-pass { background: var(--ok-bg); color: var(--ok); }
.badge-fail { background: var(--bad-bg); color: var(--bad); }
.badge-partial { background: var(--warn-bg); color: var(--warn); }
.badge-nv { background: var(--nv-bg); color: var(--nv); }
.badge-critical { background: #7f1d1d; color: #ffffff; }
.badge-high { background: #fee2e2; color: #b91c1c; font-weight: 700; }
.badge-medium { background: #fef3c7; color: #b45309; }
.badge-low { background: #dbeafe; color: #1d4ed8; }
.badge-info { background: #f1f5f9; color: #475569; }
.sev-bars { max-width: 520px; margin: 10px 0 14px 0; }
.sev-bar { display: grid; grid-template-columns: 110px 1fr 40px; gap: 10px; align-items: center; margin: 5px 0; font-size: 12.5px; }
.sev-track { background: var(--nv-bg); border-radius: 4px; height: 12px; overflow: hidden; }
.sev-fill { height: 100%; border-radius: 4px; }
.risk-box { display: inline-block; border: 1px solid var(--border); border-radius: 6px; padding: 8px 14px; margin: 6px 0 12px 0; }
.vuln-card { margin-bottom: 22px; border: 1px solid var(--border-table); border-radius: 4px; overflow: hidden; }
.vuln-card table.pdf-table { margin: 0; }
.vuln-card th { background: #20456e; }
details.annex-details { margin: 10px 0; border: 1px solid var(--border); border-radius: 6px; background: var(--bg-card); }
details.annex-details summary { padding: 10px 14px; cursor: pointer; font-weight: 600; background: var(--td-key-bg); }
details.annex-details pre { margin: 0; padding: 14px; background: var(--bg-page); font-family: Consolas, monospace;
  font-size: 12px; overflow-x: auto; max-height: 400px; white-space: pre-wrap; }
.notes-box { border: 1px solid var(--border); border-left: 4px solid var(--warn); border-radius: 8px; padding: 16px; background: var(--bg-card); }
.notes-box .notes-head { font-size: 12px; font-weight: 700; color: var(--warn); text-transform: uppercase; margin-bottom: 6px; }
.notes-box .notes-body { font-size: 13px; line-height: 1.6; white-space: pre-wrap; }
.topo-box { margin: 14px 0 22px 0; border: 1px solid var(--border); border-radius: 8px; padding: 16px; background: var(--bg-page); }
.topo-kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 16px; }
.topo-kpi { background: var(--bg-card); border: 1px solid var(--border); border-left: 4px solid var(--accent);
  border-radius: 6px; padding: 10px 14px; display: flex; flex-direction: column; }
.topo-kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; color: var(--text-muted); font-weight: 700; }
.topo-kpi-val { font-size: 18px; font-weight: 700; color: var(--text-main); margin-top: 2px; }
.topo-svg-container { width: 100%; overflow-x: auto; border-radius: 6px; }
.svg-bg { fill: #f8fafc; stroke: #cbd5e1; stroke-width: 1; }
.svg-card { fill: #ffffff; }
.svg-line { stroke: #64748b; }
.svg-text-main { fill: #0f172a; }
.svg-text-muted { fill: #475569; }
@media (prefers-color-scheme: dark) {
  .svg-bg { fill: #0f172a; stroke: #334155; } .svg-card { fill: #1e293b; }
  .svg-text-main { fill: #f1f5f9; } .svg-text-muted { fill: #94a3b8; }
}
footer.report-footer { text-align: center; color: var(--text-muted); font-size: 11.5px; margin-top: 30px; }
@media print {
  body { background: #fff !important; color: #000 !important; font-size: 10.5pt !important; }
  header.brand-bar, .no-print, nav.toc { display: none !important; }
  main.report-wrapper { max-width: 100% !important; margin: 0 !important; padding: 0 !important; }
  .report-sheet { box-shadow: none !important; border: none !important; padding: 0 !important; }
  tr { page-break-inside: avoid; }
  th { background-color: #1b3a5f !important; color: #fff !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  td.field-key { background-color: #f1f5f9 !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .vuln-card, .topo-box, .badge, .sev-fill { page-break-inside: avoid; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .svg-bg { fill: #f8fafc !important; stroke: #cbd5e1 !important; } .svg-card { fill: #ffffff !important; }
  .svg-text-main { fill: #0f172a !important; } .svg-text-muted { fill: #475569 !important; }
}
"""

SEVERITY_COLORS = {"Critical": "#7f1d1d", "High": "#dc2626", "Medium": "#d97706", "Low": "#2563eb", "Info": "#64748b"}
DUE_DAYS = {"Critical": 7, "High": 30, "Medium": 90, "Low": 180, "Info": 365}


def parse_date(value):
    for fmt in ("%d/%m/%Y", "%Y-%m-%d", "%d-%m-%Y", "%Y/%m/%d"):
        try:
            return datetime.strptime(str(value).strip()[:10], fmt)
        except (ValueError, TypeError):
            continue
    return None


def format_date(dt):
    return dt.strftime("%d/%m/%Y") if get_report_language() == "es" else dt.strftime("%Y-%m-%d")


def due_date_for(audit_date, severity):
    """Remediation deadline = audit date + SLA days for the severity (7 / 30 / 90 / 180 / 365)."""
    from datetime import timedelta
    dt = parse_date(audit_date)
    if not dt:
        return audit_date or NV
    return format_date(dt + timedelta(days=DUE_DAYS.get(severity, 90)))


def overall_risk(counts):
    for sev in SEVERITIES:
        if counts.get(sev):
            return sev
    return None


# =============================================================================
# Report assembly
# =============================================================================
def load_manual_findings(path):
    """Read findings.txt / hallazgos.txt blocks into canonical finding dicts."""
    findings = []
    for block in parse_blocks(read_text(path)):
        f = apply_aliases(block, FINDING_ALIASES)
        score = parse_cvss(f.get("cvss"))
        sev = severity_norm(f["severity"]) if f.get("severity") else (severity_from_cvss(score) if score is not None else "Medium")
        findings.append({
            "title": f.get("title") or NV, "cve": f.get("cve") or NV, "cvss": f"{score:.1f}" if score is not None else "",
            "component": f.get("component") or NV, "description": f.get("description") or NV,
            "detection": f.get("detection") or NV, "evidence": f.get("evidence") or NV, "severity": sev,
            "likelihood_impact": f.get("likelihood_impact") or rt("common.likelihood", sev=label(sev, "severity")),
            "exploit": f.get("exploit") or NV, "status": f.get("status") or "Open",
            "recommendation": f.get("recommendation") or NV, "action": f.get("action") or "",
            "mitigation": f.get("mitigation") or NV, "owner": f.get("owner") or rt("owner.sysadmin"),
            "due_date": f.get("due_date") or "", "effort": f.get("effort") or SEVERITY_EFFORT.get(sev, "Medium"),
            "plan_status": f.get("plan_status") or "Pending", "priority": f.get("priority") or SEVERITY_PRIORITY.get(sev, "3"),
            "source": "manual",
        })
    return findings


def collect_report_data(folder, overrides=None, output_path=None, verbose=False, show_secrets=False):
    """Analyze the evidence folder and return every piece of data needed to render or export the report."""
    folder = Path(folder)
    overrides = overrides or {}

    g = {}
    general_file = find_input_file(folder, "general")
    if general_file:
        g = apply_aliases(parse_kv(read_text(general_file)), GENERAL_ALIASES)
        if verbose:
            print(t("v.input_read", name=general_file.name))

    lang = normalize_language(overrides.get("report_lang")) or normalize_language(g.get("language")) or get_language()
    set_report_language(lang)

    ev = scan_evidence_folder(folder, verbose=verbose, show_secrets=show_secrets)

    extra = {}
    services_file = find_input_file(folder, "services")
    if services_file:
        for port, required, notes in parse_table(read_text(services_file), 3):
            extra[port] = {"required": required or NV, "notes": notes}

    devices, inventory_infra, net = consolidate_infrastructure(ev["netdiscovers"], ev["nmap_hosts"], ev["sockets"], extra)

    mode_cfg = norm(overrides.get("mode") or g.get("mode") or "auto")
    if mode_cfg in ("infra", "infrastructure", "infraestructura", "red", "network"):
        mode = "infra"
    elif mode_cfg in ("host", "equipo", "single", "individual"):
        mode = "host"
    else:
        # Web reports alone (ZAP by hostname + Burp by IP) must not switch to infrastructure mode
        mode = "infra" if (ev["netdiscovers"] or len(ev.get("scanned_hosts", ())) > 1) else "host"
    if verbose:
        print(t("v.mode", mode=t("mode.infra") if mode == "infra" else t("mode.host"), count=len(devices), lang=LANGUAGE_NAMES[lang]))

    now = datetime.now()
    today = format_date(now)
    if overrides.get("date"):
        g["date"] = today if overrides["date"] == "AUTO" else overrides["date"]
    elif not g.get("date"):
        g["date"] = today

    web = consolidate_web_audit(ev["web_scans"], "")
    auto = dict(ev["auto"])

    if mode == "infra" and devices:
        macs_txt = rt("sum.macs", n=net["unique_macs"]) + (rt("sum.macs_proxy", n=net["total_ips"]) if net["proxy_ips"] else "")
        auto["asset"] = rt("auto.asset_infra", range=net["range"], macs=macs_txt)
        auto["analysis_type"] = rt("auto.analysis_infra")
        sample = ", ".join([d["ip"] for d in devices if not d["is_proxy_range"]][:6])
        if net["proxy_ips"]:
            sample += rt("auto.proxy_sample", n=net["proxy_ips"])
        auto["host"] = rt("auto.segment", range=net["range"], macs=macs_txt)
        auto["ip_mac"] = sample
        oses = sorted({d["os"] for d in devices if d["os"] != NV and not d["is_proxy_range"]})
        if oses:
            auto["os"] = " / ".join(oses[:4])
        roles = sorted({rt("role." + d["role"]) for d in devices if not d["is_proxy_range"]})
        auto["device_type"] = rt("auto.device_infra", roles=", ".join(roles[:3]))
        auto["role"] = rt("auto.role_infra", hosts=net["hosts_with_ports"], ports=net["total_ports"])
        auto["network_notes"] = net["auto_notes"]
        auto["summary"] = rt("sum.infra", range=net["range"], ips=net["total_ips"], macs=net["unique_macs"],
                             proxy=rt("sum.infra_proxy", n=net["proxy_ips"]) if net["proxy_ips"] else ". ",
                             ports=net["total_ports"], hosts=net["hosts_with_ports"])
    if web["active"]:
        sites = ", ".join(web["sites"][:3])
        tools = " / ".join(web["tools"])
        if mode == "host":
            auto["asset"] = rt("auto.asset_web", sites=sites or "HTTP/HTTPS")
            auto["device_type"] = rt("auto.device_web")
            auto["role"] = rt("auto.role_web", tools=tools, sites=sites or "HTTP/HTTPS")
            auto["summary"] = rt("sum.web_host", sites=sites or "HTTP/HTTPS") + " " + web["summary"]
        else:
            auto["summary"] = (auto.get("summary", "") + " " + web["summary"]).strip()

    for k, v in auto.items():
        if not g.get(k):
            g[k] = v
    if overrides.get("title"):
        g["title"] = overrides["title"]
    if overrides.get("auditor"):
        g["auditor"] = g["auditor_signature"] = overrides["auditor"]
    if overrides.get("code"):
        g["code"] = overrides["code"]
    elif not g.get("code"):
        g["code"] = next_report_code(Path(output_path).parent if output_path else folder, now.strftime("%Y-%m-%d"), verbose)

    inventory_host = build_host_inventory(ev["ports"], ev["sockets"], extra)
    inventory = inventory_infra if mode == "infra" else inventory_host
    if verbose:
        print(t("v.inventory", count=len(inventory)))

    # Section 5: configuration review
    controls_file = find_input_file(folder, "controls")
    infra_controls, infra_findings = build_infra_controls_and_findings(inventory_infra, net, "")
    if controls_file:
        controls = parse_controls(read_text(controls_file))
    elif mode == "infra":
        controls = list(infra_controls)
        if web["controls"]:
            controls.append(dict(web["controls"], title=rt("webctl.title_infra", tools=" / ".join(web["tools"]))))
    else:
        controls = build_host_controls(ev, show_secrets)
        if web["controls"]:
            controls = [c for c in controls if not c["title"].startswith("5.6")] + [web["controls"]]

    # Sections 6 and 8: findings (manual findings + automatic findings)
    findings = []
    findings_file = find_input_file(folder, "findings")
    if findings_file:
        findings.extend(load_manual_findings(findings_file))
    if norm(g.get("auto_findings", "yes")) not in ("no", "false", "0", "off"):
        findings.extend(build_hydra_findings(ev["hydra"], "", show_secrets))
        findings.extend(build_nse_findings(ev["nmap_hosts"], ""))
        if mode == "infra":
            findings.extend(infra_findings)
        findings.extend(web["findings"])
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 5), str(f.get("title", "")).lower()))
    for i, f in enumerate(findings, 1):
        f["id"] = f"VUL-{i:02d}"
        if not f.get("due_date"):
            f["due_date"] = due_date_for(g["date"], f["severity"])
        if not f.get("action"):
            f["action"] = f.get("recommendation", "")

    # Section 9: tools
    tools_file = find_input_file(folder, "tools")
    tools = parse_table(read_text(tools_file), 5) if tools_file else ev["tools"]
    for row in tools:
        row[1] = row[1] or NV
        if not row[4].strip():
            dated = [r[4] for r in tools if r[4].strip()]
            row[4] = dated[0] if dated else g["date"]

    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    if not g.get("summary"):
        g["summary"] = rt("sum.host", host=g.get("host") or g.get("ip_mac") or NV, n=len(findings),
                          ports=len(inventory), breakdown=", ".join(f"{v} {label(k, 'severity').lower()}" for k, v in counts.items() if v) or "0")

    return {
        "general": g, "mode": mode, "language": lang, "devices": devices, "inventory": inventory, "network": net,
        "controls": controls, "findings": findings, "tools": tools, "annexes": ev["annexes"], "counts": counts,
        "web": {"sites": web["sites"], "tools": web["tools"]}, "generated": now.strftime("%Y-%m-%d %H:%M"),
    }


def render_report(data):
    """Render the collected data as a self-contained HTML report."""
    g, mode = data["general"], data["mode"]
    gv = lambda k, d=NV: g.get(k) or d
    title = gv("title", rt("default_title"))
    subtitle = rt("subtitle.infra") if mode == "infra" else rt("subtitle.host")
    fav, icon = logo_data_uri("favicon"), logo_data_uri("icon_dark")
    logo_dark, logo_light = logo_data_uri("main_dark"), logo_data_uri("full_light")
    th = lambda *cols: "<tr>" + "".join(f"<th>{esc_raw(rt(c))}</th>" for c in cols) + "</tr>"

    def kv_table(rows):
        body = "".join(f'<tr><td class="field-key">{esc_raw(rt(k))}</td><td class="field-val">{esc(v)}</td></tr>' for k, v in rows)
        return (f'<div class="table-container"><table class="pdf-table"><thead><tr><th style="width:32%;">{esc_raw(rt("col.field"))}</th>'
                f'<th>{esc_raw(rt("col.value"))}</th></tr></thead><tbody>{body}</tbody></table></div>')

    def empty_row(cols, key):
        return f"<tr><td colspan='{cols}' style='text-align:center;'>{esc_raw(rt(key))}</td></tr>"

    out = []
    logo_html = ""
    if logo_light or logo_dark:
        logo_html = (f'<picture><source media="(prefers-color-scheme: dark)" srcset="{logo_dark or logo_light}">'
                     f'<img src="{logo_light or logo_dark}" alt="NetSpector" class="brand-report-logo"></picture>')
    out.append(f"""
    <header class="brand-bar">
      <div class="brand">
        {'<span class="brand-bar-logo-wrap"><img src="' + icon + '" alt="NetSpector"></span>' if icon else ''}
        <span>NetSpector</span> <span style="opacity:0.8; font-size:12px;">v{VERSION} · {esc_raw(rt('badge.' + mode))}</span>
      </div>
      <div class="actions"><button class="btn-print" onclick="window.print()">{esc_raw(rt('print'))}</button></div>
    </header>
    <main class="report-wrapper"><div class="report-sheet">
      <div class="report-header"><div class="report-header-flex">
        <div class="report-header-text">
          <h1>{esc_raw(title)}</h1>
          <p>{esc_raw(subtitle)}</p>
          <p class="meta-line">{esc_raw(rt('f.code'))}: <strong>{esc(gv('code'))}</strong> · {esc_raw(rt('f.date'))}: <strong>{esc(gv('date'))}</strong> · {esc_raw(rt('f.auditor'))}: <strong>{esc(gv('auditor'))}</strong></p>
        </div>
        <div class="report-header-brand">{logo_html}</div>
      </div></div>
      <nav class="toc"><strong>{esc_raw(rt('toc'))}</strong><ol>
        {''.join(f'<li><a href="#sec-{i}">{esc_raw(rt(f"s{i}.short"))}</a></li>' for i in range(1, 11))}
      </ol></nav>
    """)

    out.append(f'<section class="section" id="sec-1"><div class="section-title">{esc_raw(rt("s1.title"))}</div>' + kv_table([
        ("f.title", title), ("f.code", gv("code")), ("f.date", gv("date")), ("f.auditor", gv("auditor")),
        ("f.requester", gv("requester")), ("f.version", gv("version", "V1.0")), ("f.confidentiality", gv("confidentiality", rt("default.confidential"))),
    ]) + "</section>")

    out.append(f'<section class="section" id="sec-2"><div class="section-title">{esc_raw(rt("s2.title"))}</div>' + kv_table([
        ("f.asset", gv("asset")), ("f.out_of_scope", gv("out_of_scope")),
        ("f.analysis_type", gv("analysis_type")), ("f.authorization", gv("authorization")),
    ]) + "</section>")

    infra_extra = ""
    if mode == "infra":
        rows = ""
        for d in data["devices"]:
            if d["is_proxy_range"]:
                badge = '<span class="badge badge-partial">Proxy ARP</span>'
            elif d["port_count"]:
                badge = f'<span class="badge badge-pass">{esc_raw(rt("ports.open_n", n=d["port_count"]))}</span>'
            else:
                badge = f'<span class="badge badge-nv">{esc_raw(rt("ports.none"))}</span>'
            rows += (f"<tr><td class='mono' style='font-weight:700;'>{esc(d['ip'])}</td><td class='mono'>{esc(d['mac'])}</td>"
                     f"<td>{esc(d['vendor'])}</td><td style='font-weight:600;'>{esc(d['hostname'])}</td><td>{esc(d['os'])}</td>"
                     f"<td>{esc_raw(rt('role.' + d['role']))}</td><td>{badge} <span style='font-size:11.5px; color:var(--text-muted);'>"
                     f"{esc(d['port_summary'])}</span></td><td style='font-size:12px;'>{esc(d['notes'])}</td></tr>")
        infra_extra = f"""
        <div class="subsection-title" style="margin-top:24px;">{esc_raw(rt('s3.1'))}</div>
        {build_topology_svg(data['devices'], data['network'])}
        <div class="subsection-title">{esc_raw(rt('s3.2'))}</div>
        <div class="table-container"><table class="pdf-table">
          <thead>{th('c.ip', 'c.mac', 'c.vendor', 'c.hostname', 'c.os', 'c.role', 'c.open_ports', 'c.notes')}</thead>
          <tbody>{rows or empty_row(8, 's3.no_hosts')}</tbody>
        </table></div>
        <div class="subsection-title">{esc_raw(rt('s3.3'))}</div>
        <div class="notes-box"><div class="notes-head">{esc_raw(rt('s3.notes_head'))}</div>
          <div class="notes-body">{esc_raw(gv('network_notes', rt('s3.no_anomalies')))}</div></div>"""

    out.append(f'<section class="section" id="sec-3"><div class="section-title">{esc_raw(rt("s3.title." + mode))}</div>' + kv_table([
        ("f.segment" if mode == "infra" else "f.hostname", gv("host")),
        ("f.ips_detected" if mode == "infra" else "f.ip_mac", gv("ip_mac")),
        ("f.os", gv("os")), ("f.kernel", gv("kernel")), ("f.device_type", gv("device_type")),
        ("f.role", gv("role")), ("f.owner", gv("owner")), ("f.last_boot", gv("last_boot")),
    ]) + infra_extra + "</section>")

    inv_rows = ""
    for it in data["inventory"]:
        host_cell = f"<td class='mono' style='font-weight:700;'>{esc(it['host_label'])}</td>" if mode == "infra" else ""
        inv_rows += (f"<tr>{host_cell}<td style='font-weight:600;'>{esc(it['port'])}</td><td>{esc(it['service'])}</td>"
                     f"<td>{esc(it['software'])}</td><td>{esc(it['process'])}</td><td>{esc(label(it['reachable']))}</td>"
                     f"<td>{esc(it['required'])}</td><td>{esc(it['notes'])}</td></tr>")
    cols = ("c.host",) if mode == "infra" else ()
    cols += ("c.port", "c.service", "c.software", "c.process", "c.reachable", "c.required", "c.notes")
    out.append(f"""
    <section class="section" id="sec-4"><div class="section-title">{esc_raw(rt('s4.title.' + mode))}</div>
      <div class="table-container"><table class="pdf-table"><thead>{th(*cols)}</thead>
      <tbody>{inv_rows or empty_row(len(cols), 's4.empty.' + mode)}</tbody></table></div>
    </section>""")

    cfg_html = ""
    for sec in data["controls"]:
        rows = "".join(
            f"<tr><td style='font-weight:500;'>{esc(r[0])}</td><td class='mono'>{esc(r[1])}</td><td>{esc(r[2])}</td>"
            f"<td style='text-align:center;'><span class='badge {status_class(r[3])}'>{esc_raw(label(r[3], 'status'))}</span></td></tr>"
            for r in sec["rows"])
        cfg_html += (f'<div class="subsection-title">{esc(sec["title"])}</div><div class="table-container"><table class="pdf-table">'
                     f'<thead>{th("c.control", "c.how", "c.found", "c.status")}</thead><tbody>{rows}</tbody></table></div>')
    out.append(f'<section class="section" id="sec-5"><div class="section-title">{esc_raw(rt("s5.title"))}</div>'
               f'<p style="font-size:12.5px; color:var(--text-muted);">{esc_raw(rt("s5.intro"))}</p>{cfg_html}</section>')

    cards, summary_rows = "", ""
    for f in data["findings"]:
        sev_badge = f'<span class="badge {severity_class(f["severity"])}">{esc_raw(label(f["severity"], "severity"))}</span>'
        cvss = f" · CVSS {esc_raw(f['cvss'])}" if f.get("cvss") else ""
        rows = [("f.finding_id", f"<strong>{esc_raw(f['id'])}</strong>"), ("f.ftitle", f"<strong>{esc(f['title'])}</strong>"),
                ("f.cve", esc(f["cve"])), ("f.component", esc(f["component"])), ("f.description", esc(f["description"])),
                ("f.detection", esc(f["detection"])), ("f.evidence", f"<span style='white-space:pre-wrap;'>{esc(f['evidence'])}</span>"),
                ("f.severity", sev_badge + cvss), ("f.likelihood", esc(f["likelihood_impact"])), ("f.exploit", esc(f["exploit"])),
                ("f.fstatus", esc_raw(label(f["status"], "fstatus"))), ("f.recommendation", esc(f["recommendation"]))]
        body = "".join(f'<tr><td class="field-key">{esc_raw(rt(k))}</td><td>{v}</td></tr>' for k, v in rows)
        cards += (f'<div class="vuln-card" id="{esc_raw(f["id"])}"><table class="pdf-table"><thead><tr><th style="width:32%;">'
                  f'{esc_raw(rt("col.field"))}</th><th>{esc_raw(rt("col.value"))}</th></tr></thead><tbody>{body}</tbody></table></div>')
        summary_rows += (f"<tr><td style='font-weight:700;'><a href='#{esc_raw(f['id'])}' style='color:var(--accent); text-decoration:none;'>"
                         f"{esc_raw(f['id'])}</a></td><td>{esc(f['title'])}</td><td>{esc(f['component'])}</td><td>{sev_badge}</td>"
                         f"<td>{esc_raw(f.get('cvss') or '-')}</td><td>{esc_raw(label(f['status'], 'fstatus'))}</td>"
                         f"<td style='text-align:center; font-weight:700;'>{esc_raw(f.get('priority', '3'))}</td></tr>")
    out.append(f"""
    <section class="section" id="sec-6"><div class="section-title">{esc_raw(rt('s6.title'))}</div>
      {cards or f"<p style='color:var(--text-muted);'>{esc_raw(rt('s6.empty'))}</p>"}
      <div class="subsection-title">{esc_raw(rt('s6.summary'))}</div>
      <div class="table-container"><table class="pdf-table"><thead>{th('c.id', 'c.ftitle', 'c.component', 'c.severity', 'c.cvss', 'c.fstatus', 'c.priority')}</thead>
      <tbody>{summary_rows or empty_row(7, 's6.none')}</tbody></table></div>
    </section>""")

    counts = data["counts"]
    total = max(sum(counts.values()), 1)
    bars = "".join(
        f'<div class="sev-bar"><span>{esc_raw(label(s, "severity"))}</span><div class="sev-track"><div class="sev-fill" '
        f'style="width:{counts[s] * 100 / total:.0f}%; background:{SEVERITY_COLORS[s]};"></div></div><strong>{counts[s]}</strong></div>'
        for s in SEVERITIES)
    risk = overall_risk(counts)
    risk_html = (f'<span class="badge {severity_class(risk)}">{esc_raw(label(risk, "severity"))}</span>' if risk
                 else f'<span class="badge badge-pass">{esc_raw(rt("risk.none"))}</span>')
    out.append(f"""
    <section class="section" id="sec-7"><div class="section-title">{esc_raw(rt('s7.title'))}</div>
      <div class="risk-box">{esc_raw(rt('risk.overall'))}: {risk_html}</div>
      <div class="sev-bars">{bars}</div>
      <p style="margin-top:12px; line-height:1.6;">{esc(gv('summary'))}</p>
    </section>""")

    plan_rows = ""
    for f in sorted(data["findings"], key=lambda x: int(x["priority"]) if str(x.get("priority", "")).isdigit() else 9):
        plan_rows += (f"<tr><td style='text-align:center; font-weight:700;'>{esc_raw(f['priority'])}</td>"
                      f"<td style='font-weight:600;'><a href='#{esc_raw(f['id'])}' style='color:var(--accent); text-decoration:none;'>{esc_raw(f['id'])}</a></td>"
                      f"<td>{esc(f['action'])}</td><td>{esc(f['mitigation'])}</td><td>{esc(f['owner'])}</td><td>{esc(f['due_date'])}</td>"
                      f"<td>{esc_raw(label(f['effort'], 'effort'))}</td><td><span class='badge badge-partial'>{esc_raw(label(f['plan_status'], 'plan'))}</span></td></tr>")
    out.append(f"""
    <section class="section" id="sec-8"><div class="section-title">{esc_raw(rt('s8.title'))}</div>
      <p style="font-size:12.5px; color:var(--text-muted);">{esc_raw(rt('s8.intro'))}</p>
      <div class="table-container"><table class="pdf-table"><thead>{th('c.priority', 'c.related', 'c.action', 'c.mitigation', 'c.owner', 'c.due', 'c.effort', 'c.plan_status')}</thead>
      <tbody>{plan_rows or empty_row(8, 's8.empty')}</tbody></table></div>
    </section>""")

    tool_rows = "".join(f"<tr><td style='font-weight:600;'>{esc(r[0])}</td><td>{esc(r[1])}</td><td>{esc(r[2])}</td>"
                        f"<td class='mono'>{esc(r[3])}</td><td>{esc(r[4])}</td></tr>" for r in data["tools"])
    out.append(f"""
    <section class="section" id="sec-9"><div class="section-title">{esc_raw(rt('s9.title'))}</div>
      <div class="table-container"><table class="pdf-table"><thead>{th('c.tool', 'c.version', 'c.usage', 'c.command', 'c.datetime')}</thead>
      <tbody>{tool_rows or empty_row(5, 's9.empty')}</tbody></table></div>
    </section>""")

    annex_index, annex_bodies = "", ""
    for i, (name, raw, related) in enumerate(data["annexes"], 1):
        annex_index += f"<tr><td style='font-weight:700;'>{esc_raw(rt('annex.n', n=i))}</td><td>{esc_raw(name)}</td><td>{esc_raw(related)}</td></tr>"
        body = raw if len(raw) <= MAX_ANNEX_CHARS else raw[:MAX_ANNEX_CHARS] + "\n" + rt("annex.truncated")
        annex_bodies += (f'<details class="annex-details"><summary>{esc_raw(rt("annex.n", n=i))} · {esc_raw(name)}</summary>'
                         f'<pre>{html.escape(body)}</pre></details>')
    auditor, date = esc(gv("auditor")), esc(gv("date"))
    out.append(f"""
    <section class="section" id="sec-10"><div class="section-title">{esc_raw(rt('s10.title'))}</div>
      <div class="subsection-title">{esc_raw(rt('s10.index'))}</div>
      <div class="table-container"><table class="pdf-table"><thead>{th('c.annex', 'c.content', 'c.related_to')}</thead>
      <tbody>{annex_index or empty_row(3, 's10.empty')}</tbody></table></div>
      <div style="margin:20px 0;">{annex_bodies}</div>
      <div class="subsection-title">{esc_raw(rt('s10.versions'))}</div>
      <div class="table-container"><table class="pdf-table"><thead>{th('c.version', 'c.date', 'c.author', 'c.changes')}</thead><tbody>
        <tr><td>{esc(gv('version', 'V1.0'))}</td><td>{date}</td><td>{auditor}</td><td>{esc_raw(rt('ver.initial'))}</td></tr>
      </tbody></table></div>
      <div class="subsection-title">{esc_raw(rt('s10.signatures'))}</div>
      <div class="table-container"><table class="pdf-table"><thead>{th('c.sig_role', 'c.name', 'c.date', 'c.signature')}</thead><tbody>
        <tr><td class="field-key">{esc_raw(rt('sig.auditor'))}</td><td>{auditor}</td><td>{date}</td><td>{esc(gv('auditor_signature', gv('auditor')))}</td></tr>
        <tr><td class="field-key">{esc_raw(rt('sig.owner'))}</td><td>&nbsp;</td><td>&nbsp;</td><td>&nbsp;</td></tr>
        <tr><td class="field-key">{esc_raw(rt('sig.reviewer'))}</td><td>&nbsp;</td><td>&nbsp;</td><td>&nbsp;</td></tr>
      </tbody></table></div>
    </section>
    <footer class="report-footer">{esc_raw(rt('footer', version=VERSION, date=data['generated']))}</footer>
    </div></main>""")

    return f"""<!DOCTYPE html>
<html lang="{data['language']}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="generator" content="NetSpector {VERSION}">
  <title>{esc_raw(title)} - NetSpector</title>
  {'<link rel="icon" type="image/png" href="' + fav + '">' if fav else ''}
  <style>{CSS}</style>
</head>
<body>
{''.join(out)}
</body>
</html>
"""


def build_report(folder, overrides=None, output_path=None, verbose=False, show_secrets=False):
    """Convenience wrapper: returns (html, data)."""
    data = collect_report_data(folder, overrides, output_path, verbose, show_secrets)
    return render_report(data), data


# =============================================================================
# Exports (JSON / CSV)
# =============================================================================
FINDING_CSV_FIELDS = ("id", "title", "severity", "cvss", "cve", "component", "status", "priority", "due_date",
                      "owner", "effort", "description", "recommendation", "evidence", "detection", "source")


def export_json(data, path):
    """Write the report data as JSON (port tuples are converted to 'port/proto' strings)."""
    def clean(obj):
        if isinstance(obj, dict):
            return {(f"{k[0]}/{k[1]}" if isinstance(k, tuple) else str(k)): clean(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [clean(x) for x in obj]
        if isinstance(obj, set):
            return sorted(clean(x) for x in obj)
        return obj

    payload = {
        "generator": f"NetSpector {VERSION}", "generated": data["generated"], "language": data["language"],
        "mode": data["mode"], "general": data["general"], "severity_counts": data["counts"],
        "network": data["network"], "devices": data["devices"], "inventory": data["inventory"],
        "controls": data["controls"], "findings": data["findings"],
        "tools": [dict(zip(("tool", "version", "usage", "command", "datetime"), r)) for r in data["tools"]],
        "annexes": [{"name": n, "related_to": r, "characters": len(raw)} for n, raw, r in data["annexes"]],
    }
    Path(path).write_text(json.dumps(clean(payload), indent=2, ensure_ascii=False), encoding="utf-8")


def export_csv(data, path):
    """Write the findings as CSV (UTF-8 with BOM so Excel opens accents correctly)."""
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.DictWriter(fh, fieldnames=FINDING_CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for f in data["findings"]:
            writer.writerow({k: f.get(k, "") for k in FINDING_CSV_FIELDS})


def write_templates(folder):
    """Create the optional input templates in the report language (existing files are never overwritten)."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    for name, key in (("general.txt", "tpl.general"), ("controls.txt", "tpl.controls"), ("findings.txt", "tpl.findings")):
        target = folder / name
        if target.exists():
            print(t("init.skip", name=name))
            continue
        target.write_text(rt(key), encoding="utf-8")


# =============================================================================
# Self-update
# =============================================================================
def _parse_version(text):
    """'3.0.0', 'v3.0', '3.0.0rc1' -> comparable tuple (pre-releases sort before the final release)."""
    m = re.match(r"^\s*v?(\d+(?:\.\d+)*)(?:[-._]?(dev|a|alpha|b|beta|rc|post)[-._]?(\d*))?", text or "", re.I)
    if not m:
        return ((0,), 0, 0)
    parts = [int(p) for p in m.group(1).split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    rank = {"dev": -4, "a": -3, "alpha": -3, "b": -2, "beta": -2, "rc": -1, "post": 1}
    return (tuple(parts), rank.get((m.group(2) or "").lower(), 0), int(m.group(3) or 0))


def _extract_remote_version(text):
    m = re.search(r'^VERSION\s*=\s*["\']([^"\']+)["\']', text or "", re.M)
    return m.group(1).strip() if m else None


def _download(url, timeout=15):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": f"NetSpector-updater/{VERSION}", "Cache-Control": "no-cache"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _update_with_git(repo_dir, remote_version, verbose=False):
    """Return True/False when git ran, or None when git is not available."""
    cmd = ["git", "pull", "--ff-only"]
    print(t("upd.git_run", cmd=" ".join(cmd)))
    try:
        res = subprocess.run(cmd, cwd=repo_dir, capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        print(t("upd.timeout"))
        return False
    if verbose and res.stdout.strip():
        print(res.stdout.strip())
    if res.returncode == 0:
        print(t("upd.git_ok", version=remote_version))
        return True
    print(t("upd.git_fail", code=res.returncode, error=(res.stderr or res.stdout).strip()))
    print(t("upd.git_hint"))
    return False


def _replace_script(target, content, remote_version):
    """Replace the installed script with the downloaded one (.bak backup + atomic write)."""
    import shutil
    import stat
    import tempfile

    target = Path(target)
    try:
        mode = stat.S_IMODE(target.stat().st_mode)
        backup = target.with_name(target.name + ".bak")
        shutil.copy2(target, backup)
        print(t("upd.backup", path=backup))
        fd, tmp = tempfile.mkstemp(prefix=".netspector-", suffix=".tmp", dir=str(target.parent))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(content)
            os.chmod(tmp, mode)
            os.replace(tmp, target)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
    except OSError as e:
        print(t("upd.write_fail", path=target, error=e))
        if os.name != "nt":
            print(t("upd.write_hint"))
        return False
    print(t("upd.file_ok", version=remote_version, path=target))
    return True


def self_update(verbose=False):
    """
    Check GitHub for a newer NetSpector and update it:
      * running from a Git clone  -> git pull --ff-only (updates the whole repository);
      * otherwise (install.sh, ZIP) -> download netspector.py, validate it, keep a .bak copy and replace it atomically.
    """
    import urllib.error

    print("=" * 60)
    print(t("upd.title"))
    print("=" * 60)
    print(t("upd.checking"))
    try:
        content = _download(GITHUB_RAW_SCRIPT_URL)
    except urllib.error.HTTPError as e:
        print(t("upd.http_fail", code=e.code))
        return _update_failed()
    except (urllib.error.URLError, OSError) as e:
        reason = getattr(e, "reason", e)
        print(t("upd.timeout") if "timed out" in str(reason).lower() else t("upd.network", error=reason))
        return _update_failed()

    text = content.decode("utf-8", errors="replace")
    remote = _extract_remote_version(text)
    if not remote:
        print(t("upd.no_version"))
        return _update_failed()
    print(t("upd.current", version=VERSION))
    print(t("upd.latest", version=remote))

    local_v, remote_v = _parse_version(VERSION), _parse_version(remote)
    if remote_v == local_v:
        print(t("upd.up_to_date"))
        return True
    if remote_v < local_v:
        print(t("upd.newer_local"))
        return True

    print(t("upd.available", version=remote))
    script = Path(__file__).resolve()
    if (script.parent / ".git").exists():
        result = _update_with_git(script.parent, remote, verbose)
        if result is not None:
            return result or _update_failed()
        print(t("upd.git_missing"))

    print(t("upd.downloading"))
    try:
        compile(text, "netspector.py", "exec")
    except (SyntaxError, ValueError):
        print(t("upd.invalid_download"))
        return _update_failed()
    return _replace_script(script, content, remote) or _update_failed()


def _update_failed():
    print(t("upd.manual"))
    print(f"    {GITHUB_REPO_URL}")
    return False


# =============================================================================
# Interactive helpers
# =============================================================================
def satisfaction_survey():
    """Ask whether the tool was useful (only on a real terminal)."""
    if not is_interactive():
        return
    print("\n" + "=" * 60)
    print(t("survey.title"))
    print("=" * 60)
    try:
        answer = input(t("survey.question")).strip().lower()
        if answer in ("s", "si", "sí", "y", "yes"):
            print(t("survey.thanks1"))
            print(t("survey.thanks2"))
            print(f"    {GITHUB_REPO_URL}")
        elif answer in ("n", "no"):
            print(t("survey.sorry1"))
            print(t("survey.sorry2"))
            print(f"    {GITHUB_REPO_URL}/issues")
    except (KeyboardInterrupt, EOFError):
        pass
    print("=" * 60)


def ask_for_folder():
    """Pick the evidence folder with a native dialog (tkinter) or from the console."""
    print("=" * 60)
    print(t("folder.title"))
    print("=" * 60)
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        print(t("folder.opening"))
        chosen = filedialog.askdirectory(title=t("folder.dialog"))
        root.destroy()
        if chosen and Path(chosen).is_dir():
            return Path(chosen)
    except Exception:
        pass
    current = Path.cwd()
    print(t("folder.current", path=current))
    entry = input(t("folder.prompt")).strip()
    if not entry:
        return current
    p = Path(entry.strip("\"'"))
    if p.is_dir():
        return p
    print(t("folder.creating", path=p))
    p.mkdir(parents=True, exist_ok=True)
    return p


# =============================================================================
# Command line interface
# =============================================================================
LEGACY_FLAGS = {"-update": "--update", "-infra": "--infra"}


class _HelpFormatter(argparse.RawDescriptionHelpFormatter):
    def add_usage(self, usage, actions, groups, prefix=None):
        if prefix is None:
            prefix = t("arg.usage")
        return super().add_usage(usage, actions, groups, prefix)


class _TranslatedParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, t("arg.error", prog=self.prog, message=message))


def build_parser():
    ap = _TranslatedParser(
        prog="netspector", description=t("arg.description"), formatter_class=_HelpFormatter, add_help=False,
        epilog=f"""{t('arg.examples')}
  netspector -d ./evidence -o report.html -a "Jane Doe" -t "Internal network audit" -D
  netspector -d ./evidence --mode infra --report-lang es --json --csv
  netspector -d ./evidence --init
  netspector --set-lang es
  netspector --update
""")
    ap._positionals.title = t("arg.positionals")
    ap._optionals.title = t("arg.options")
    ap.add_argument("-h", "--help", action="help", help=t("help.help"))
    ap.add_argument("-d", "--dir", "--directorio", dest="folder", default=None, metavar="FOLDER", help=t("help.dir"))
    ap.add_argument("-o", "-e", "--output", "--salida", dest="output", default=None, metavar="FILE", help=t("help.output"))
    ap.add_argument("-a", "--auditor", dest="auditor", default=None, help=t("help.auditor"))
    ap.add_argument("-t", "-n", "--title", "--name", "--nombre", "--titulo", dest="title", default=None, help=t("help.title"))
    ap.add_argument("-c", "-i", "--code", "--codigo", dest="code", default=None, help=t("help.code"))
    ap.add_argument("-D", "-f", "--date", "--fecha", dest="date", nargs="?", const="AUTO", default=None, metavar="DATE", help=t("help.date"))
    ap.add_argument("-m", "--mode", "--modo", dest="mode", default="auto",
                    choices=["auto", "host", "infra", "equipo", "infraestructura"], help=t("help.mode"))
    ap.add_argument("--infra", dest="force_infra", action="store_true", help=t("help.infra"))
    ap.add_argument("--report-lang", choices=SUPPORTED_LANGUAGES, default=None, help=t("help.report_lang"))
    ap.add_argument("--json", nargs="?", const="AUTO", default=None, metavar="PATH", help=t("help.json"))
    ap.add_argument("--csv", nargs="?", const="AUTO", default=None, metavar="PATH", help=t("help.csv"))
    ap.add_argument("--show-secrets", action="store_true", help=t("help.show_secrets"))
    ap.add_argument("--init", action="store_true", help=t("help.init"))
    ap.add_argument("--no-open", dest="no_open", action="store_true", help=t("help.no_open"))
    ap.add_argument("--no-survey", dest="no_survey", action="store_true", help=t("help.no_survey"))
    ap.add_argument("-v", "--verbose", action="store_true", help=t("help.verbose"))
    ap.add_argument("--lang", choices=SUPPORTED_LANGUAGES, default=None, help=t("help.lang"))
    ap.add_argument("--set-lang", nargs="?", const="ask", choices=(*SUPPORTED_LANGUAGES, "ask"), default=None,
                    metavar="{en,es}", help=t("help.set_lang"))
    ap.add_argument("--update", action="store_true", help=t("help.update"))
    ap.add_argument("-V", "--version", action="version", version=f"NetSpector v{VERSION}", help=t("help.version"))
    return ap


def _pre_parse_language(argv):
    """Read --lang / --set-lang before building the (translated) parser."""
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--lang", default=None)
    pre.add_argument("--set-lang", nargs="?", const="ask", default=None)
    known, _ = pre.parse_known_args(argv)
    return known.lang, known.set_lang


def _sibling(path, suffix):
    return Path(path).with_suffix(suffix)


def main(argv=None):
    argv = [LEGACY_FLAGS.get(a, a) for a in (sys.argv[1:] if argv is None else argv)]

    cli_lang, set_lang = _pre_parse_language(argv)
    resolve_language(cli_lang if cli_lang in SUPPORTED_LANGUAGES else None, allow_prompt=set_lang is None)
    ap = build_parser()
    args = ap.parse_args(argv)

    if args.set_lang:
        if args.set_lang == "ask":
            prompt_and_save_language(default=get_language())
        else:
            set_language(args.set_lang)
            try:
                save_language(args.set_lang)
                print(t("lang.saved", name=LANGUAGE_NAMES[args.set_lang]))
            except OSError as e:
                print(t("lang.save_failed", error=e))
                return 1
        return 0

    if args.update:
        return 0 if self_update(verbose=args.verbose) else 1

    folder = Path(args.folder) if args.folder else ask_for_folder()

    if args.init:
        set_report_language(args.report_lang or get_language())
        try:
            write_templates(folder)
            print(t("init.ok", path=folder.resolve()))
        except PermissionError:
            sys.exit(t("init.perm", path=folder))
        except OSError as e:
            sys.exit(t("init.os", path=folder, error=e))
        return 0

    if not folder.exists():
        sys.exit(t("err.folder_missing", path=folder))
    if not folder.is_dir():
        sys.exit(t("err.not_dir", path=folder))
    if args.verbose:
        print(t("v.folder", path=folder.resolve()))

    if args.output:
        out = Path(args.output)
        output = out if (out.is_absolute() or len(out.parts) > 1) else folder / out
    else:
        output = folder / "report.html"
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
    except PermissionError:
        sys.exit(t("err.out_perm", path=output.parent))
    except OSError as e:
        sys.exit(t("err.out_os", path=output.parent, error=e))
    if args.verbose:
        print(t("v.output", path=output.resolve()))

    overrides = {"auditor": args.auditor, "title": args.title, "date": args.date, "code": args.code,
                 "mode": "infra" if args.force_infra else args.mode, "report_lang": args.report_lang}
    try:
        html_text, data = build_report(folder, overrides, output, verbose=args.verbose, show_secrets=args.show_secrets)
    except Exception as e:
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(t("err.process", error=e))

    exports = []
    for flag, suffix, writer, key in ((args.json, ".json", export_json, "done.json"), (args.csv, ".csv", export_csv, "done.csv")):
        if flag:
            exports.append((Path(flag) if flag != "AUTO" else _sibling(output, suffix), writer, key))
    try:
        output.write_text(html_text, encoding="utf-8")
        for path, writer, _ in exports:
            writer(data, path)
    except PermissionError as e:
        sys.exit(t("err.write_perm", path=getattr(e, "filename", output)))
    except OSError as e:
        sys.exit(t("err.write_os", path=getattr(e, "filename", output), error=e))

    c = data["counts"]
    print("\n" + "=" * 60)
    print(t("done.title"))
    print("=" * 60)
    print(t("done.folder", path=folder.resolve()))
    print(t("done.file", path=output.resolve()))
    for path, _, key in exports:
        print(t(key, path=path.resolve()))
    print(t("done.findings", total=sum(c.values()), c=c["Critical"], h=c["High"], m=c["Medium"], l=c["Low"], i=c["Info"]))
    if args.title:
        print(t("done.name", name=args.title))
    if args.auditor:
        print(t("done.auditor", name=args.auditor))
    print("=" * 60)

    if not args.no_open:
        try:
            import webbrowser
            webbrowser.open(output.resolve().as_uri())
        except Exception:
            pass
    if not args.no_survey:
        satisfaction_survey()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print(t("main.cancelled"), file=sys.stderr)
        sys.exit(130)
    except SystemExit:
        raise
    except Exception as e:
        print(t("main.critical", error=e), file=sys.stderr)
        if "-v" in sys.argv or "--verbose" in sys.argv:
            import traceback
            traceback.print_exc()
        else:
            print(t("main.verbose_hint"), file=sys.stderr)
        sys.exit(1)

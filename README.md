<p align="center">
  <img src="Logo/logo_main_dark.png" alt="NetSpector logo" width="380">
</p>

<h1 align="center">NetSpector</h1>

<p align="center">
  <strong>Turn raw security-tool output into a complete, professional audit report — offline, in seconds.</strong>
</p>

<p align="center">
  <a href="https://github.com/tokaiteio1993-1988/NetSpector/releases"><img src="https://img.shields.io/badge/version-3.0.0-blue?style=flat-square" alt="Version"></a>
  <a href="https://github.com/tokaiteio1993-1988/NetSpector/actions/workflows/ci.yml"><img src="https://github.com/tokaiteio1993-1988/NetSpector/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.8%2B-blue?style=flat-square&logo=python&logoColor=white" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/dependencies-none-success?style=flat-square" alt="No dependencies">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="MIT License"></a>
  <a href="NetSpector.html"><img src="https://img.shields.io/badge/web_app-no_Python_needed-success?style=flat-square&logo=html5&logoColor=white" alt="Web app"></a>
</p>

<p align="center">
  English · <a href="README.es.md">Español</a>
</p>

---

NetSpector reads the files you already produce during an assessment — **Nmap** (text, grepable or XML, including NSE scripts), **Netdiscover / arp-scan**, **ss / netstat**, **THC-Hydra**, **OWASP ZAP**, **Burp Suite** and common **Linux configuration dumps** — and builds a self-contained HTML report that follows a 10-section technical audit template: scope, asset identification, network topology map, service inventory, configuration review, vulnerability cards, executive summary, remediation plan, methodology and annexes.

It ships in two flavours that produce the same report:

| | Python CLI (`netspector.py`) | Web app (`NetSpector.html`) |
|---|---|---|
| Requirements | Python 3.8+ (standard library only) | Any modern browser — nothing to install |
| Best for | Automation, scripting, Kali / Linux | Windows users without Python, quick edits |
| Output | HTML report + JSON + CSV | Editable report, HTML, PDF, JSON, CSV |
| Languages | English / Spanish (console and report) | English / Spanish (interface and report) |

Everything runs locally: **no evidence ever leaves your machine**.

## Highlights

- **Three audit modes** — single host, network infrastructure (multi-host + SVG topology map) and web application — selected automatically from the evidence.
- **Evidence-based configuration review** — controls are marked *Pass* / *Fail* only when the matching command output is present (`sshd_config`, `login.defs`, `ufw` / `iptables`, `apt list --upgradable`, `timedatectl`, `auditd`, `sudo` group, world-writable files…). Everything else stays *Not verified*: NetSpector never invents compliance.
- **Automatic findings** with CVE / CWE and CVSS:
  - Nmap NSE: `vulners` (CVEs + CVSS + public exploits), `vuln` scripts (`State: VULNERABLE`), anonymous FTP, weak TLS, SMB signing, CSRF, cookie flags, directory listing, risky HTTP methods, internal IP disclosure.
  - THC-Hydra: valid credentials become a *Critical* finding (passwords are masked in the report unless you pass `--show-secrets`).
  - OWASP ZAP and Burp Suite: alerts are de-duplicated across URLs and tools and mapped to the web security controls.
  - Infrastructure: plain-HTTP management panels, version banners, clear-text/VoIP ports and Proxy ARP anomalies.
- **Smart network consolidation** — merges Netdiscover with any number of Nmap scans, infers each host's role from its ports (domain controller, database, web, gateway…) and collapses Proxy ARP "ghost" hosts.
- **Remediation plan with deadlines** derived from severity (Critical 7 days, High 30, Medium 90, Low 180).
- **Bilingual** — console, help and report in English or Spanish.
- **Exports** — JSON (full data) and CSV (findings, Excel-friendly) for ticketing systems or dashboards.
- **Self-update** — `netspector --update` checks GitHub and updates via `git pull` or a verified file download.
- **Print-ready** — dark/light aware, prints cleanly to PDF.

## Quick start

### Option A — Web app (no installation)

1. Download or clone the repository.
2. Open **`NetSpector.html`** in Chrome, Edge, Firefox or Brave.
3. Click **Select folder** (or drag & drop your evidence files).
4. Review and edit any highlighted cell, then **Export PDF** or **Save HTML**.

### Option B — Python CLI

```bash
git clone https://github.com/tokaiteio1993-1988/NetSpector.git
cd NetSpector
python netspector.py -d ./evidence -a "Jane Doe" -t "Internal network audit" -D
```

The report is written to `./evidence/report.html` and opened in your browser.
Run without arguments (or double-click `generate_report.py` / `generate_report.bat`) to pick the folder with a dialog.

### Option C — Install as a command (Linux / macOS)

```bash
./install.sh               # current user  (~/.local/bin/netspector)
sudo ./install.sh --system # all users     (/usr/local/bin/netspector)
./install.sh --uninstall
```

## Usage

```text
netspector -d FOLDER [-o FILE] [-a AUDITOR] [-t TITLE] [-c CODE] [-D [DATE]] [-m auto|host|infra]
           [--report-lang en|es] [--json [PATH]] [--csv [PATH]] [--show-secrets]
           [--init] [--no-open] [--no-survey] [-v] [--lang en|es] [--set-lang [en|es]] [--update] [-V]
```

| Option | Description |
|---|---|
| `-d, --dir FOLDER` | Evidence folder (tool outputs). Without it a folder picker opens. |
| `-o, --output FILE` | Output HTML file (default `FOLDER/report.html`). A bare file name is created inside the folder. |
| `-a, --auditor NAME` | Auditor name (auditor and signature fields). |
| `-t, --title TITLE` | Audit name / report title. |
| `-c, --code CODE` | Report code. Default: `AUD-YYYY-MM-DD-N`, auto-incremented per day. |
| `-D, --date [DATE]` | Set every date field to today (or to `DATE`). |
| `-m, --mode MODE` | `auto` (default), `host` or `infra`. `--infra` is a shortcut. |
| `--report-lang en\|es` | Report language (default: `language` in `general.txt`, otherwise the console language). |
| `--json [PATH]` / `--csv [PATH]` | Also export the data as JSON / the findings as CSV (default: next to the HTML). |
| `--show-secrets` | Show cracked passwords in clear text (masked by default). |
| `--init` | Create `general.txt`, `controls.txt` and `findings.txt` templates in the folder. |
| `--no-open` / `--no-survey` | Don't open the browser / skip the feedback prompt (useful in scripts and CI). |
| `-v, --verbose` | Show the analysis step by step. |
| `--lang en\|es` | Console language for this run. |
| `--set-lang [en\|es]` | Save the default console language (asks if no value is given). |
| `--update` | Update NetSpector from GitHub. |
| `-V, --version` | Show the installed version. |

Legacy 2.x options (`--directorio`, `-e/--salida`, `-n/--nombre`, `-f/--fecha`, `--modo equipo`, `-update`, `-infra`) still work.

### Examples

```bash
# Network audit, Spanish report, JSON + CSV exports, no browser
python netspector.py -d ./lan --mode infra --report-lang es --json --csv --no-open

# Start a new engagement with editable templates
python netspector.py -d ./client-x --init
```

## Supported evidence

Drop the files in one folder; NetSpector detects each one by content (not only by name).

| Evidence | Typical command / source | What is extracted |
|---|---|---|
| Nmap text (`*.txt`, `*.nmap`) | `nmap -sV -O -sC --script vulners <target> -oN nmap.txt` | Hosts, MAC/vendor, OS, ports, versions, NSE findings |
| Nmap XML | `nmap -sV -oX nmap.xml <target>` | Same as above, parsed as XML |
| Nmap grepable | `nmap -oG nmap.gnmap` | Hosts and open ports |
| Netdiscover / arp-scan | `netdiscover -r 192.168.1.0/24 -P > netdiscover.txt` | Live hosts, MAC, vendor, Proxy ARP detection |
| ss / netstat | `ss -tulpn > ss.txt` | Listening sockets, process, localhost vs network |
| THC-Hydra | `hydra ... -o hydra.txt` (or console output) | Target, tries, valid credentials |
| OWASP ZAP | Report → XML / JSON / HTML / Markdown | Alerts, risk, confidence, CWE, URLs, evidence |
| Burp Suite | Issues → Report (XML / HTML) | Issues, severity, confidence, CWE, remediation |
| SSH config | `cat /etc/ssh/sshd_config > sshd_config.txt` | `PermitRootLogin`, `PasswordAuthentication` |
| Password policy | `cat /etc/login.defs > login_defs.txt` | `PASS_MAX_DAYS`, `PASS_MIN_DAYS`, `PASS_WARN_AGE` |
| Firewall | `ufw status verbose` / `iptables -L -n` | Active / default policy |
| Pending updates | `apt list --upgradable > apt_upgradable.txt` | Pending and security updates |
| Time sync / audit | `timedatectl`, `systemctl status auditd` | NTP synchronization, auditd running |
| Privileged users | `getent group sudo > sudo.txt` | Members of `sudo` / `wheel` |
| World-writable files | `find / -xdev -type f -perm -0002 > world_writable.txt` | Number of files |
| System info | `hostname`, `uname -a`, `/etc/os-release` | Hostname, kernel, distribution |
| Anything else | `*.txt`, `*.log`, `*.out`, `*.md` | Attached to the annex index |

### Optional input files

| File | Purpose |
|---|---|
| `general.txt` | Report metadata (`title`, `code`, `date`, `auditor`, `requester`, `asset`, `scope`…), `language`, `mode`, `network_notes`, `auto_findings: no`. |
| `findings.txt` | Manual findings (`title`, `severity`, `cvss`, `cve`, `component`, `description`, `recommendation`…), blocks separated by `---`. Added to the automatic findings. |
| `controls.txt` | Your own section 5 checklist (`[Section]` + `control \| how \| value \| status`). Replaces the automatic controls. |
| `services.txt` | `port/proto \| required? \| notes` to annotate the service inventory. |
| `tools.txt` | `tool \| version \| usage \| command \| date` to replace the detected tool list. |

Run `netspector -d FOLDER --init` to get commented templates. Spanish key names and the 2.x file names (`hallazgos.txt`, `controles.txt`, `servicios.txt`, `herramientas.txt`) are still accepted.

## Report structure

1. General information · 2. Scope and authorization · 3. Asset identification (3.1 topology map, 3.2 host inventory, 3.3 network notes) · 4. Services and ports · 5. Configuration review · 6. Vulnerabilities (one card per finding + summary) · 7. Executive summary and overall risk · 8. Remediation plan · 9. Methodology and tools · 10. Annexes, version history and signatures.

## Language

The first time you run the CLI in a terminal it asks for your language and remembers it. Resolution order: `--lang` → `NETSPECTOR_LANG` environment variable → saved preference (`netspector --set-lang`) → first-run prompt → operating-system language.
The report language follows the console language unless you set `--report-lang` or `language:` in `general.txt`. The web app has an EN/ES selector in the toolbar.

## Updating

```bash
netspector --update
```

NetSpector compares its version with the one published on GitHub and only updates when a newer one exists: inside a Git clone it runs `git pull --ff-only`; otherwise it downloads `netspector.py`, validates it, keeps a `.bak` copy and replaces the file atomically.

## Privacy and responsible use

- All processing is local; the web app never uploads files.
- Cracked passwords are masked in the report and annexes unless `--show-secrets` is used.
- The `.gitignore` blocks evidence and generated reports by default — never commit client data.
- Use NetSpector only on systems you are **authorized** to assess.

## Development

```bash
python -m pip install pytest
python -m pytest                 # 40+ tests with synthetic evidence in tests/fixtures
python tools/build_webapp.py     # rebuild NetSpector.html after changing webapp/ or report texts
```

```text
NetSpector/
├── netspector.py            # CLI and analysis engine (single file, standard library only)
├── NetSpector.html          # Offline web app (GENERATED by tools/build_webapp.py)
├── webapp/                  # Web app sources: template.html + app_*.js
├── tools/build_webapp.py    # Builds NetSpector.html, sharing report texts with netspector.py
├── tests/                   # pytest suite + synthetic fixtures
├── generate_report.py/.bat  # Double-click launchers (Windows .bat falls back to the web app)
├── install.sh               # Linux/macOS installer
├── Logo/                    # Logos and icons
└── .github/workflows/ci.yml # Tests on Linux and Windows, Python 3.8–3.13
```

The report texts live in `REPORT_TEXT` inside `netspector.py` (English and Spanish); the web app reuses them at build time, so both always say the same thing. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [CHANGELOG](CHANGELOG.md).

## Upgrading from 2.x

- The default output file is now `report.html`; the launcher is `generate_report.py` / `generate_report.bat`.
- Logo files were renamed (`logo_main_dark.png`, `icon_dark.png`…); old names are still found.
- The automatic configuration review no longer marks unverified controls as compliant.
- Findings from `findings.txt` / `hallazgos.txt` are now **added** to the automatic findings (set `auto_findings: no` in `general.txt` for the old behaviour).

## Feedback

Questions, bugs or ideas: [open an issue](https://github.com/tokaiteio1993-1988/NetSpector/issues). If NetSpector saves you time, a ⭐ helps others find it.

## License

[MIT](LICENSE)

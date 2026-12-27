<p align="center">
  <img src="Logo/logo_main_dark.png" alt="Logo de NetSpector" width="380">
</p>

<h1 align="center">NetSpector</h1>

<p align="center">
  <strong>Convierte la salida de tus herramientas de seguridad en un informe de auditoría completo y profesional, sin conexión y en segundos.</strong>
</p>

<p align="center">
  <a href="README.md">English</a> · Español
</p>

---

NetSpector lee los ficheros que ya generas durante una auditoría —**Nmap** (texto, grepable o XML, con scripts NSE), **Netdiscover / arp-scan**, **ss / netstat**, **THC-Hydra**, **OWASP ZAP**, **Burp Suite** y volcados de **configuración Linux**— y crea un informe HTML autónomo con una plantilla técnica de 10 secciones: alcance, identificación del activo, mapa de topología de red, inventario de servicios, revisión de configuración, fichas de vulnerabilidad, resumen ejecutivo, plan de remediación, metodología y anexos.

Hay dos versiones que generan el mismo informe:

- **CLI de Python (`netspector.py`)**: Python 3.8+ sin dependencias. Ideal para automatizar y para Kali/Linux. Exporta HTML, JSON y CSV.
- **Web app (`NetSpector.html`)**: se abre en el navegador, sin instalar nada. Informe editable, exportación a PDF, HTML, JSON y CSV.

Ambas en **inglés o español**. Todo se procesa en local: **ninguna evidencia sale de tu equipo**.

## Lo más destacado

- **Tres modos**: equipo único, infraestructura de red (multi-equipo + mapa SVG) y aplicación web; se eligen solos según las evidencias.
- **Revisión de configuración basada en evidencias**: un control solo sale *Cumple* / *No cumple* si está la salida del comando correspondiente (`sshd_config`, `login.defs`, `ufw`/`iptables`, `apt list --upgradable`, `timedatectl`, `auditd`, grupo `sudo`, ficheros con escritura global…). El resto queda *No verificado*: NetSpector nunca se inventa el cumplimiento.
- **Hallazgos automáticos** con CVE/CWE y CVSS: scripts NSE (`vulners`, `vuln`, FTP anónimo, TLS débil, firma SMB, CSRF, cookies, listado de directorios…), credenciales de THC-Hydra (contraseñas enmascaradas salvo `--show-secrets`), alertas de ZAP/Burp agrupadas y anomalías de red (HTTP sin cifrar, banners, Proxy ARP).
- **Consolidación de red inteligente**: une Netdiscover con varios Nmap, deduce el rol de cada equipo por sus puertos y agrupa los equipos "fantasma" de Proxy ARP.
- **Plan de remediación con plazos** según severidad (Crítica 7 días, Alta 30, Media 90, Baja 180).
- **Exportación JSON y CSV** y **auto-actualización** con `--update`.

## Inicio rápido

**Web app:** abre `NetSpector.html`, pulsa **Seleccionar carpeta** (o arrastra los ficheros), revisa/edita y **Exportar PDF** o **Guardar HTML**.

**Python:**

```bash
git clone https://github.com/tokaiteio1993-1988/NetSpector.git
cd NetSpector
python netspector.py -d ./evidencias -a "Ana López" -t "Auditoría de red interna" -D --report-lang es
```

**Instalar como comando (Linux/macOS):** `./install.sh` (usuario) o `sudo ./install.sh --system`.

## Opciones principales

| Opción | Descripción |
|---|---|
| `-d, --dir CARPETA` | Carpeta de evidencias (sin ella se abre un selector). |
| `-o, --output FICHERO` | HTML de salida (por defecto `CARPETA/report.html`). |
| `-a`, `-t`, `-c`, `-D` | Auditor, título, código de informe y fecha de hoy. |
| `-m, --mode` | `auto`, `host` o `infra`. |
| `--report-lang en\|es` | Idioma del informe. |
| `--json` / `--csv` | Exporta datos en JSON / hallazgos en CSV. |
| `--show-secrets` | Muestra en claro las contraseñas descubiertas. |
| `--init` | Crea plantillas `general.txt`, `controls.txt` y `findings.txt`. |
| `--lang`, `--set-lang` | Idioma de la consola (para esta ejecución / guardado). |
| `--update` | Actualiza NetSpector desde GitHub. |

Las opciones de la versión 2.x (`--directorio`, `-e`, `-n`, `-f`, `--modo equipo`, `-update`) siguen funcionando, igual que los ficheros `hallazgos.txt`, `controles.txt`, `servicios.txt` y `herramientas.txt` y las claves en español de `general.txt`.

## Idioma

La primera vez que ejecutas la CLI te pregunta el idioma y lo recuerda. Orden: `--lang` → variable `NETSPECTOR_LANG` → preferencia guardada (`--set-lang`) → pregunta inicial → idioma del sistema. El informe usa el idioma de la consola salvo que indiques `--report-lang` o `language:` en `general.txt`. La web app tiene un selector EN/ES.

## Privacidad y uso responsable

Todo se procesa en local, las contraseñas se enmascaran y el `.gitignore` bloquea evidencias e informes. Usa NetSpector solo en sistemas que tengas **autorización** para auditar.

La documentación completa (evidencias soportadas, ficheros de entrada, desarrollo y migración desde 2.x) está en el [README en inglés](README.md).

## Licencia

[MIT](LICENSE)

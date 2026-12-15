<p align="center">
  <img src="Logo/1_logo_principal_fondo_oscuro.png" alt="NetSpector Logo" width="380">
</p>

<h1 align="center"> NetSpector - Suite de Auditoría de Seguridad Técnica</h1>

<p align="center">
  <a href="https://github.com/tokaiteio1993-1988/NetSpector/releases"><img src="https://img.shields.io/badge/version-2.4.0-blue?style=flat-square" alt="Versión"></a>
  <a href="https://github.com/tokaiteio1993-1988/NetSpector/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="Licencia"></a>
  <a href="NetSpector.html"><img src="https://img.shields.io/badge/App_Web-Sin_Python-success?style=flat-square&logo=html5" alt="Web App"></a>
</p>
  
> **Generador y editor interactivo de informes de auditoría de seguridad (Equipo Único, Infraestructura de Red y Auditoría Web con OWASP ZAP y Burp Suite) conforme a la plantilla oficial de 10 secciones.**  
> Funciona tanto en **Navegador Web directo (sin necesidad de tener Python instalado)** como mediante **Script de Python**.

---

## 1. Uso en Navegador Web (Sin necesidad de Python)

Si estás en Windows y no tienes Python instalado:

1. **Abre directamente [`NetSpector.html`](NetSpector.html)** con Google Chrome, Microsoft Edge, Brave o Firefox.
2. Pulsa en **"Seleccionar Carpeta"** (o arrastra y suelta tu carpeta / archivos en la pantalla).
3. **Mete en esa carpeta todos los archivos de resultados** que saques de la máquina, aplicación web o infraestructura (`netdiscover.txt`, `nmap.txt`, reportes de **OWASP ZAP (ZAPROXY)** y **Burp Suite** en `.xml`, `.json`, `.html`, `.md` o `.txt`, `ss.txt`, `hostname.txt`, permisos, etc.).
4. NetSpector leerá los archivos automáticamente, detectará si se trata de un equipo individual, un servidor web o una infraestructura completa, generará la **Topografía de Red**, evaluará los controles web y de sistema, consolidará las vulnerabilidades (`VUL-01`, `VUL-02`...) y rellenará las 10 secciones del informe oficial.
5. **Modo Equipo / Modo Infraestructura:** Se activa automáticamente al detectar ficheros `netdiscover` o múltiples equipos en `nmap`, y también puedes alternarlo manualmente en cualquier momento desde el botón **"Modo: Equipo / Modo: Infraestructura"** de la barra superior.
6. **Modo Oscuro:** Dispone de un botón en la barra superior ("Modo Oscuro" / "Modo Claro") que guarda tu preferencia automáticamente.
7. Puedes **hacer clic en cualquier celda para editar el texto** en vivo si necesitas ajustar algo.
8. Pulsa **"Exportar a PDF"** para imprimirlo o guardarlo como documento PDF formal, o **"Guardar HTML"** para tener el informe interactivo autocontenido.
9. **Encuesta integrada:** Al final del documento dispones de una encuesta rápida de satisfacción.

---

## 2. Uso mediante Script de Python

Puedes ejecutar el script con los parámetros que necesites:

```bash
python netspector.py -d ./carpeta_auditoria -e informe_final.html -a "Nombre del Auditor" -f -n "Auditoría de Infraestructura" -c "AUD-2026-01" -m infra
```

### Parámetros soportados:

| Parámetro | Descripción |
|---|---|
| `-d <ruta>` | **Directorio** de trabajo donde se encuentran los archivos `.txt` de resultados. |
| `-e <salida.html>` | **Nombre o ruta completa** del archivo HTML de salida donde guardar el informe. |
| `-a <nombre>` | **Nombre del auditor** (se asigna a los campos de Auditor, Autor y Firmas). |
| `-f [fecha]` | **Fecha automática:** pone automáticamente la fecha actual (o la indicada) en todos los campos de fecha del informe. |
| `-n <nombre>` | **Nombre de la auditoría** (se coloca en el título del informe y encabezado). |
| `-c <código>` *(o `-i`, `--num`)* | **Número de informe:** si introduces un código personalizado, se usa ese; si no se indica, se genera automáticamente como `AUD-YYYY-MM-DD-0` (incrementando el secuencial `-1`, `-2`... si se generan varios el mismo día). |
| `-m <modo>` | **Modo del informe:** `auto` (por defecto, detecta si hay varios hosts o netdiscover), `equipo` (vista individual) o `infra` (modo infraestructura con topografía de red). |
| `--infra, -infra` | **Fuerza el Modo Infraestructura de Red** directamente desde consola. |
| `-v, --verbose` | **Modo detallado (verbose):** muestra en consola paso a paso el análisis de archivos, equipos, sockets y puertos detectados. |
| `--version` | **Muestra la versión instalada** de NetSpector. |
| `-update, --update` | **Actualiza NetSpector** automáticamente a la última versión disponible desde GitHub. |

> **Nota:** Si ejecutas `python netspector.py` o `python generar_informe.py` sin parámetros, se abrirá un selector de carpetas gráfico para que elijas cómodamente el directorio de trabajo. Al terminar la generación, el script incluye una encuesta rápida interactiva por consola.

---

## 3. Estructura Oficial del Informe (10 Secciones)

El formato generado reproduce fielmente el modelo oficial de auditoría técnica:

1. **Datos generales del informe**: Título, código/referencia, fecha, auditor, solicitante, versión/estado y confidencialidad.
2. **Alcance y autorización**: Activo evaluado, fuera de alcance, tipo de análisis (caja blanca/negra/gris) y autorización.
3. **Identificación del equipo / infraestructura**:
   - Datos identificativos del sistema o del segmento de red auditado.
   - **3.1 Topografía de la infraestructura (Mapa de Red):** Diagrama vectorial SVG interactivo e imprimible con el bus de red, segmento/subred y tarjetas técnicas de cada equipo activo (rol deducido, IP, hostname/fabricante, MAC, SO y puertos), con agrupación automática de rangos Proxy ARP / Multi-IP.
   - **3.2 Inventario de equipos descubiertos:** Tabla consolidada unificando los hallazgos de `netdiscover` y `nmap` (IP, MAC, Fabricante/Vendor, Hostname, Sistema Operativo, Rol inferido, resumen de puertos abiertos y observaciones por activo).
   - **3.3 Observaciones de la infraestructura y anomalías de red:** Bloque técnico editable para documentar anomalías de capa 2 (Proxy ARP, Client Isolation, respuestas ambiguas de portales cautivos o cortafuegos intermedios), pre-rellenado automáticamente cuando se detectan en los escaneos.
4. **Inventario de servicios y puertos**: Cruce inteligente de puertos abiertos, equipo/IP al que pertenece cada puerto (en modo infraestructura), servicio, versión, proceso/usuario (`sshd/root`, etc.), accesibilidad (`Solo localhost` vs `Red local`), necesidad y observaciones.
5. **Revisión de configuración**:
   - `5.1 Cuentas y autenticación` (acceso root SSH, caducidad de contraseñas, shadow, sudoers, MFA en PAM).
   - `5.2 Red y cortafuegos` (política UFW/iptables, servicios en escucha, reenvío IPv4/IPv6).
   - `5.3 Sistema de archivos y permisos` (permisos de /etc/shadow, ficheros con escritura global, opciones de montaje).
   - `5.4 Actualizaciones y parches` (paquetes actualizables, unattended-upgrades).
   - `5.5 Registro, auditoría y copias de seguridad` (auditd, logs centralizados, NTP/timedatectl, backups).
   - `5.6 Seguridad del servidor y aplicación web` (evaluada dinámicamente a partir de **OWASP ZAP** y **Burp Suite**: ocultación de versión `Server` / `X-Powered-By`, HTTPS/TLS y HSTS, cabeceras CSP / X-Frame-Options / X-Content-Type-Options, cookies `HttpOnly` / `Secure` / `SameSite`, Anti-CSRF y protección frente a inyecciones SQLi/XSS).
6. **Vulnerabilidades detectadas**:
   - Fichas individuales por hallazgo (`VUL-01`, `VUL-02`, etc.) generadas automáticamente a partir de los reportes de **OWASP ZAP (ZAPROXY)**, **Burp Suite**, análisis de red o `hallazgos.txt`, incluyendo CWE/CVE, endpoints/parámetros afectados, descripción limpia, detección, evidencia, severidad, impacto, exploit, estado y recomendación.
   - Tabla resumen de vulnerabilidades ordenada por severidad y prioridad de corrección.
7. **Resumen ejecutivo y valoración global**: Matriz de severidades (Crítica, Alta, Media, Baja, Informativa) y resumen narrativo adaptado tanto a sistema/red como a auditoría web.
8. **Plan de remediación y recomendaciones**: Tabla priorizada con acción recomendada, mitigación temporal (WAF, cabeceras, ACLs), responsable, fecha límite, esfuerzo y estado.
9. **Metodología y herramientas utilizadas**: Herramientas, versiones, uso, comandos/perfiles ejecutados y marcas de tiempo (autocompletadas para `OWASP ZAP`, `Burp Suite`, `Netdiscover`, `Nmap` y `ss`).
10. **Anexos, evidencias y firmas**: Índice de anexos, visores colapsables con la salida íntegra de cada comando/fichero, control de versiones y bloque de firmas formales.

---

## 4. Archivos que puedes meter en tu carpeta de trabajo

Simplemente guarda en tu carpeta las salidas de los comandos o los reportes exportados de tus herramientas. NetSpector detecta automáticamente el formato y contenido de todos los archivos:

| Archivo o contenido | Comando / Origen habitual | Qué se extrae y adapta automáticamente |
|---|---|---|
| **Reportes OWASP ZAP (`*zap*.xml`, `.json`, `.html`, `.md`, `.txt`)** | `OWASP ZAP -> Report -> Generate Report (XML / JSON / HTML / MD)` | Sitios y puertos web auditados, alertas agrupadas por vulnerabilidad, severidad (`Crítica` a `Informativa`), `CWE`, endpoints/parámetros, evidencias, soluciones, evaluación automática de la **Sección 5.6** y fichas de las **Secciones 6, 7 y 8** |
| **Reportes Burp Suite (`*burp*.xml`, `.html`, `.txt`, `.md`)** | `Burp Suite -> Issues -> Report selected issues (XML / HTML)` | Hosts e IPs objetivo, vulnerabilidades web (`High`, `Medium`, `Low`, `Information`), confianza (`Certain`, `Firm`, `Tentative`), `CWE`, descripción técnica, remediación y cruce con controles web |
| `netdiscover*.txt` | `netdiscover -r 192.168.1.0/24 -P > netdiscover.txt` | Equipos activos en capa 2 (ARP), direcciones IP, direcciones MAC, fabricante (Vendor), detección de Proxy ARP y rango de red |
| `nmap_red*.txt` | `nmap -sn 192.168.1.0/24` o `nmap -sV 192.168.1.0/24` | Múltiples hosts activos de toda la subred, hostnames, MACs, sistemas operativos y puertos abiertos |
| `nmap_<equipo>*.txt` | `nmap -sV -O -p- <IP>` (uno por máquina) | Puertos, servicios, versiones detalladas y SO de cada equipo concreto (se fusiona por IP con el resto de escaneos) |
| `ss*.txt` / `netstat*.txt` | `ss -tulpn` o `netstat -tulpn` | Procesos, usuarios (`root`, `www-data`), puertos locales vs red |
| `hostname.txt` / `uname.txt` | `hostname`, `uname -a`, `/etc/issue` | Nombre de host, kernel y distribución Linux |
| `ficheros_escritura.txt` | `find / -xdev -type f -perm -0002` | Lista de ficheros con permisos de escritura global |
| `login_defs.txt` | `cat /etc/login.defs` | Directivas `PASS_MAX_DAYS`, `PASS_MIN_DAYS`, `PASS_WARN_AGE` |
| `general.txt` *(opcional)* | Notas del auditor | Sobrescribe datos generales, alcance, modo (`modo: infra`), `observaciones_red` o firmas |
| `hallazgos.txt` *(opcional)* | Vulnerabilidades específicas | Define o añade fichas personalizadas adicionales con campos CVE y remediación |
| `controles.txt` *(opcional)* | Listado de verificaciones | Modifica o añade verificaciones específicas para la sección 5 |
| `*.txt` / `*.log` / `*.out` | Cualquier otro resultado de auditoría | Se adjunta automáticamente al **Índice de Anexos y Evidencias** |

---

## 5. Actualizaciones

Para actualizar a la última versión en cualquier momento:

- **Desde Python:**
  ```bash
  python netspector.py -update
  ```
- **Desde Git:**
  ```bash
  git pull origin main
  ```

---

## 6. Estructura del Repositorio

```text
NetSpector/
├── Logo/                                   # Identidad visual y variantes oficiales de NetSpector
│   ├── 1_logo_principal_fondo_oscuro.png   # Logo horizontal principal (modo oscuro/banner)
│   ├── 2_logo_completo_fondo_claro.png     # Logo horizontal para fondo claro / impresión PDF
│   ├── 3_icono_fondo_oscuro.png            # Emblema circular detective/red (toolbar y avatares)
│   ├── 4_icono_app_32x32_oscuro.png        # Icono app 32x32 squircle (Favicon oscuro)
│   ├── 5_icono_app_32x32_claro.png         # Icono app 32x32 squircle (Favicon claro)
│   ├── 6_icono_16x16_a.png                 # Icono 16x16 variante A
│   ├── 7_icono_16x16_b.png                 # Icono 16x16 variante B
├── NetSpector.html                         # Aplicación web completa y editor interactivo (Cero dependencias)
├── netspector.py                           # Motor CLI de análisis y generador oficial de informes
├── generar_informe.py                      # Lanzador principal multiplataforma
├── generar_informe.bat                     # Lanzador inteligente para Windows (detecta Python o abre la App Web)
├── install.sh                              # Script de instalación para entornos Linux / Unix
├── requirements.txt                        # Requisitos (librería estándar de Python, sin dependencias externas)
├── LICENSE                                 # Licencia de código abierto MIT
└── README.md                               # Documentación oficial
```

---

## 7. Soporte, Sugerencias y Reseñas

¿Tienes alguna duda, propuesta de mejora o incidencia?
- Repositorio oficial: [https://github.com/tokaiteio1993-1988/NetSpector](https://github.com/tokaiteio1993-1988/NetSpector)
- Sección de Issues y Reseñas: [https://github.com/tokaiteio1993-1988/NetSpector/issues](https://github.com/tokaiteio1993-1988/NetSpector/issues)



Código publicado con fines de evaluación académica (TFG, Universidad Siglo 21). Todos los derechos reservados. No se otorga licencia de uso, copia ni redistribución.

# WP Sentinel — Escáner de vulnerabilidades para WordPress

Versión académica/evaluación CAE: tag `tfg-cae` (commit inicial del repositorio; incluye los fixes de prioridad, SARIF,
hardening, banner y normalización CVE). El proyecto es un **framework/orquestador de seguridad
especializado en WordPress** que integra herramientas de reconocimiento y análisis
(nmap, httpx, dnsrecon, subfinder, WhatWeb, Wafw00f, WPScan, Nuclei, Nikto, etc.) en un
pipeline único, con motores propios (WordPress, hardening, reglas YAML, TLS nativo),
correlación de hallazgos, verificación, enriquecimiento EPSS/KEV y priorización.

> ⚠️ **Uso ético y legal:** WP Sentinel solo debe utilizarse sobre sistemas para los que
> exista autorización explícita y por escrito del propietario. Sin autorización, el sistema
> opera en modo pasivo. El escaneo activo puede generar tráfico, alteraciones o impactos:
> el operador es responsable del alcance (scope) y del uso de los resultados. No escanear
> sistemas de terceros sin permiso.

## Requisitos

- **Sistema operativo:** Linux (recomendado Kali Linux o Debian/Ubuntu; probado en Kali).
- **Python:** 3.11 o superior (verificado con Python 3.14).
- **Git, curl, unzip** y, para Docker, Docker Engine + Docker Compose.
- **Herramientas externas (opcionales pero necesarias para todas las capacidades):**
  `nmap`, `httpx`, `dnsrecon`, `subfinder`, `whatweb`, `wafw00f`, `wpscan`, `nuclei`,
  `nikto`. También se usan, según perfil: `katana`, `ffuf`, `wapiti`, `dalfox`, `sqlmap`,
  `wpscan`, `wfuzz`, `sstimap`, `recon-ng`. Las herramientas que falten se auto-saltan
  (skip honesto); el panel y los informes indican su estado.

En Kali Linux (paquetes verificados en el entorno de evaluación) se pueden instalar así:

```bash
sudo apt update
sudo apt install -y nmap dnsrecon subfinder whatweb wafw00f nikto wpscan nuclei httpx-toolkit ruby-full
# Alternativa si se prefiere gem para WPScan:
# sudo gem install wpscan
```

`./setup.sh` intenta además descargar/instalar sin root `nuclei`, `httpx` (binario de
ProjectDiscovery en `~/.local/share/wpsentinel/bin/`), `katana`, `ffuf`, `dalfox`,
`wafw00f`, `sqlmap` y los templates de nuclei. Es normal que muestre `NOT INSTALLED` para
herramientas que requieran root/apt; el sistema sigue funcionando.

## Instalación paso a paso

```bash
# 1. Clonar el repositorio
git clone https://github.com/Laprovittera/wp-sentinel-tfg.git
cd wp-sentinel
git checkout tfg-cae        # tag evaluado (incluye los fixes)

# 2. Crear entorno virtual e instalar dependencias Python
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/pip install -r requirements.txt

# 3. Configuración mínima (sin secretos obligatorios)
cp .env.example .env
# Editar .env si hace falta: HOST=127.0.0.1, PORT=8000
# Las API keys son opcionales (ver más abajo)

# 4. (Opcional) instalar herramientas y templates
./setup.sh

# 5. Verificar herramientas detectadas
.venv/bin/python -m wpsentinel.cli check
```

### Variables de entorno mínimas y tokens opcionales

En `.env` (nunca commitear este archivo):

```dotenv
HOST=127.0.0.1
PORT=8000
# Opcionales para inteligencia de vulnerabilidades:
# WPSCAN_API_TOKEN=...
# PATCHSTACK_API_TOKEN=...
# NVD_API_KEY=...
# INTEL_ENABLED=true
# INTEL_SOURCES=nvd,cveorg,github_advisories,wpscan_api,patchstack,wordpress_org
```

Sin tokens, el escaneo funciona igual: las fuentes que los requieren se omiten y el
sistema lo informa. `DB_PATH` y `REPORTS_DIR` permiten cambiar las rutas de datos/informes.

## Levantar el panel web

Comando exacto (puerto 8000, solo loopback por defecto):

```bash
HOST=127.0.0.1 PORT=8000 .venv/bin/python -m wpsentinel.web.backend
```

También funciona `./start.sh` (lee `.env`; por defecto `127.0.0.1:8000`). Abrir
`http://127.0.0.1:8000/` en el navegador. Comprobar salud: `GET /api/health`.

> **Seguridad:** esta versión no incluye autenticación de usuarios en el panel/API ni TLS.
> Usar solo en localhost o en una red de confianza; no exponer a Internet tal cual. Si se
> publica en red, hacerlo detrás de un reverse proxy con TLS y control de acceso.

### Versión Docker

```bash
docker compose up --build -d
# panel: http://127.0.0.1:8000/
```

El `docker-compose.yml` de esta versión publica `8000:8000` con `HOST=0.0.0.0`; usarlo
solo en un entorno aislado o cambiar localmente el mapeo a `127.0.0.1:8000:8000`.

## Ejecutar una auditoría

### Desde el panel

1. Entrar a `http://127.0.0.1:8000/`.
2. En **New Scan**, escribir el **Target** autorizado (dominio, IP o URL).
3. Elegir **Profile**: `quick`, `normal`, `deep` o `custom`.
4. Marcar **"I have authorization to test this target"** (obligatorio para motores activos).
5. Pulsar **START SCAN** y ver el avance en **Live Scan**.
6. Revisar **Findings** (prioridad, severidad, estado, confianza, evidencia) y descargar
   el informe desde **Report**.

Sin la casilla de autorización, solo corre el modo pasivo. El perfil `normal` ejecuta
reconocimiento, fingerprinting, reglas YAML, checks WordPress/hardening, TLS, WPScan,
inteligencia EPSS/KEV, catálogo de URLs, Nuclei/Nikto, descubrimiento y DAST acotado.

### Por API

```bash
# Crear scan (sin Fleet; perfil normal; autorización explícita)
curl -s -X POST http://127.0.0.1:8000/api/scans \
  -H 'Content-Type: application/json' \
  -d '{"target":"https://objetivo-autorizado.example","profile":"normal","authorized":true}'
# Respuesta: {"scan_id":"<id>"}

# Consultar estado
curl -s http://127.0.0.1:8000/api/scans/<id>

# Hallazgos (cada uno con priority_score, priority_band, evidencia, CVE, etc.)
curl -s http://127.0.0.1:8000/api/scans/<id>/findings

# Exportar informes
curl -s 'http://127.0.0.1:8000/api/scans/<id>/report?fmt=sarif'  -o informe.sarif
curl -s 'http://127.0.0.1:8000/api/scans/<id>/report?fmt=json'   -o informe.json
curl -s 'http://127.0.0.1:8000/api/scans/<id>/report?fmt=html'   -o informe.html
curl -s 'http://127.0.0.1:8000/api/scans/<id>/report?fmt=md'     -o informe.md
curl -s 'http://127.0.0.1:8000/api/scans/<id>/report?fmt=osv'    -o informe.osv.json
```

### Cómo se ve la prioridad

Cada hallazgo persiste `priority_score` y `priority_band` y el informe incluye
`priority_rule`. Regla de esta versión:

- **KEV** (CISA Known Exploited Vulnerabilities) es override absoluto: **1000 / CRITICAL**.
- CVE con **EPSS y CVSS ambos presentes**: `0.60*EPSS + 0.40*CVSS` normalizados, escalados
  a 0-899.
- Sin CVE, o si **falta EPSS o CVSS** (cualquiera de los dos): se usa la **severidad nativa**
  (`info=100`, `low=300`, `medium=500`, `high=700`, `critical=850`).
- Bandas: CRITICAL ≥800, HIGH ≥600, MEDIUM ≥400, LOW ≥200, INFO <200.

Ejemplo verificado: un CVE `critical` con CVSS 10 y **sin EPSS** da **850 / CRITICAL**
(no cae a LOW). El panel y los exportadores leen el score persistido en orden descendente.

### SARIF

El exportador SARIF de esta versión emite:

- `results[].ruleIndex` apuntando a `tool.driver.rules[]` por id.
- La remediación en `tool.driver.rules[].help.text` (no en `properties.help`).
- `tool.driver.rules[]` **sin** `ruleIndex` en su interior.

```bash
curl -s 'http://127.0.0.1:8000/api/scans/<id>/report?fmt=sarif' -o informe.sarif
# Validación opcional con SARIF Multitool oficial de Microsoft:
sarif validate informe.sarif
```

## Pruebas

Comando exacto de la suite completa:

```bash
.venv/bin/python -m pytest -q
```

Solo la suite de prioridad (16 tests):

```bash
pytest tests/test_priority.py -v
```

Notas de entorno: `python-Wappalyzer>=0.3.1` importa `pkg_resources`, por lo que en
entornos nuevos puede ser necesario `pip install 'setuptools<81'`. `PyYAML` y `XlsxWriter`
son necesarios para los tests de reglas YAML y export XLSX (`pip install PyYAML XlsxWriter`).
Los tests usan fixtures locales y datos sintéticos; no escanean sistemas externos. Algunos
tests de integración pueden fallar en un clon sin `wpsentinel/data/` (reglas/listas): ver
`LIMITACIONES.md`/`RESULTADOS-PRUEBAS.md` de la entrega académica.

## Estructura del proyecto

```
wpsentinel/
  core/          orquestador, scheduler, pipeline, correlación, verificación, riesgo, intel
  engines/       motores propios y wrappers de herramientas externas
  parsers/       parsers de salidas (WPScan, Nuclei, Nmap, Nikto, etc.)
  storage/       SQLite (WAL), esquema de scans/findings/tecnologías/endpoints
  reporting/     HTML, JSON, Markdown, SARIF, OSV
  web/           FastAPI + SSE + frontend live (HTML/JS sin build step)
  cli.py         CLI (mismo core que el panel)
tests/           unitarios, fixtures y pruebas de integración con mock local
```

## Documentación adicional

- `DOCUMENTACION_TESIS.md` — documento de tesis (diseño, implementación, resultados,
  anexo API).
- `WPS_SOURCES_SPEC.md` — especificación de fuentes pasivas.
- `docs/` — documentación de despliegue/ingesta cuando esté presente en la rama.
- En la entrega académica: `ACADEMICA.md`, `DEMO.md`, `LIMITACIONES.md`,
  `RESULTADOS-PRUEBAS.md`, `INSTALACION.md`, `USUARIO.md`, `RECUPERACION.md`.

## Stack

Python 3.11+, FastAPI + SSE, SQLite WAL, JavaScript vanilla (sin build step), parsers
propios, y herramientas externas del ecosistema de seguridad ofensiva/defensiva.

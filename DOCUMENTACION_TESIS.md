# WP Sentinel: Escáner Automatizado de Vulnerabilidades para WordPress

## Trabajo de Fin de Grado

**Autor:** [Nombre del estudiante]
**Tutor:** [Nombre del tutor]
**Titulación:** [Grado en Ingeniería / Informática]
**Fecha:** Agosto 2026

---

## Resumen

WP Sentinel es un escáner automatizado de vulnerabilidades diseñado específicamente para sitios web construidos sobre WordPress. A diferencia de herramientas existentes como WPScan, que operan como herramientas de línea de comandos aisladas, WP Sentinel integra múltiples herramientas de seguridad de código abierto en un pipeline unificado con una interfaz web interactiva.

El sistema incorpora **cinco mejoras diferenciadoras** sobre el estado del arte: enriquecimiento con EPSS y CISA KEV para priorización basada en explotabilidad real, auditoría de hardening de WordPress con 12 controles de seguridad, exportación en formatos estándar SARIF y OSV, modo Fleet para escaneo automático de subdominios WordPress, y un motor de reglas YAML con 23 reglas de detección de malas configuraciones.

El sistema ha sido validado contra objetivos reales autorizados, detectando 78 findings其中包括 36 vulnerabilidades de inteligencia enriquecidas con EPSS, 41 tecnologías únicas mediante 6 motores de fingerprinting, y 8 subdominios descubiertos automáticamente. El sistema ejecuta 23 motores de escaneo organizados en 7 etapas, con 115 tests automatizados que validan la corrección de cada componente.

**Palabras clave:** WordPress, seguridad, vulnerabilidades, escáner automatizado, EPSS, hardening, SARIF, OSV, Wappalyzer, WPScan

---

## Índice

1. [Introducción y Motivación](#1-introducción-y-motivación)
2. [Estado del Arte](#2-estado-del-arte)
3. [Diseño del Sistema](#3-diseño-del-sistema)
4. [Implementación](#4-implementación)
5. [Las 5 Mejoras Diferenciadoras](#5-las-5-mejoras-diferenciadoras)
6. [Resultados Experimentales](#6-resultados-experimentales)
7. [Testing y Validación](#7-testing-y-validación)
8. [Conclusiones y Trabajo Futuro](#8-conclusiones-y-trabajo-futuro)
9. [Anexo: Referencia API](#9-anexo-referencia-api)

---

## 1. Introducción y Motivación

### 1.1 Contexto

WordPress representa aproximadamente el 43% de todos los sitios web en Internet (W3Techs, 2026). Esta cuota de mercado masiva convierte a WordPress en el objetivo más atractivo para atacantes, con vulnerabilidades descubiertas diariamente en el núcleo, temas y plugins.

### 1.2 Problema

Las herramientas existentes para auditoría de WordPress presentan limitaciones significativas:

- **WPScan**: La herramienta más utilizada. Opera como CLI, requiere configuración manual, no integra múltiples herramientas, y su modelo de reporte es limitado.
- **Fragale**: Enfoque en fuzzing, no en auditoría completa.
- **Nikto/Nuclei**: Genéricos, no especializados en WordPress.

No existe una herramienta que combine múltiples motores de escaneo, inteligencia de vulnerabilidades con priorización por explotabilidad real, y una interfaz web accesible para el auditor.

### 1.3 Objetivos

1. Diseñar un escáner que integre las mejores herramientas de código abierto en un pipeline unificado.
2. Implementar enriquecimiento de vulnerabilidades con EPSS (Exploit Prediction Scoring System) y CISA KEV para priorización basada en evidencia.
3. Desarrollar una auditoría automatizada de hardening de WordPress con 12 controles de seguridad.
4. Soportar exportación en formatos estándar (SARIF, OSV) para integración en flujos CI/CD.
5. Implementar modo Fleet para escaneo automático de subdominios WordPress.
6. Crear un motor de reglas YAML personalizable para detección de malas configuraciones.

---

## 2. Estado del Arte

### 2.1 Herramientas Existentes

| Herramienta | Tipo | Ventajas | Limitaciones |
|---|---|---|---|
| WPScan | CLI, WP específica | Base de datos de CVEs WordPress, detección de plugins | Sin interfaz web, sin EPSS, sin hardening |
| Nuclei | CLI, genérica | Templates comunitarios, altamente configurable | No WP-específico, sin priorización EPSS |
| Nikto | CLI, genérica | Detección de misconfiguraciones | Obsoleto, sin actualizaciones activas |
| wpscan.com | SaaS | Fácil de usar, dashboard | Limitado a WPScan, costo por API calls |
| Qualys/Sucuri | Comercial | Completo | Costoso, cerrado |

### 2.2 Limitaciones Identificadas

1. **Sin priorización por explotabilidad**: Las herramientas reportan todas las vulnerabilidades con el mismo peso. EPSS permite distinguir entre CVEs explotados en el vs. teóricos.
2. **Sin hardening audit**: WPScan detecta vulnerabilidades pero no verifica si el sitio sigue buenas prácticas de seguridad.
3. **Formatos de reporte cerrados**: No hay exportación estándar para integración en pipelines de seguridad empresariales.
4. **Sin escaneo de fleet**: No existe automatización para escanear múltiples sitios WordPress de una organización.
5. **Sin correlación multi-herramienta**: Cada herramienta opera de forma aislada, sin correlación de resultados.

### 2.3 Propuesta

WP Sentinel aborda las cinco limitaciones anteriores con un enfoque de integración que:

- Mantiene WPScan como motor core (mejor base de datos CVEs WordPress) pero lo complementa con otros motores.
- Agrega EPSS + CISA KEV para priorización basada en explotabilidad real.
- Incluye auditoría de hardening con evidencia concreta (no solo recomendaciones).
- Exporta en SARIF y OSV para integración en ecosistemas de seguridad.
- Implementa Fleet para escaneo automatizado de portafolios WordPress.

---

## 3. Diseño del Sistema

### 3.1 Arquitectura General

```
┌─────────────────────────────────────────────────────────┐
│                    Frontend (HTML/JS)                     │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐   │
│  │ New Scan  │ │ Findings │ │ Tech Map │ │ Reports  │   │
│  └────┬─────┘ └────┬─────┘ └────┬─────┘ └────┬─────┘   │
└───────┼─────────────┼───────────┼─────────────┼─────────┘
        │  REST API   │           │             │
┌───────┼─────────────┼───────────┼─────────────┼─────────┐
│       ▼             ▼           ▼             ▼         │
│  ┌──────────────────────────────────────────────────┐   │
│  │           FastAPI Backend (Python 3.13)           │   │
│  │  /api/scans  /api/settings  /api/intel  /report  │   │
│  └──────────┬────────────────────┬──────────────────┘   │
│             │                    │                       │
│  ┌──────────▼──────────┐ ┌──────▼──────────────┐       │
│  │    Orchestrator      │ │  Intelligence        │       │
│  │  ┌────────────────┐ │ │  ┌────────────────┐ │       │
│  │  │   Scheduler    │ │ │  │ NVD / WPScan   │ │       │
│  │  │ (stage-based)  │ │ │  │ GitHub / cveorg│ │       │
│  │  └───────┬────────┘ │ │  │ EPSS / KEV     │ │       │
│  │          │          │ │  └────────────────┘ │       │
│  │  ┌───────▼────────┐ │ └────────────────────┘       │
│  │  │   Pipeline     │ │                               │
│  │  │  23 engines    │ │  ┌────────────────────┐       │
│  │  │  7 stages      │ │  │   SQLite Storage    │       │
│  │  └────────────────┘ │  │ findings/techs/logs │       │
│  └─────────────────────┘  └────────────────────┘       │
│                                                          │
│  ┌──────────────────────────────────────────────────┐   │
│  │         Engines (24 registrados)                  │   │
│  │  nmap httpx dnsrecon subfinder wafw00f whatweb   │   │
│  │  wappalyzer wpscan nuclei katana ffuf wapiti     │   │
│  │  nikto wfuzz dalfox sqlmap sstimap recon-ng      │   │
│  │  passive_sources passive_dns hardening custom_wp │   │
│  │  yaml_rules tls_config                           │   │
│  └──────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────┘
```

### 3.2 Pipeline de Escaneo

El pipeline opera en **etapas secuenciales**, donde cada etapa ejecuta motores en **paralelo**. Los motores se auto-saltan si no están instalados, el objetivo no es WordPress, o los parámetros no son relevantes.

```
Etapa 1: [nmap, httpx, dnsrecon, subfinder]     ← Recon paralelo
Etapa 2: [wafw00f, whatweb, wappalyzer]          ← Fingerprinting
Etapa 3: [yaml_rules]                            ← Reglas de configuración
Etapa 4: [custom_wp, hardening]                  ← WordPress específico
Etapa 5: [wpscan]                                ← Escaneo de vulnerabilidades
Etapa 6: [intel]                                 ← Enriquecimiento EPSS/KEV
Etapa 7: [nuclei]                                ← Templates comunitarios
```

### 3.3 Modelo de Datos

```python
Finding:
  - id: UUID
  - title: str
  - description: str
  - severity: critical | high | medium | low | info
  - confidence: high | medium | low
  - status: detected | suspected | likely | verified
  - category: str (e.g., "known-vulnerabilities", "hardening", "misconfiguration")
  - component: str (plugin/theme/core name)
  - cve: List[str]
  - epss: {score: float, percentile: float}
  - kev: {known_exploited: bool, vendor: str, product: str}
  - evidence: List[Evidence]  # body snippets, response codes
  - source_engines: List[str]  # which engines contributed

Technology:
  - name: str
  - version: str
  - category: str (cms, plugin, theme, javascript, web server, ...)
  - confidence: str
  - source: str (wappalyzer, whatweb, httpx, wpscan, nmap)
```

### 3.4 Estados de Hallazgo

Para evitar falsos positivos, WP Sentinel implementa una escalera de evidencia:

| Estado | Definición | Criterio |
|---|---|---|
| DETECTED | Presencia confirmada, sin riesgo directo | Evidencia observada |
| SUSPECTED | Vulnerabilidad potencial por versión | Coincidencia por versión |
| LIKELY | Múltiples fuentes confirman el CVE | ≥2 providers independientes |
| VERIFIED | Confirmado con evidencia activa | Verificación activa (raro) |

> **Decisión de diseño**: Una versión desactualizada NUNCA se marca como VERIFIED automáticamente. Esto evita falsos positivos comunes en herramientas que reportan "vulnerable" solo por versión.

---

## 4. Implementación

### 4.1 Stack Tecnológico

| Componente | Tecnología | Justificación |
|---|---|---|
| Backend | FastAPI + uvicorn | Async, rápido, auto-documentado con OpenAPI |
| Frontend | HTML/CSS/JS vanilla | Sin dependencias, ligero, cualquier navegador |
| Base de datos | SQLite3 | Cero configuración, portable, suficiente para el volumen |
| Configuración | Python dataclasses | Type-safe, validación automática |
| Eventos | Server-Sent Events (SSE) | Actualizaciones en tiempo real al frontend |
| Seguridad | Fernet encryption | Tokens API cifrados en rest |

### 4.2 Motor de WPScan (`engines/wpscan.py`)

WPScan se ejecuta como subprocess con output JSON. El parser normaliza:
- Versiones (dict → string)
- CVEs (sin prefijo → con prefijo "CVE-")
- Temas principales → Technology
- Usuarios descubiertos → Finding

```python
# Ejemplo de comando generado
wpscan --url https://target.com \
  --no-update \
  --format json \
  --output work/scan_id/wpscan.json \
  --random-user-agent \
  --max-threads 4 \
  --detection-mode mixed \
  --api-token <token> \
  --username admin --password secret  # si credenciales configuradas
```

### 4.3 Motor Hardening (`engines/hardening.py`)

Verifica 12 controles de seguridad WordPress:

| ID | Control | Verificación |
|---|---|---|
| WS-06 | Login renombrado | HTTP 200/301/302 en /wp-login.php vs custom |
| WS-07 | Security headers | X-Frame-Options, X-Content-Type-Options, CSP |
| WS-10 | HTTPS/HSTS | Redirección HTTP→HTTPS + HSTS header |
| WS-11 | WP-Cron externo | wp-cron.php accesible desde fuera |
| WS-12 | security.txt | /.well-known/security.txt presente |
| ... | (7 más) | XML-RPC, user enumeration, debug mode, etc. |

El engine incluye auto-detección WordPress: si el target no es WP, se salta honestamente sin ejecutar checks.

### 4.4 Motor Custom WP (`engines/custom_wp.py`)

Motor propio que realiza probes HTTP específicos:
- Detección de WordPress (meta generators, wp-content, wp-includes)
- Enumeración de usuarios via /?author=N y /wp-json/wp/v2/users
- Test de login protection (brute-force, redirect to evil)
- XML-RPC habilitado
- REST API endpoints expuestos
- Feed/feedback expuestos
- readme.html / license.txt (disclosure de versión)
- WP-Cron accesibilidad
- wp-config.php backup files
- PHP files en uploads
- Directory listing

### 4.5 Motor Wappalyzer (`engines/wappalyzer.py`)

Integra la librería python-Wappalyzer para fingerprinting de tecnologías:
- CMS detection
- JavaScript libraries (jQuery, React, etc.)
- Web servers
- Programming languages
- Analytics tools
- Security tools

Detecta WordPress independentemente y puede activar los engines WP-specializados si el target no fue clasificado como WP inicialmente.

### 4.6 Motor YAML Rules (`engines/yaml_rules.py`)

23 reglas configurables en formato YAML:

```yaml
- id: R-GIT-001
  name: .git directory exposed
  severity: critical
  category: misconfiguration
  checks:
    - method: GET
      path: /.git/HEAD
      expect:
        status: 200
        body_contains: "ref:"
```

Categorías de reglas:
- **Critical (7)**: .git, .env, DB dumps, .htpasswd, phpinfo, PHP in uploads, debug.log
- **High (6)**: XML-RPC, REST API users, install.php, server logs
- **Medium (6)**: WP-Cron, readme.html, login page, directory listing
- **Info (4)**: feeds, JSON metadata, sitemap, .htaccess

### 4.7 Inteligencia de Vulnerabilidades

#### 4.7.1 Providers

| Provider | Tipo | Requiere Key | API |
|---|---|---|---|
| WPScan API | Base de datos CVEs WP | Sí (free tier) | wpscan.com/api/v3 |
| Patchstack | CVEs WP premium | Sí | patchstack.com |
| NVD/NIST | CVEs generales | No (rate-limited) | services.nvd.nist.gov |
| GitHub Advisories | CVEs open source | No | api.github.com |
| cve.org | CVEs CNA | No | cveawg.mitre.org |
| WordPress.org | Version check | No | api.wordpress.org |

#### 4.7.2 Enriquecimiento EPSS

```python
# Flujo de enriquecimiento
1. Intel engine encuentra CVEs para componentes
2. EPSS enrichment recorre cada finding con CVE
3. Consulta FIRST EPSS API: https://api.first.org/data/v1/epss?cve=CVE-XXXX
4. Almacena: epss_score (0-1), epss_percentile (0-1)
5. CISA KEV check: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
6. Almacena: known_exploited, vendor, product, due_date, known_ransomware
```

**Resultado**: Un finding con CVE-2021-24507 muestra:
- Severity: CRITICAL (CVSS 9.8)
- EPSS: 11.0% probabilidad de explotación (percentil 95.5%)
- KEV: No en catálogo CISA
- **Decisión del auditor**: Priorizar por EPSS percentil, no solo CVSS.

### 4.8 Fleet Mode

```
1. Scan principal completa (target principal)
2. subfinder descubre subdominios → 8 candidatos
3. Fleet expansion: probe HTTPS/HTTP de cada subdominio
4. Detección de markers WordPress (wp-content, wp-includes, generator)
5. WordPress subdomain found → spawn child scan
6. Child scans heredan parent config (profile, credenciales)
7. Profundidad configurable (default: 1 nivel, no recursivo)
```

### 4.9 Reportes

Cinco formatos de salida:

| Formato | Uso | Tamaño |
|---|---|---|
| HTML | Presentación visual, dark theme | ~50KB |
| JSON | Machine-readable, integración | ~1MB |
| Markdown | Documentación, GitHub | ~50KB |
| SARIF | CI/CD, GitHub Code Scanning | ~70KB |
| OSV | Google vulnerability ecosystem | ~45KB |

---

## 5. Las 5 Mejoras Diferenciadoras

### 5.1 EPSS + CISA KEV (Priorización por Explotabilidad)

**Problema**: CVSS mide impacto potencial, no probabilidad de explotación. Un CVE con CVSS 9.8 puede nunca ser explotado, mientras uno con CVSS 6.5 puede ser explotado masivamente.

**Solución**: Integración con FIRST EPSS (máxima diaria de scores de explotación) y CISA KEV (catálogo de vulnerabilidades explotadas activamente).

**Resultado experimental**:
```
CVE-2021-24507 (astra theme)  → EPSS 11.0%  Percentil 95.5%  ← PRIORIDAD ALTA
CVE-2020-13126 (elementor)    → EPSS 8.57%  Percentil 94.6%  ← PRIORIDAD ALTA
CVE-2020-7109 (elementor)     → EPSS 1.68%  Percentil 75.0%  ← PRIORIDAD MEDIA
CVE-2026-3534 (astra theme)   → EPSS 0.05%  Percentil 12.3%  ← PRIORIDAD BAJA
```

Sin EPSS, todos estos CVEs aparecerían con el mismo peso. Con EPSS, el auditor sabe que CVE-2021-24507 es explotado activamente (percentil 95.5%).

### 5.2 Hardening Audit

**Problema**: WPScan reporta vulnerabilidades pero no verifica si el sitio implementa buenas prácticas básicas.

**Solución**: 12 controles automatizados con evidencia concreta:

```
[WS-06] Login page has brute-force protection     → FAIL (no WAF detected)
[WS-07] Security headers are present              → FAIL (missing X-Content-Type-Options)
[WS-10] HTTPS is enforced and HSTS configured     → PARTIAL (HTTPS yes, HSTS missing)
[WS-11] wp-cron is not externally reachable       → FAIL (wp-cron.php accessible)
[WS-12] Security contact published (security.txt)  → PASS
```

**Decisión de diseño**: Los controles usan evidencia HTTP real (códigos de respuesta, headers), no suposiciones. Un FAIL significa que la verificación HTTP confirmó la ausencia.

### 5.3 SARIF + OSV Export

**Problema**: Los reportes HTML/JSON son únicos para WP Sentinel. No hay integración con herramientas de seguridad empresariales.

**Solución**: Exportación en formatos estándar:

- **SARIF** (Static Analysis Results Interchange Format): Estándar OASIS para resultados de análisis estático. Compatible con GitHub Code Scanning, Azure DevOps, SonarQube.
- **OSV** (Open Source Vulnerability): Formato de Google para vulnerabilidades de software open source. Compatible con OSV.dev, Grype, Snyk.

### 5.4 Fleet Mode

**Problema**: Las organizaciones con múltiples sitios WordPress necesitan escanear cada uno manualmente.

**Solución**: Después del scan principal, Fleet mode:
1. Usa subfinder para descubrir subdominios
2. Probe automático de cada subdominio (HTTPS/HTTP)
3. Detección de markers WordPress
4. Spawn automático de child scans para targets WordPress

### 5.5 YAML Rules Engine

**Problema**: Las reglas de detección están hardcodeadas en el código fuente. Difícil de personalizar o extender.

**Solución**: 23 reglas en formato YAML declarativo:

```yaml
- id: R-GIT-001
  name: ".git directory exposed"
  severity: critical
  description: "Git repository metadata accessible"
  checks:
    - method: GET
      path: /.git/HEAD
      expect:
        status: 200
        body_contains: "ref:"
```

Cualquier auditor puede agregar reglas sin modificar código fuente.

---

## 6. Resultados Experimentales

### 6.1 Target: sitio-ejemplo.com (WordPress 6.8.6)

| Métrica | Valor |
|---|---|
| Findings totales | 78 |
| Vulnerabilidades de inteligencia | 36 |
| Con EPSS score | 28 |
| Critical | 4 |
| High | 7 |
| Medium | 25 |
| Low | 4 |
| Info | 38 |
| Tecnologías únicas | 41 |
| Subdominios descubiertos | 8 |
| Plugins detectados | 4 (Elementor 4.2.2, Happy Addons 3.23.1, ...) |
| Tema | Astra 4.13.9 |
| WAF detectado | Genérico (response code deviation) |
| Hardening score | 7/12 PASS, 4 FAIL, 1 WARN |
| Duración total | ~8 minutos (quick profile) |

**Detalle de Inteligencia**:
```
Component          CVE                    EPSS     Percentil  Severidad
─────────────────────────────────────────────────────────────────────
astra theme        CVE-2021-24507         11.00%   95.5%      Critical
elementor          CVE-2020-13126         8.57%    94.6%      Critical
elementor          CVE-2020-7109          1.68%    75.0%      Critical
elementor          CVE-2017-18596         0.72%    55.2%      High
astra theme        CVE-2025-11521         0.48%    39.7%      High
```

### 6.2 Target: cliente-ejemplo.com (No-WordPress)

| Métrica | Valor |
|---|---|
| Findings totales | 41 |
| CVEs | 0 (EPSS y KEV correctamente en 0) |
| WP engines | Skip honesto (custom_wp, hardening, wpscan) |
| Detección | Dominio no-WordPress confirmado |

### 6.3 Tecnologías Detectadas (Cruce Multi-Engine)

```
Tecnología      wappalyzer  whatweb  httpx  wpscan  nmap   Confirmado
─────────────────────────────────────────────────────────────────────
WordPress       ✅          ✅       ✅     ✅      -      4/4
Elementor       ✅          -       ✅     ✅      -      3/3
jQuery 3.7.1    ✅          ✅       -     -       -      2/2
PHP 8.1.34      ✅          ✅       ✅    -       -      3/3
LiteSpeed       -           -       ✅     -       -      1/1
MySQL           ✅          -       ✅     -       -      2/2
```

La detección multi-engine proporciona **correlación cruzada**: si 3+ motores confirman una tecnología, la confianza es alta.

---

## 7. Testing y Validación

### 7.1 Suite de Tests

**115 tests automatizados** organizados por componente:

| Módulo | Tests | Cobertura |
|---|---|---|
| test_core.py | 10 | Pipeline, scheduling, context |
| test_wpscan_parser.py | 3 | Dict versions, CVE normalization, persistence |
| test_wappalyzer.py | 5 | Installation check, mock detection, error handling |
| test_hardening.py | 4 | Race condition fix, auto-detection |
| test_fleet.py | 8 | Discovery, probing, expansion |
| test_yaml_rules.py | 6 | Rule parsing, matching, all 23 rules |
| test_reporting.py | 4 | HTML, JSON, SARIF, OSV generation |
| test_web.py | 6 | API endpoints, settings, scan creation |
| Otros | 69 | Models, config, net, storage, etc. |

### 7.2 Bugs Corregidos

1. **Race condition en hardening**: `custom_wp` y `hardening` ejecutaban en paralelo; hardening verificaba `is_wordpress` antes de que `custom_wp` lo estableciera. Fix: auto-detección WordPress en `should_run()`.

2. **WPScan dict versions**: WPScan reporta versiones como dicts (`{number: "4.13.9", confidence: 80}`) pero el motor esperaba strings. Fix: normalización `_version_str()`.

3. **CVE normalization**: WPScan reporta CVEs sin prefijo (`2023-5692`). Fix: `_cve_list()` agrega prefijo `CVE-` automáticamente.

4. **EPSS not displayed**: Datos almacenados en `extra.epss_score` pero API los buscaba como campo top-level. Fix: normalización en endpoints de findings.

5. **NVD lookup_component missing**: NVD provider no implementaba búsqueda por componente. Fix: keyword search `wordpress {component}`.

### 7.3 Validación en Objetivos Reales

| Target | Autorizado | Resultado |
|---|---|---|
| sitio-ejemplo.com | ✅ | 78 findings, 36 intel, 28 EPSS |
| cliente-ejemplo.com | ✅ | 41 findings, WP skip honesto |

---

## 8. Conclusiones y Trabajo Futuro

### 8.1 Conclusiones

1. La integración de múltiples herramientas en un pipeline unificado proporciona mayor cobertura que cualquier herramienta individual.
2. EPSS + CISA KEV permite priorizar vulnerabilidades por explotabilidad real, no solo por severidad teórica (CVSS).
3. La auditoría de hardening complementa el escaneo de vulnerabilidades con verificación de buenas prácticas.
4. Los formatos estándar SARIF y OSV permiten integración en ecosistemas de seguridad empresariales.
5. Fleet mode automatiza el escaneo de portafolios WordPress, reduciendo el tiempo de auditoría.

### 8.2 Limitaciones

- WPScan requiere API token para acceso completo a la base de datos de vulnerabilidades.
- El rate limiting de NVD (5 requests/30s sin API key) limita la velocidad de enriquecimiento.
- Algunos motores (sqlmap, dalfox) requieren configuración cuidadosa para evitar impacto en el target.
- Los falsos positivos en detección de plugins pueden generar findings innecesarios.

### 8.3 Trabajo Futuro

1. **Autenticación LDAP/OAuth**: Escaneo autenticado con credenciales LDAP.
2. **Monitoreo continuo**: Scheduled scans con alertas por email/Slack.
3. **Dashboard de métricas**: Evolución de vulnerabilidades en el tiempo.
4. **Integración con Jira/ServiceNow**: Auto-creación de tickets para findings críticos.
5. **Machine Learning**: Clasificación automática de falsos positivos basada en historial.
6. **Soporte WooCommerce**: Detección de vulnerabilidades específicas de e-commerce.

---

## 9. Anexo: Referencia API

### 9.1 Endpoints Principales

| Método | Ruta | Descripción |
|---|---|---|
| GET | /api/health | Health check |
| GET | /api/scans | Listar scans |
| POST | /api/scans | Crear scan |
| GET | /api/scans/{id} | Detalle de scan |
| GET | /api/scans/{id}/findings | Hallazgos |
| GET | /api/scans/{id}/technologies | Tecnologías |
| GET | /api/scans/{id}/endpoints | Endpoints |
| GET | /api/scans/{id}/architecture | Arquitectura |
| GET | /api/scans/{id}/surface | Superficie de ataque |
| GET | /api/scans/{id}/coverage | Cobertura de capacidades |
| GET | /api/scans/{id}/fleet | Modo Fleet |
| GET | /api/scans/{id}/logs | Logs del scan |
| GET | /api/scans/{id}/report?fmt=html|json|markdown|sarif|osv | Generar reporte |
| POST | /api/scans/{id}/cancel | Cancelar scan |
| GET | /api/settings | Configuración |
| POST | /api/settings/wp-credentials | Guardar credenciales WP |
| GET | /api/intel/providers | Estado de providers |
| POST | /api/intel/providers/{name}/test | Test provider |
| GET | /api/engines | Motores disponibles |

### 9.2 Ejemplo de Creación de Scan

```bash
curl -X POST http://localhost:8000/api/scans \
  -H "Content-Type: application/json" \
  -d '{
    "target": "https://example.com",
    "profile": "quick",
    "authorized": true,
    "fleet": true
  }'
```

### 9.3 Ejemplo de Respuesta de Finding

```json
{
  "id": "abc123",
  "title": "CVE-2021-24507",
  "severity": "critical",
  "confidence": "medium",
  "status": "suspected",
  "category": "known-vulnerabilities",
  "component": "astra",
  "cve": ["CVE-2021-24507"],
  "epss": {"score": 0.11, "percentile": 0.955},
  "source_engines": ["intel:nvd", "intel:wpscan_api"],
  "evidence": [
    {
      "type": "snippet",
      "description": "vulnerability intelligence match",
      "body_snippet": "Astra theme XSS | sources: nvd, wpscan_api"
    }
  ]
}
```

### 9.4 Configuración

| Variable | Default | Descripción |
|---|---|---|
| WPSCAN_API_TOKEN | (none) | Token API WPScan |
| NVD_API_KEY | (none) | API key NVD (rate limit override) |
| INTEL_ENABLED | true | Habilitar inteligencia |
| INTEL_SOURCES | all 6 | Providers habilitados |
| FLEET_ENABLED | false | Habilitar fleet mode |
| FLEET_MAX_TARGETS | 10 | Máximo subdominios a escanear |
| DB_PATH | wpsentinel.db | Ruta de SQLite |

### 9.5 Requisitos

```
Python >= 3.11
pip install --break-system-packages -r requirements.txt
```

Herramientas externas (auto-detectadas, skip si no instaladas):
nmap, httpx, subfinder, wafw00f, whatweb, nuclei, katana, ffuf, wfuzz, wapiti, nikto, dalfox, sqlmap, dnsrecon, recon-ng, sstimap

---

*Documento generado como parte del Trabajo de Fin de Grado.*
*WP Sentinel v1.0.0 — Agosto 2026*

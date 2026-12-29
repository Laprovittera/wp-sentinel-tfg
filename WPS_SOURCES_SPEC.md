# WPSentinel — SPEC de integración de fuentes pasivas (Nivel 1)

Documento maestro para OpenCode. Leelo una vez al empezar y volvé a él en cada tanda. Define CÓMO se trabaja y QUÉ se integra. No es código: es el contrato de trabajo.

## 0. Qué estamos haciendo

Integrar fuentes de datos externas y herramientas como módulos del escáner pasivo (Nivel 1) de WPSentinel. El trabajo viene en tandas de ~10. Primero las fuentes-API (lista de 100 fuentes), después las herramientas-binario (lista de 100 tools).

WPSentinel ya está construido y funcionando. No se reescribe arquitectura. Cada módulo nuevo se suma sin romper lo que anda — WPS es la base de la que forkea otro producto (Pentware).

## 1. Reglas de trabajo (cómo opera OpenCode)

Estas reglas aplican a TODA tarea, siempre:

- Rama por tanda. Nunca master. Nombre: `feat/sources-tanda-NN` (o `feat/tools-grupo-NN`). No mezclar dos tandas en una rama.
- Flujo fijo, sin saltear pasos:
  1. Inspección de solo lectura primero (qué hay, dónde encaja, qué patrón seguir).
  2. Plan corto (5-6 líneas) SIN tocar archivos.
  3. Esperar OK.
  4. Escribir.
  5. Devolver diff + salida de tests.
  6. Esperar review. Recién ahí, commit. Nunca push sin aviso.
- No romper lo que funciona. Un scan que hoy anda tiene que seguir andando igual.
- Una sola fuente de verdad por cada lógica. Nada duplicado (ni ordenamientos, ni normalizadores, ni clientes HTTP repetidos). Si ya existe un helper, reusarlo.
- Reportar siempre: qué se tocó, qué NO, y los fallos preexistentes del entorno (los 5 conocidos: Wappalyzer, reglas YAML, plugins.txt — no son de la tarea).
- Tests legibles, en español, con nombre y comentario que explique qué principio prueban. Sirven de evidencia, no de trámite.
- No agregar dependencias sin avisarlo en el plan y esperar OK.
- No tocar pestañas/módulos fuera del alcance de la tanda.

## 2. Reglas específicas de cada módulo-fuente

Cada fuente integrada cumple TODO esto:

- Módulo independiente en `engines/sources/`, un archivo por fuente.
- Timeout duro (máx 10s por fuente). Una fuente lenta no bloquea el escaneo global.
- Fail-safe: si la fuente falla, da error, timeoutea o devuelve basura → el módulo devuelve vacío, nunca propaga la excepción ni rompe el scan. Se loguea y se sigue.
- Resultado normalizado a un dict común (definir el esquema en la Tanda 1 y reusarlo).
- Cache por dominio, TTL configurable. No pegarle dos veces a la misma fuente por el mismo dominio dentro del TTL.
- Respetar el rate limit publicado de cada fuente.
- Nada activo. Ninguna fuente dispara fuerza bruta, payloads, ni port scan amplio. Si una API ofrece parte activa, se usa solo su parte pasiva.

## 3. Semáforo de licencia / uso comercial (CRÍTICO — WPS se factura)

Cada fuente/herramienta viene marcada. OpenCode respeta el color:

- 🟢 Verde — sin API key y uso comercial OK → integrar ya, activa por defecto.
- 🟡 Amarillo — requiere key, o free tier con límites, o términos a confirmar → integrar detrás de una env var opcional. Si la key no está, el módulo se saltea solo (no rompe). No activar por defecto hasta confirmar límites/términos.
- 🔴 Rojo — NO comercial, o licencia incompatible (AGPL, GPL en producto cerrado, key comercial) → NO integrar. Dejar solo un stub comentado con una nota de por qué.

Ante la duda de color, preguntar antes de integrar, no asumir.

Nota de licencias de código: evitar como dependencia de producto todo lo AGPL/GPL y cualquier licencia incompatible con el producto cerrado. Preferir MIT/Apache/BSD. Para TLS, usar stdlib ssl + cryptography. El código incompatible puede quedar como referencia de reglas/scoring, nunca como dependencia linkeada.

## 4. Cierre de cada tanda

Una tanda está cerrada cuando:

- Cada módulo nuevo tiene su test y pasa contra un dominio de ejemplo.
- El diff fue revisado y aprobado.
- Commiteado en su rama.
- Reportado qué quedó integrado 🟢, qué quedó tras env var 🟡, y qué quedó como stub 🔴.

No se abre la tanda siguiente hasta cerrar la actual.

## 5. Índice de tandas — Fuentes-API (lista 1)

| Tanda | Tema | Núcleo |
|---:|---|---|
| 1 | Subdominios / Certificate Transparency | crt.sh, CT logs, agregadores pasivos |
| 2 | Passive DNS | histórico de resoluciones sin tocar el objetivo |
| 3 | Registros DNS + higiene de correo (SPF/DMARC/DKIM/MX) | DoH propio (Google/Cloudflare DoH) + checkdmarc |
| 4 | Cabeceras de seguridad HTTP | Mozilla HTTP Observatory + scoring propio |
| 5 | TLS/SSL | stdlib ssl+cryptography, scoring/enriquecimiento |
| 6 | Fingerprint de tecnología | pasivo (headers+HTML), reusar el de WPS |
| 7 | CVE / EPSS / KEV (núcleo) | MIRROR local por cron, no en vivo |
| 8 | Reputación / blocklists / IP intel | enriquecimiento pasivo del reporte |
| 9 | WHOIS / RDAP / ASN / infraestructura | preferir RDAP sobre WHOIS legacy |
| 10 | Archivos/contenido expuesto + buscadores pasivos | Wayback/CommonCrawl, sin fuerza bruta |

### Notas por tanda (para no repetirlas en el prompt de cada una)

- Tanda 3: SPF/DMARC/MX se consultan por DNS-over-HTTPS propio (Google/Cloudflare DoH), no por webs de terceros. DKIM: probar selectores comunes (google, selector1/2, k1, default, dkim) y reportar "no detectado", nunca "ausente" (no se puede saber pasivamente). Para parsing, preferir checkdmarc (lib) y pyspf.
- Tanda 5: computar TLS con stdlib ssl + cryptography. No incorporar herramientas TLS con licencias incompatibles. Usar badssl.com para testear el propio parser.
- Tanda 6: fingerprint solo pasivo. Reutilizar el fingerprinting propio de WPS como motor principal. Integrar Retire.js (signatures Apache-2.0) y httpx tech-detect (self-host).
- Tanda 7 (la más importante): NO consultar NVD/EPSS/KEV en vivo por request. Hostear un mirror local actualizado por cron y consultar la base propia. OSV.dev es el mejor para matchear libs/deps por versión. Esta tanda alimenta directamente la regla de prioridad (KEV > EPSS×CVSS > severidad) que ya está implementada.
- Tanda 10: si se chequea .git/.env/backups expuestos, leer solo los primeros bytes para confirmar firma y descartar el contenido sin loguearlo.

## 6. Qué viene después (no ahora)

Lista 2: 100 herramientas-binario, agrupadas en 10 grupos (subfinder, amass, httpx, tlsx, etc.). Mismo método: grupo por grupo, rama por grupo, test antes de seguir. Muchas ya están en Kali y se reusan.

La integración de las 200 NO es obligatoria completa. Se avanza tanda por tanda y se para cuando el producto tiene valor suficiente. Calidad de cada módulo > cantidad de módulos.

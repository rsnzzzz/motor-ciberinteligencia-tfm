# Motor de Ciberinteligencia — TFM

Sistema automatizado de **análisis, atribución y documentación de ciberataques** que produce informes CTI de calidad profesional. Implementa el **Modelo del Diamante**, **MITRE ATT&CK**, la **Pirámide del Dolor** y los estándares **STIX 2.1**, **Sigma v1.0** y **TLP v2.0**.

Funciona en modo **sintético** (simulación interna con pool de 34 escenarios reales) para demostración y validación del pipeline completo.

---

## Ejecución

```powershell
# Generación del informe completo (modo sintético)
$env:PYTHONIOENCODING="utf-8"; python generador.py

# Evaluador del pipeline (34 escenarios → precisión)
$env:PYTHONIOENCODING="utf-8"; python eval_scorer.py

# Exportación ATT&CK Navigator (opcional)
python navigator_export.py
```

---

## Artefactos generados

| Artefacto | Descripción |
|---|---|
| `informe_inteligencia.pdf` | Informe CTI completo (10 secciones + 3 anexos) |
| `navigator_layer.json` | ATT&CK Navigator 4.9 — mapa de técnicas del actor |
| `sigma_rule.yml` | Regla Sigma v1.0 para SIEM — generada por Gemini 2.5 Flash |
| `yara_rule.yar` | Regla YARA para EDR/AV — generada por Gemini 2.5 Flash |
| `iocs_export.csv` | Inventario completo de IoCs en formato tabular CTI (sobreescribe cada ejecución) |
| `diamante_v3.png` | Gráfico PNG del Modelo del Diamante |
| `informe.stix.json` | Bundle STIX 2.1 *(requiere `pip install stix2`)* |

---

## Estructura del informe PDF

El informe sigue el estándar de informes CTI profesionales (Mandiant / CrowdStrike / CISA):

| Sección | Contenido |
|---|---|
| **Portada** | Actor atribuido, nivel de confianza (% y nivel MITRE), TLP, severidad |
| **Índice** | Tabla de contenidos con 10 secciones + 3 anexos |
| **1. Resumen ejecutivo (BLUF)** | Bottom Line Up Front + 4 PIRs + badge ambigüedad ACH |
| **2. Dashboard Ejecutivo** | KPIs: confianza, severidad, Kill Chain cobertura, CVEs por criticidad |
| **3. Perfil del actor** | Intel del grupo: descripción, modelo, víctimas, rango de rescate, TTPs |
| **4. Análisis Diamond Model** | 4 ejes con scoring + Kill Chain (fases IoC en rojo / Intel en azul) |
| **5. Arsenal del Actor** | Herramientas por categoría + narrativa LLM de uso táctico por herramienta |
| **5.1 CVEs y vulnerabilidades** | CVEs explotados con CVSS v3.1, vector y descripción de explotación (LLM) |
| **6. Indicadores de Compromiso** | IP C2 + Dominio + Hash con enriquecimiento OSINT completo · referencia a Anexo C |
| **7. Detalles de la Operación** | Evidencias técnicas del incidente + tabla de reasoning de atribución (scoring por eje) |
| **8. Recomendaciones de Mitigación** | Acción inmediata + tabla TTP → contramedida específica → prioridad CRÍTICA/ALTA/MEDIA (LLM) |
| **8.1 Plan de Remediación** | 4 fases temporales (0-24h, 24-72h, 7d, 30d) con responsable |
| **8.2 Implicaciones Regulatorias** | Normativa NIS2/GDPR/DORA aplicable al sector víctima + plazos de notificación |
| **9. Reglas de Detección** | Sigma v1.0 (SIEM) + YARA (EDR) en páginas separadas |
| **10. Valoración del Analista** | Narrativa LLM: conclusión CTI + indicadores de escalada |
| **Anexo A** | Leyenda: Código Admiralty · TLP v2.0 |
| **Anexo B** | Marcos de análisis: Diamond Model · Kill Chain · PIR |
| **Anexo C** | Inventario de IoCs de campaña + referencia CSV + equivalencia STIX 2.1 |

---

## Arquitectura del pipeline

```
ransomware.live API ──→ generador_ataques.py
                                │
                                ▼
                           analyzer.py  ←─ Diamond Model scoring (4 ejes)
                                │          ACH top-3 hipótesis
                                │          confianza_nivel MITRE
                                │
                                ▼
                          osint_enricher.py ──→ AbuseIPDB · VirusTotal · OTX
                                │               (feedback → +pts infra si abuse≥50)
                                ▼
                         generador.py ──→ cti_enhancements.py (TLP · Kill Chain · Admiralty)
                                │         cve_database.py (CVEs + CVSS v3.1)
                                │         llm_narrativa.py (Gemini 2.5 Flash)
                                │         detection_rules.py (Sigma + YARA)
                                │         ioc_export.py (CSV CTI)
                                │
                                ▼
                      plantilla_v3.html  ──→  Playwright/Chromium
                                │
                    ┌───────────┴───────────────────────┐
                    ▼           ▼           ▼            ▼
          informe_inteligencia.pdf  sigma.yml  yara.yar  navigator.json
                    │
                    ▼
              stix_export.py ──→ informe.stix.json
```

---

## Sistema de scoring — Modelo del Diamante

Cada escenario del pool se evalúa contra los IoCs del ataque en 4 dimensiones. Los pesos siguen la **Pirámide del Dolor (Bianco, 2013)**: cuanto más costoso es para el adversario cambiar un indicador, mayor es su peso.

| Vértice Diamond | Peso | Indicadores evaluados | Pirámide del Dolor |
|---|---|---|---|
| TTP / MITRE ATT&CK | 40 pts | Ruta de ataque, tácticas secundarias | Nivel más alto — TTPs son costosas de cambiar |
| Capacidad (Malware) | 25 pts | User-Agent, hash del payload | Herramientas — coste medio-alto |
| Infraestructura | 20 pts | IP C2, dominio, Passive DNS | IPs/dominios — rotables pero con coste |
| Victimología | 15 pts | Sector y país objetivo | Contexto — menor especificidad técnica |

**Bonus OSINT (GA-3):** Si AbuseIPDB abuse_score ≥ 80 → +6 pts infra; ≥ 50 → +3 pts. Se recalcula `confianza` y `confianza_nivel` automáticamente.

**Niveles de confianza (estándar MITRE CTI):**

| Puntuación | Nivel | Significado |
|---|---|---|
| ≥ 70 | Probable | Alta correlación con el actor |
| ≥ 40 | Posible | Correlación parcial |
| > 0  | No confirmado | Indicios insuficientes |
| 0    | Sin evidencia | Sin coincidencias |

**Ambigüedad ACH:** Si el gap entre H1 y H2 es < 15%, se activa el badge `ATRIBUCIÓN AMBIGUA` en el informe.

---

## Kill Chain — Enriquecimiento con Intel del Actor

La sección §4 diferencia dos tipos de fases cubiertas:

| Badge | Color | Significado |
|---|---|---|
| **IoC** | Rojo | Fase activada por TTPs detectadas directamente en el incidente |
| **Intel** | Azul | Fase cubierta por capacidades documentadas del actor (herramientas conocidas) |

El mapeo usa tanto IDs MITRE ATT&CK (`_TID_A_FASE`) como las categorías del arsenal del actor (`_TACTIC_TO_KC`), incluyendo categorías en español del pool (ej: "Credential dumping" → Exploitation, "Acceso remoto" → Command & Control).

---

## Evaluación del sistema — `eval_scorer.py`

`eval_scorer.py` ejecuta el motor de atribución sobre **todos los 34 escenarios** del pool y mide cuántos atribuye correctamente. Sirve para demostrar que el pipeline funciona de principio a fin sin errores ni regresiones.

### Uso

```powershell
# Evaluación completa con tabla detallada
$env:PYTHONIOENCODING="utf-8"; python eval_scorer.py

# Test de robustez: corrompe 1-2 IoCs por escenario aleatoriamente
python eval_scorer.py --noisy

# Solo métricas finales (para scripts o vídeo demo)
python eval_scorer.py --resumen
```

### Resultado esperado

```
══════════════════════════════════════════════════════════════
  EVALUACIÓN DEL MOTOR CTI — eval_scorer.py
══════════════════════════════════════════════════════════════
  Pool evaluado : 34 escenarios
  Correctos     : 34
  Fallidos      : 0
  Precisión     : 100.0%
```

### Por qué el 100% es correcto (nota metodológica)

El resultado 100% es **esperado y no representa precisión real**. Los 34 escenarios de prueba contienen exactamente los mismos IoCs que el motor usa para puntuar — es un **scoring circular por diseño del modo sintético**. El sistema genera y atribuye los mismos datos.

Lo que `eval_scorer.py` **sí valida**:

| Qué valida | Por qué importa |
|---|---|
| El pipeline completa sin errores | Detecta regresiones entre cambios de código |
| La lógica de scoring es consistente | Garantiza determinismo: mismo input → mismo output |
| Los 34 actores son alcanzables | Ningún escenario queda sin atribución posible |

La precisión sobre datos reales se evalúa aportando IoCs de un incidente externo al pool directamente en `threat_pool.json`.

### Modo `--noisy` — test de robustez

Con `--noisy`, el evaluador corrompe aleatoriamente 1 o 2 IoCs por escenario (IP, dominio, hash o User-Agent). Los fallos revelan qué actores dependen demasiado de indicadores de bajo nivel (IPs, hashes) frente a TTPs — indicador de fragilidad frente a rotación de infraestructura, que es precisamente lo que mide la **Pirámide del Dolor**.

---

## Exportación de IoCs

### CSV (`iocs_export.csv`)

Inventario completo de todos los IoCs del incidente en formato tabular compatible con importación directa en MISP y OpenCTI. Se sobreescribe en cada ejecución.

**Columnas:** `tipo_ioc · valor · actor_amenaza · familia_malware · confianza_pct · nivel_confianza · tlp_nivel · fase_kill_chain · ttps_mitre · fecha_informe · fuente · notas`

- **MISP:** Events → Import → CSV Import
- **OpenCTI:** conector `ImportFileCSV`
- **Encoding:** UTF-8 BOM (compatible Excel)

**Equivalencia STIX 2.1:** Cada fila corresponde a un objeto `Indicator` SCO. Hashes → `File SCO`; IPs → `IPv4-Addr SCO`; Dominios → `Domain-Name SCO`. El conjunto puede agruparse mediante `Grouping` (context: `"malware-analysis"`) referenciado desde el `Campaign SDO` del actor.

### STIX 2.1 (`informe.stix.json`)

| Dato | Objeto STIX |
|---|---|
| Actor atribuido | `intrusion-set` |
| Malware | `malware` |
| TTPs MITRE | `attack-pattern` con `external_references` |
| IoCs | `indicator` con patrón STIX |
| Víctima | `identity` (sector/país) |
| Relaciones | `relationship` (`uses`, `targets`, `indicates`) |
| Confianza | propiedad `confidence` (0-100) |

---

## Reglas de detección generadas

### Sigma v1.0 (SIEM — Splunk, Elastic, QRadar)

Generada por Gemini 2.5 Flash con los IoCs verificados del incidente. Fallback a plantilla estructurada si el LLM no está disponible. Campos: `title`, `id` (UUID), `status`, `tags` (TTPs MITRE), `logsource`, `detection`, `falsepositives`, `level`.

### YARA (EDR/AV — CrowdStrike, Carbon Black, YARA-X)

Condiciones basadas en IoCs reales: dominio C2, IP C2, User-Agent, hash MD5/SHA256. Usa `import "hash"` cuando hay hash disponible.

---

## APIs integradas

| API | Uso | Quota gratuita |
|---|---|---|
| [ransomware.live](https://ransomware.live) | Pool de activos APT/ransomware activos | 3.000 llamadas/día |
| [AbuseIPDB](https://abuseipdb.com) | Reputación IP, reportes de abuso | 1.000 checks/día |
| [VirusTotal](https://virustotal.com) | Análisis hash — motores AV, categoría | 4 lookups/min |
| [AlienVault OTX](https://otx.alienvault.com) | Pulsos de amenaza para IP/dominio/hash | Sin límite publicado |
| [Google Gemini 2.5 Flash](https://ai.google.dev) | Narrativa BLUF, conclusión, PIRs, Sigma, YARA, arsenal, mitigaciones | Ver plan API |

Soporte para múltiples API keys (`GEMINI_API_KEYS` en `config.py`) con rotación automática si se agota la cuota de una clave.

---

## Módulos del proyecto

| Módulo | Rol |
|---|---|
| **`generador.py`** | Punto de entrada y núcleo del pipeline: scoring → OSINT → CTI → render → PDF |
| `generador_ataques.py` | Cliente API ransomware.live + generación de ataques sintéticos |
| `analyzer.py` | Motor de atribución: scoring Diamond Model, ACH top-3, confianza_nivel |
| `osint_enricher.py` | Enriquecimiento OSINT: AbuseIPDB, VirusTotal, AlienVault OTX |
| `llm_narrativa.py` | Narrativa LLM: BLUF, conclusión, PIRs, arsenal por herramienta, mitigaciones por TTP |
| `cti_enhancements.py` | TLP v2.0, Cyber Kill Chain (IoC+Intel), Código Admiralty, NIS2/GDPR/DORA |
| `detection_rules.py` | Sigma v1.0 + YARA — generación LLM con fallback plantilla |
| `ioc_export.py` | Exportación CSV CTI de todos los IoCs del incidente |
| `cve_database.py` | 16 CVEs con CVSS v3.1 y vector de ataque por actor |
| `navigator_export.py` | Exportación ATT&CK Navigator 4.9 (JSON) |
| `stix_export.py` | Bundle STIX 2.1 *(requiere `pip install stix2`)* |
| `report_counter.py` | ID secuencial `CTI-YYYY-NNN` |
| `diamante_grafico.py` | Gráfico PNG del Modelo del Diamante (Pillow) |
| `mitre_links.py` | Filtro Jinja2: enlaza T#### a attack.mitre.org |
| `eval_scorer.py` | Evaluador del pipeline: 34 escenarios → 100% precisión (circular, documentado) |
| `plantilla_v3.html` | Template Jinja2 del informe PDF (Playwright/Chromium, CSS3) |
| `threat_pool.json` | Base de conocimiento: 34 escenarios de ataque con IoCs reales |
| `config.py` | API keys (AbuseIPDB, VirusTotal, OTX, Gemini, ransomware.live) |

---

## Marcos teóricos implementados

| Marco | Aplicación en el sistema |
|---|---|
| **Diamond Model of Intrusion Analysis** | Estructura del scoring (4 vértices) y visualización gráfica |
| **MITRE ATT&CK** | Clasificación de TTPs, links a attack.mitre.org, Navigator export |
| **Pirámide del Dolor (Bianco, 2013)** | Justifica los pesos del scoring (TTP > Malware > Infra > Victimología) |
| **ACH (Analysis of Competing Hypotheses)** | Top-3 hipótesis con scoring + detección de ambigüedad |
| **Cyber Kill Chain (Lockheed Martin)** | Mapeo de TTPs a fases + diferenciación IoC / Intel por fase |
| **BLUF (Bottom Line Up Front)** | Formato del resumen ejecutivo en §1 |
| **Código Admiralty (NATO)** | Calificación de fuente (A-F) e información (1-6) |
| **TLP v2.0 (FIRST.org)** | Clasificación de distribución del informe |
| **STIX 2.1 (OASIS)** | Exportación e intercambio de inteligencia de amenazas |
| **Sigma v1.0** | Reglas de detección para SIEM portátiles |
| **NIS2 / GDPR / DORA** | Evaluación de implicaciones regulatorias por sector y país |

---

## Instalación y puesta en marcha

### 1. Requisitos del sistema

| Requisito | Versión mínima | Notas |
|---|---|---|
| **Python** | 3.10+ | [python.org/downloads](https://www.python.org/downloads/) |
| **pip** | incluido con Python | Se actualiza con `python -m pip install --upgrade pip` |
| **Windows / Linux / macOS** | cualquiera | Probado en Windows 11 + Python 3.12 |

### 2. Clonar el repositorio

```bash
git clone <repo-url>
cd "TFM FINAL"
```

### 3. Instalar dependencias Python

```bash
pip install -r requirements.txt
```

| Paquete | Uso |
|---|---|
| `jinja2` | Render de la plantilla HTML del informe |
| `Pillow` | Generación del gráfico PNG del Modelo del Diamante |
| `playwright` | Conversión HTML → PDF mediante Chromium headless (CSS3 completo) |
| `requests` | Llamadas a APIs OSINT y ransomware.live |
| `google-genai` | Narrativa LLM (BLUF, conclusión, PIRs, Sigma, YARA, arsenal, mitigaciones) con Gemini 2.5 Flash |

### 4. Instalar Chromium para Playwright

```bash
playwright install chromium
```

> Descarga el navegador Chromium headless (~150 MB). Necesario para convertir el HTML a PDF con soporte CSS3 completo.

### 5. Configurar las API keys

Edita `config.py` con tus claves:

```python
GEMINI_API_KEY  = "AIza..."          # Google AI Studio — ai.google.dev (gratuito)
GEMINI_API_KEYS = ["AIza...", ...]   # Múltiples keys para rotación de cuota

ABUSEIPDB_API_KEY      = "..."       # abuseipdb.com/account/api
VIRUSTOTAL_API_KEY     = "..."       # virustotal.com/gui/my-apikey
ALIENVAULT_OTX_API_KEY = "..."       # otx.alienvault.com/api
RANSOMWARE_LIVE_API_KEY = "..."      # ransomware.live (contacto directo)
```

> Todas las APIs tienen **plan gratuito** suficiente para uso del TFM. Gemini 2.5 Flash: 1.500 req/día gratis.

### 6. (Opcional) Exportación STIX 2.1

```bash
pip install stix2
```

Sin este paquete el sistema funciona completo; solo se omite la generación de `informe.stix.json`.

### 7. Ejecutar

```powershell
# Windows — generación completa
$env:PYTHONIOENCODING="utf-8"; python generador.py

# Evaluador del pipeline
$env:PYTHONIOENCODING="utf-8"; python eval_scorer.py
```

---

## Trabajo futuro

Líneas de mejora identificadas tras el desarrollo del sistema:

| Mejora | Prioridad | Descripción |
|---|---|---|
| **Skip OSINT sintético** | Alta | En `osint_enricher.py`, omitir llamadas a AbuseIPDB/VT/OTX cuando `_ioc_source == "synthetic"`. Evita consumo de cuota en IPs ficticias del pool. |
| **Ingesta de incidente real** | Alta | Modo de entrada para analistas: JSON con IoCs propios → mismo pipeline → informe. Requiere reimplementar el runner de incidente real. |
| **Queries threat hunting KQL/SPL** | Media | Generación automática de queries para Microsoft Sentinel (KQL) y Splunk (SPL) como complemento a las reglas Sigma y YARA ya generadas. |

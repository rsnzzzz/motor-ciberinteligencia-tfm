"""
CTI Enhancements — TLP, Cyber Kill Chain, Admiralty Code
Motor CTI TFM

Referencias:
  - TLP: FIRST.org Traffic Light Protocol v2.0  https://www.first.org/tlp/
  - Kill Chain: Lockheed Martin Cyber Kill Chain  https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html
  - Admiralty Code: NATO STANAG 2511 / Intelligence community standard
  - MITRE ATT&CK tactic → Kill Chain mapping: https://attack.mitre.org/
"""

import re
from datetime import datetime, timedelta

# ─── TLP ──────────────────────────────────────────────────────────────────────

_SECTORES_CRITICOS = {
    "Salud / Farmacéutico",
    "Gobierno / Administración Pública",
    "Energía / Infraestructura Crítica",
    "Defensa / Aeroespacial",
    "Financiero / Banca",
}


def clasificar_tlp(grupo: str, sector: str, confianza_pct: int) -> dict:
    """
    Clasifica el informe según Traffic Light Protocol v2.0.
    Ref: https://www.first.org/tlp/

    Lógica de niveles (de más a menos restrictivo):
      AMBER+STRICT : sector crítico Y confianza >= 90 % — solo la organización receptora.
      AMBER        : sector crítico O confianza >= 65 % — uso interno, necesidad justificada.
      GREEN        : confianza < 65 % y sector no crítico — comunidad de confianza del sector.
    """
    if sector in _SECTORES_CRITICOS and confianza_pct >= 90:
        return {
            "nivel": "AMBER+STRICT",
            "hex": "#92400e",
            "texto_color": "white",
            "descripcion": "Solo para la organización receptora. No distribuir externamente bajo ningún concepto.",
        }
    if sector in _SECTORES_CRITICOS or confianza_pct >= 65:
        return {
            "nivel": "AMBER",
            "hex": "#d97706",
            "texto_color": "white",
            "descripcion": "Uso interno. Compartir solo con personas con necesidad operativa justificada.",
        }
    return {
        "nivel": "GREEN",
        "hex": "#16a34a",
        "texto_color": "white",
        "descripcion": "Compartir dentro de la comunidad de confianza del sector. No publicar en canales abiertos.",
    }


# ─── Cyber Kill Chain ─────────────────────────────────────────────────────────

KILL_CHAIN_FASES = [
    "Reconnaissance",
    "Weaponization",
    "Delivery",
    "Exploitation",
    "Installation",
    "Command & Control",
    "Actions on Objectives",
]

# Abreviaturas para la visualización compacta en PDF
KILL_CHAIN_ABREV = {
    "Reconnaissance":        "Recon.",
    "Weaponization":         "Weapon.",
    "Delivery":              "Delivery",
    "Exploitation":          "Exploit.",
    "Installation":          "Install.",
    "Command & Control":     "C2",
    "Actions on Objectives": "Actions",
}

# Mapping técnica MITRE → fase Kill Chain
_TID_A_FASE = {
    # Reconnaissance
    "T1595": "Reconnaissance", "T1590": "Reconnaissance", "T1591": "Reconnaissance",
    "T1592": "Reconnaissance", "T1593": "Reconnaissance", "T1596": "Reconnaissance",
    "T1597": "Reconnaissance", "T1598": "Reconnaissance", "T1589": "Reconnaissance",
    # Weaponization
    "T1587": "Weaponization",  "T1588": "Weaponization",
    "T1583": "Weaponization",  "T1584": "Weaponization",
    # Delivery
    "T1566": "Delivery", "T1133": "Delivery", "T1189": "Delivery",
    "T1091": "Delivery", "T1195": "Delivery", "T1199": "Delivery",
    "T1204": "Delivery",                                             # User Execution
    # Exploitation
    "T1190": "Exploitation", "T1203": "Exploitation", "T1212": "Exploitation",
    "T1078": "Exploitation",  "T1106": "Exploitation",
    "T1068": "Exploitation",                                         # Exploitation for Privilege Escalation
    "T1110": "Exploitation",                                         # Brute Force
    "T1134": "Exploitation",                                         # Access Token Manipulation
    # Installation
    "T1547": "Installation", "T1053": "Installation", "T1543": "Installation",
    "T1574": "Installation", "T1059": "Installation", "T1105": "Installation",
    "T1562": "Installation", "T1112": "Installation", "T1136": "Installation",
    "T1546": "Installation", "T1197": "Installation",
    "T1027": "Installation",                                         # Obfuscated Files or Information
    "T1055": "Installation",                                         # Process Injection
    "T1070": "Installation",                                         # Indicator Removal
    "T1129": "Installation",                                         # Shared Modules
    "T1140": "Installation",                                         # Deobfuscate/Decode Files
    "T1218": "Installation",                                         # System Binary Proxy Execution (LOLBins)
    "T1484": "Installation",                                         # Group Policy Modification
    "T1497": "Installation",                                         # Virtualization/Sandbox Evasion
    "T1505": "Installation",                                         # Server Software Component (Web Shell)
    # C2
    "T1071": "Command & Control", "T1095": "Command & Control",
    "T1572": "Command & Control", "T1573": "Command & Control",
    "T1571": "Command & Control", "T1090": "Command & Control",
    "T1568": "Command & Control", "T1102": "Command & Control",
    "T1219": "Command & Control",                                    # Remote Access Software
    # Actions on Objectives
    "T1486": "Actions on Objectives", "T1490": "Actions on Objectives",
    "T1489": "Actions on Objectives", "T1485": "Actions on Objectives",
    "T1491": "Actions on Objectives", "T1498": "Actions on Objectives",
    "T1003": "Actions on Objectives", "T1021": "Actions on Objectives",
    "T1041": "Actions on Objectives", "T1048": "Actions on Objectives",
    "T1567": "Actions on Objectives", "T1560": "Actions on Objectives",
    "T1083": "Actions on Objectives", "T1082": "Actions on Objectives",
    "T1557": "Actions on Objectives", "T1080": "Actions on Objectives",
    "T1018": "Actions on Objectives",                                # Remote System Discovery
    "T1033": "Actions on Objectives",                                # System Owner/User Discovery
    "T1046": "Actions on Objectives",                                # Network Service Discovery
    "T1057": "Actions on Objectives",                                # Process Discovery
    "T1482": "Actions on Objectives",                                # Domain Trust Discovery
    "T1518": "Actions on Objectives",                                # Software Discovery
    "T1550": "Actions on Objectives",                                # Use Alternate Authentication Material
    "T1657": "Actions on Objectives",                                # Financial Theft
}


def _extraer_tid(texto: str) -> str:
    m = re.match(r"(T\d{4})(?:\.\d{3})?", texto.strip())
    return m.group(1) if m else ""


# Mapa táctica MITRE ATT&CK → fase Cyber Kill Chain
_TACTIC_TO_KC = {
    "Reconnaissance":        "Reconnaissance",
    "Resource Development":  "Weaponization",
    "Initial Access":        "Delivery",
    "Execution":             "Installation",
    "Persistence":           "Installation",
    "Privilege Escalation":  "Exploitation",
    "Defense Evasion":       "Installation",
    "Credential Access":     "Exploitation",
    "Discovery":             "Actions on Objectives",
    "Lateral Movement":      "Actions on Objectives",
    "Collection":            "Actions on Objectives",
    "Command and Control":   "Command & Control",
    "Exfiltration":          "Actions on Objectives",
    "Impact":                "Actions on Objectives",
    # Categorías en español usadas en INTEL_DATABASE.tools
    "Reconocimiento":        "Reconnaissance",
    "Reconocimiento AD":     "Reconnaissance",
    "Acceso inicial":        "Delivery",
    "Exploits":              "Exploitation",
    "Ejecución en SQL":      "Exploitation",
    "Ofensivo":              "Exploitation",
    "Credential dumping":    "Exploitation",
    "Evasión":               "Installation",
    "Evasión de defensas":   "Installation",
    "Evasión única":         "Installation",
    "Base":                  "Installation",
    "Loaders":               "Installation",
    "Webshells":             "Installation",
    "Persistencia":          "Installation",
    "Acceso remoto":         "Command & Control",
    "Post-explotación":      "Actions on Objectives",
    "Movimiento lateral":    "Actions on Objectives",
    "Exfiltración":          "Actions on Objectives",
    "Cifrado":               "Actions on Objectives",
    "Cifrado ESXi":          "Actions on Objectives",
}


def mapear_kill_chain(tecnicas: list, intel_tools: dict = None) -> dict:
    """
    Mapea TTPs detectadas + capacidades del actor (intel.tools) a fases Kill Chain.
    Las fases con TTPs detectadas se marcan como evidencia directa del incidente.
    Las fases sin detección directa pero con herramientas conocidas del actor
    se marcan como capacidad documentada por inteligencia.
    """
    fases_activas   = set()
    fases_detectadas = set()
    detalle      = {fase: [] for fase in KILL_CHAIN_FASES}
    intel_detalle = {fase: [] for fase in KILL_CHAIN_FASES}

    # 1. TTPs detectadas en este incidente
    for tecnica in tecnicas:
        tid = _extraer_tid(tecnica)
        if not tid:
            continue
        fase = _TID_A_FASE.get(tid)
        if fase:
            fases_activas.add(fase)
            fases_detectadas.add(fase)
            detalle[fase].append(tecnica)

    # 2. Capacidades del actor según intel (intel.tools)
    if intel_tools:
        for categoria, herramientas in intel_tools.items():
            fase = _TACTIC_TO_KC.get(categoria)
            if not fase:
                continue
            fases_activas.add(fase)
            # Añadir hasta 3 herramientas representativas por fase
            for h in herramientas[:3]:
                if h not in intel_detalle[fase]:
                    intel_detalle[fase].append(h)

    cobertura = round(len(fases_activas) / len(KILL_CHAIN_FASES) * 100)

    return {
        "fases": [
            {
                "nombre":      f,
                "abrev":       KILL_CHAIN_ABREV[f],
                "activa":      f in fases_activas,
                "detectada":   f in fases_detectadas,
                "tecnicas":    detalle[f],
                "intel_tools": intel_detalle[f],
            }
            for f in KILL_CHAIN_FASES
        ],
        "fases_activas":   sorted(fases_activas, key=KILL_CHAIN_FASES.index),
        "cobertura_pct":   cobertura,
    }


# ─── Admiralty Code ───────────────────────────────────────────────────────────

_FUENTE = {
    "A": "Completamente fiable",
    "B": "Usualmente fiable",
    "C": "Bastante fiable",
    "F": "Fiabilidad no evaluable",
}

_CREDIBILIDAD = {
    "1": "Confirmado por otras fuentes",
    "2": "Probablemente verdadero",
    "3": "Posiblemente verdadero",
    "4": "Dudoso",
}


def calcular_admiralty(confianza_str: str, ioc_source: str) -> dict:
    """
    Deriva el código Admiralty (ej. B2) del scoring del analyzer.py y la
    procedencia de los IoCs. Ref: NATO STANAG 2511.

    Eje fiabilidad (A-F): calidad de la fuente de datos.
    Eje credibilidad (1-6): grado de certeza del contenido.
    """
    try:
        pct = int(str(confianza_str).replace("%", "").strip())
    except ValueError:
        pct = 0

    fuente = "B" if ioc_source == "real" else "C"

    if pct >= 90:   credibilidad = "1"
    elif pct >= 75: credibilidad = "2"
    elif pct >= 55: credibilidad = "3"
    else:           credibilidad = "4"

    return {
        "codigo": fuente + credibilidad,
        "fuente_letra": fuente,
        "fuente_desc": _FUENTE[fuente],
        "credibilidad_num": credibilidad,
        "credibilidad_desc": _CREDIBILIDAD[credibilidad],
    }


# ─── Implicaciones Regulatorias ───────────────────────────────────────────────

_SECTORES_NIS2_ESENCIAL = {
    "Salud / Farmacéutico",
    "Energía / Infraestructura Crítica",
    "Financiero / Banca",
    "Gobierno / Administración Pública",
    "Defensa / Aeroespacial",
}

_REGULATORIO_POR_SECTOR = {
    "Salud / Farmacéutico": {
        "normas": ["NIS2 (Entidad Esencial)", "GDPR Art. 9 — datos de categoría especial (salud)"],
        "plazo_notificacion": "Alerta temprana: 24 h · Notificación completa: 72 h · Informe final: 1 mes",
        "autoridad": "CCN-CERT / INCIBE-CERT + AEPD (si hay brecha de datos personales)",
        "nota": (
            "Los datos de salud son categoría especial GDPR (Art. 9). "
            "Si existe riesgo alto para los derechos de los interesados, la notificación "
            "a los propios afectados es obligatoria (GDPR Art. 34), además de la notificación "
            "a la AEPD en 72 h (Art. 33). El CCN-CERT coordina en infraestructuras sanitarias críticas."
        ),
    },
    "Energía / Infraestructura Crítica": {
        "normas": ["NIS2 (Entidad Esencial)", "Ley PIC 8/2011 (Infraestructuras Críticas)", "ENS Nivel Alto"],
        "plazo_notificacion": "Alerta temprana: 24 h · Notificación completa: 72 h · Informe final: 1 mes",
        "autoridad": "CCN-CERT + INCIBE-CERT + CNPIC (Protección de Infraestructuras Críticas)",
        "nota": (
            "Obligación de notificación al CNPIC si el operador está catalogado como "
            "infraestructura crítica nacional. Coordinar con el enlace de seguridad del operador."
        ),
    },
    "Financiero / Banca": {
        "normas": [
            "NIS2 (Entidad Esencial)",
            "DORA — Regl. UE 2022/2554 (aplicable desde enero 2025)",
            "GDPR",
        ],
        "plazo_notificacion": (
            "DORA (incidente TIC grave, Art. 18-19): notificación inicial 4 h · intermedia 72 h · informe final 1 mes. "
            "GDPR Art. 33: 72 h a AEPD si hay brecha de datos personales."
        ),
        "autoridad": "Banco de España / CNMV + AEPD + BCE (si entidad sistémica)",
        "nota": (
            "DORA aplica obligatoriamente desde enero 2025. El régimen de notificación 4h/72h/1mes "
            "se activa solo ante incidentes TIC graves (Art. 18: impacto en servicios, clientes afectados, duración). "
            "Si se ven comprometidos datos de clientes, aplicar además GDPR Art. 34 — notificación "
            "directa a los afectados si el riesgo para sus derechos es alto. "
            "DORA Arts. 26-27 exigen además revisar el calendario de TLPT (pruebas de penetración avanzadas) "
            "tras un incidente grave."
        ),
    },
    "Gobierno / Administración Pública": {
        "normas": ["NIS2 (Entidad Esencial)", "ENS (Esquema Nacional de Seguridad)", "GDPR"],
        "plazo_notificacion": "72 h al CCN-CERT. GDPR: 72 h a AEPD si hay brecha de datos personales.",
        "autoridad": "CCN-CERT (Administración General del Estado) + AEPD",
        "nota": (
            "Las Administraciones Públicas deben cumplir el ENS. "
            "El CCN-CERT coordina la respuesta a incidentes en el sector público. "
            "Categoría ENS Alta para sistemas con información clasificada o impacto crítico."
        ),
    },
    "Defensa / Aeroespacial": {
        "normas": ["NIS2 (Entidad Esencial)", "ENS Nivel Alto", "Normativa CIFRA / CCN"],
        "plazo_notificacion": "Protocolo clasificado — coordinar con CCN-CERT y MCCD (Mando Conjunto del Ciberespacio).",
        "autoridad": "CCN-CERT + MCCD (Ejército) + CNI",
        "nota": (
            "Los incidentes en defensa pueden tener clasificación CONFIDENCIAL o superior. "
            "Aplicar los procedimientos de la guía CCN-STIC 817 (Gestión de Ciberincidentes) "
            "y coordinar con el CNI para incidentes de espionaje o sabotaje."
        ),
    },
}

_REGULATORIO_GENERICO = {
    "normas": [
        "NIS2 (Entidad Importante — según tamaño y sector)",
        "GDPR (si hay datos personales afectados)",
    ],
    "plazo_notificacion": (
        "Si el incidente tiene impacto significativo: notificar a INCIBE-CERT en 72 h. "
        "GDPR Art. 33: notificar a AEPD en 72 h si hay brecha de datos personales."
    ),
    "autoridad": "INCIBE-CERT (sector privado) + AEPD (si brecha de datos personales)",
    "nota": (
        "Verificar si la organización supera los umbrales NIS2 (≥50 empleados y >10 M€ facturación) "
        "para determinar si aplica como Entidad Importante. "
        "NIS2 Art. 21 impone además medidas técnicas mínimas: gestión de vulnerabilidades, cifrado "
        "y revisión de seguridad en la cadena de suministro. "
        "Consultar con el DPO y el equipo legal antes de realizar notificaciones oficiales."
    ),
}


def evaluar_regulatorio(sector: str, pais: str) -> dict:
    """
    Evalúa las implicaciones regulatorias del incidente según el sector afectado.
    Aplica principalmente el marco europeo (NIS2, GDPR, DORA) con referencias al marco español.
    Ref: NIS2 Directiva UE 2022/2555 · GDPR · DORA UE 2022/2554 · ENS RD 311/2022.
    """
    base = _REGULATORIO_POR_SECTOR.get(sector, _REGULATORIO_GENERICO)
    return {**base, "sector": sector, "pais": pais}


# ─── Plan de Remediación ──────────────────────────────────────────────────────

# ─── TTL de IoCs ──────────────────────────────────────────────────────────────

def calcular_ioc_ttl(log_ataque: dict, dias: int = 90) -> dict:
    """
    Calcula valid_from/valid_until para los IoCs del incidente.
    Vigencia estándar: 90 días para grupos de ransomware activos.
    Ref: FIRST TLP v2.0 — los IoCs expirados no deben compartirse como
    inteligencia operacional activa.
    """
    ts_str = log_ataque.get("timestamp", "")
    try:
        m = re.match(r"(\d{2}/\w{3}/\d{4})", ts_str)
        ts = datetime.strptime(m.group(1), "%d/%b/%Y") if m else datetime.now()
    except Exception:
        ts = datetime.now()
    valid_until = ts + timedelta(days=dias)
    return {
        "valid_from":      ts.strftime("%d/%m/%Y"),
        "valid_until":     valid_until.strftime("%d/%m/%Y"),
        "dias_vigencia":   dias,
        "valid_from_iso":  ts.strftime("%Y-%m-%dT00:00:00Z"),
        "valid_until_iso": valid_until.strftime("%Y-%m-%dT00:00:00Z"),
    }


def generar_plan_remediacion(intel: dict, log_ataque: dict) -> list:
    """
    Genera un plan de remediación por horizontes temporales basado en el
    perfil del actor atribuido y los IoCs del incidente.
    """
    ip_origen  = log_ataque.get("ip_origen",   "IP atacante")
    dominio    = log_ataque.get("dominio",      "dominio C2")
    hash_val   = log_ataque.get("hash_payload", "")
    hash_short = (hash_val[:20] + "…") if len(hash_val) > 20 else hash_val

    return [
        {
            "horizonte":   "0 – 24 h",
            "etiqueta":    "Contención",
            "acciones": [
                f"Bloquear {ip_origen} y {dominio} en firewalls perimetrales, proxies y DNS",
                f"Añadir hash {hash_short} a las listas de bloqueo del EDR / AV corporativo",
                "Aislar los sistemas comprometidos de la red (modo quarantine) sin apagarlos",
                "Preservar evidencias: logs de sistema, volcados de memoria y artefactos de disco",
                "Activar el plan de Respuesta a Incidentes y escalar al CISO",
            ],
            "responsable": "SOC / IR Team",
        },
        {
            "horizonte":   "24 – 72 h",
            "etiqueta":    "Erradicación",
            "acciones": [
                "Eliminar mecanismos de persistencia: tareas programadas, servicios y claves de registro",
                "Rotar todas las credenciales expuestas: VPN, RDP, cuentas de servicio y administración",
                "Aplicar parches de emergencia para los CVEs explotados en este incidente",
                "Auditar y revocar tokens, certificados y API keys del entorno comprometido",
                "Verificar integridad de backups offline y preparar el plan de restauración",
            ],
            "responsable": "IT Sec + Operaciones",
        },
        {
            "horizonte":   "7 días",
            "etiqueta":    "Hardening",
            "acciones": [
                "Implementar reglas SIEM y detecciones EDR basadas en las TTPs observadas en §4",
                "Revisar segmentación de red y aplicar principio de mínimo privilegio (PAM review)",
                "Completar análisis forense y documentar la cadena completa de compromiso",
                "Notificar a autoridades regulatorias si aplica (NIS2 72 h · GDPR 72 h · DORA 4 h)",
                "Comunicar internamente el incidente con nivel de detalle ajustado a cada audiencia",
            ],
            "responsable": "Blue Team + CISO",
        },
        {
            "horizonte":   "30 días",
            "etiqueta":    "Mejora",
            "acciones": [
                "Ejercicio de purple team sobre las TTPs detectadas en este incidente",
                "Revisión de arquitectura de seguridad con foco en los vectores de acceso explotados",
                "Actualizar playbooks de IR y runbooks de detección con lecciones aprendidas",
                "Evaluación de madurez de controles vs. CIS Controls v8 / ENS RD 311/2022",
            ],
            "responsable": "CISO + Arquitectura",
        },
    ]

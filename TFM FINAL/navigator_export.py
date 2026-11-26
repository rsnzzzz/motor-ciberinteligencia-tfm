"""
ATT&CK Navigator Layer Export — Motor CTI TFM
==============================================
Genera un fichero JSON compatible con MITRE ATT&CK Navigator 4.9+.
El layer colorea las TTPs detectadas sobre la matriz completa de ATT&CK Enterprise,
permitiendo al equipo de seguridad comparar la cobertura defensiva contra las técnicas
usadas por el actor atribuido.

Referencia: https://github.com/mitre-attack/attack-navigator
Formato: https://github.com/mitre-attack/attack-navigator/blob/master/LAYER_FORMAT.md
"""

import json
import re

NAVIGATOR_VERSION = "4.9"
LAYER_VERSION     = "4.5"
ATTACK_VERSION    = "14"

# Mapping T-ID base → tactic shortname (para la clave "tactic" del layer)
_TID_TACTIC = {
    # Reconnaissance
    "T1595": "reconnaissance", "T1590": "reconnaissance", "T1591": "reconnaissance",
    "T1592": "reconnaissance", "T1593": "reconnaissance", "T1596": "reconnaissance",
    "T1597": "reconnaissance", "T1598": "reconnaissance", "T1589": "reconnaissance",
    # Resource Development
    "T1587": "resource-development", "T1588": "resource-development",
    "T1583": "resource-development", "T1584": "resource-development",
    # Initial Access
    "T1566": "initial-access", "T1133": "initial-access", "T1189": "initial-access",
    "T1091": "initial-access", "T1195": "initial-access", "T1199": "initial-access",
    "T1190": "initial-access", "T1078": "initial-access",
    # Execution
    "T1203": "execution", "T1106": "execution", "T1059": "execution",
    # Persistence
    "T1547": "persistence", "T1053": "persistence", "T1543": "persistence",
    "T1136": "persistence", "T1546": "persistence",
    # Privilege Escalation
    "T1574": "privilege-escalation",
    # Defense Evasion
    "T1562": "defense-evasion", "T1112": "defense-evasion",
    "T1197": "defense-evasion",
    # Credential Access
    "T1003": "credential-access", "T1212": "credential-access", "T1557": "credential-access",
    # Discovery
    "T1083": "discovery", "T1082": "discovery",
    # Lateral Movement
    "T1021": "lateral-movement", "T1080": "lateral-movement",
    # Collection
    "T1560": "collection",
    # Command and Control
    "T1071": "command-and-control", "T1095": "command-and-control",
    "T1572": "command-and-control", "T1573": "command-and-control",
    "T1571": "command-and-control", "T1090": "command-and-control",
    "T1568": "command-and-control", "T1102": "command-and-control",
    "T1105": "command-and-control",
    # Exfiltration
    "T1041": "exfiltration", "T1048": "exfiltration", "T1567": "exfiltration",
    # Impact
    "T1486": "impact", "T1490": "impact", "T1489": "impact",
    "T1485": "impact", "T1491": "impact", "T1498": "impact",
}


def _extraer_tid(texto: str) -> str:
    m = re.match(r"(T\d{4}(?:\.\d{3})?)", texto.strip())
    return m.group(1) if m else ""


def exportar_navigator(
    log_ataque: dict,
    resultado_analisis: dict,
    ruta: str = "navigator_layer.json",
) -> str:
    """
    Genera el layer JSON para MITRE ATT&CK Navigator.

    Parámetros
    ----------
    log_ataque        : dict devuelto por generar_ataque()
    resultado_analisis: dict devuelto por analizar_ataque()
    ruta              : nombre del fichero de salida

    Devuelve la ruta del fichero generado.
    """
    tecnicas   = resultado_analisis.get("tecnicas", [])
    grupo      = resultado_analisis.get("grupo",    "Actor Desconocido")
    confianza  = resultado_analisis.get("confianza", "N/D")
    sector     = log_ataque.get("sector_victima",   "N/D")
    pais       = log_ataque.get("pais_victima",     "N/D")
    malware    = resultado_analisis.get("malware",   "N/D")

    technique_entries = []
    seen_tids = set()

    for tecnica in tecnicas:
        tid = _extraer_tid(tecnica)
        if not tid or tid in seen_tids:
            continue
        seen_tids.add(tid)

        tid_base = tid.split(".")[0]
        tactic   = _TID_TACTIC.get(tid_base, "")

        entry = {
            "techniqueID":       tid,
            "score":             100,
            "color":             "#d97706",
            "comment":           (
                f"Detectada en incidente atribuido a {grupo} "
                f"(confianza {confianza}). Sector: {sector}. País: {pais}."
            ),
            "enabled":           True,
            "metadata":          [],
            "links":             [
                {"label": "MITRE ATT&CK", "url": f"https://attack.mitre.org/techniques/{tid.replace('.','/')}/"}
            ],
            "showSubtechniques": False,
        }
        if tactic:
            entry["tactic"] = tactic

        technique_entries.append(entry)

    layer = {
        "name": f"CTI — {grupo}",
        "versions": {
            "attack":    ATTACK_VERSION,
            "navigator": NAVIGATOR_VERSION,
            "layer":     LAYER_VERSION,
        },
        "domain": "enterprise-attack",
        "description": (
            f"TTPs detectadas en incidente atribuido a {grupo} (confianza {confianza}). "
            f"Malware: {malware}. Sector objetivo: {sector}. País: {pais}. "
            "Generado automáticamente por Motor de Ciberinteligencia TFM."
        ),
        "filters":  {"platforms": ["Windows", "Linux", "macOS"]},
        "sorting":  0,
        "layout": {
            "layout":               "side",
            "aggregateFunction":    "average",
            "showID":               True,
            "showName":             True,
            "showAggregateScores":  False,
            "countUnscored":        False,
        },
        "hideDisabled": False,
        "techniques":   technique_entries,
        "gradient": {
            "colors":   ["#ffffff", "#d97706"],
            "minValue": 0,
            "maxValue": 100,
        },
        "legendItems": [
            {"label": f"TTPs detectadas — {grupo}", "color": "#d97706"},
        ],
        "metadata": [],
        "links":    [],
        "showTacticRowBackground":         True,
        "tacticRowBackground":             "#0b1526",
        "selectTechniquesAcrossTactics":   False,
        "selectSubtechniquesWithParent":   False,
    }

    with open(ruta, "w", encoding="utf-8") as f:
        json.dump(layer, f, ensure_ascii=False, indent=2)

    return ruta

"""
Base de datos de CVEs — Motor CTI TFM
======================================
Contiene los CVEs referenciados en los perfiles de actores de INTEL_DATABASE,
enriquecidos con puntuación CVSS v3.1, vector de ataque, producto afectado
y contexto de explotación por grupos de ransomware/APT.

Fuente CVSS: NVD (NIST National Vulnerability Database) — nvd.nist.gov
Fuente explotación: CISA KEV, Mandiant, CrowdStrike, Unit 42.
"""

import re as _re

# ─── Base de datos estática de CVEs ──────────────────────────────────────────
#
# Formato de cada entrada:
#   cvss        : puntuación CVSS v3.1 (float)
#   severidad   : CRÍTICA / ALTA / MEDIA / BAJA
#   vector      : resumen del vector de ataque
#   producto    : nombre del producto afectado
#   descripcion : descripción y contexto de explotación

CVE_DB = {
    "CVE-2023-20269": {
        "cvss": 5.0, "severidad": "MEDIA",
        "vector": "Red / Sin autenticación",
        "producto": "Cisco ASA/FTD SSL VPN",
        "descripcion": (
            "Acceso no autorizado a SSL VPN mediante enumeración de credenciales. "
            "Explotado masivamente por Akira y LockBit para acceso inicial desde 2023."
        ),
    },
    "CVE-2021-34473": {
        "cvss": 9.8, "severidad": "CRÍTICA",
        "vector": "Red / Sin autenticación",
        "producto": "Microsoft Exchange Server (ProxyShell)",
        "descripcion": (
            "RCE pre-autenticado por encadenamiento de 3 vulnerabilidades en Exchange. "
            "Exploited por BianLian, Play, RaWorld y múltiples grupos de ransomware."
        ),
    },
    "CVE-2023-36884": {
        "cvss": 8.3, "severidad": "ALTA",
        "vector": "Local / Interacción de usuario requerida",
        "producto": "Microsoft Office / Windows HTML",
        "descripcion": (
            "RCE mediante apertura de documento Office malicioso. "
            "Usado por Storm-0978 y afiliados de Black Basta en ataques de phishing dirigido."
        ),
    },
    "CVE-2021-31207": {
        "cvss": 7.2, "severidad": "ALTA",
        "vector": "Red / Autenticado",
        "producto": "Microsoft Exchange Server",
        "descripcion": (
            "Escritura de ficheros arbitrarios post-autenticación en Exchange. "
            "Parte del encadenamiento ProxyShell junto a CVE-2021-34473 y CVE-2021-34523."
        ),
    },
    "CVE-2024-21412": {
        "cvss": 8.1, "severidad": "ALTA",
        "vector": "Red / Interacción de usuario requerida",
        "producto": "Microsoft Windows SmartScreen",
        "descripcion": (
            "Bypass de SmartScreen mediante accesos directos de Internet (.url). "
            "Explotado por BrainCipher y Water Hydra para entrega sigilosa de payload."
        ),
    },
    "CVE-2023-41265": {
        "cvss": 9.9, "severidad": "CRÍTICA",
        "vector": "Red / Sin autenticación",
        "producto": "Qlik Sense Enterprise for Windows",
        "descripcion": (
            "Elevación de privilegios mediante HTTP tunneling. "
            "Permite ejecución de código en el servidor. Cactus lo explotó masivamente en Q4 2023."
        ),
    },
    "CVE-2023-41266": {
        "cvss": 9.6, "severidad": "CRÍTICA",
        "vector": "Red / Sin autenticación",
        "producto": "Qlik Sense Enterprise for Windows",
        "descripcion": (
            "Path traversal sin autenticación que permite acceso a recursos arbitrarios. "
            "Encadenado con CVE-2023-41265 por Cactus para RCE completo."
        ),
    },
    "CVE-2023-27997": {
        "cvss": 9.8, "severidad": "CRÍTICA",
        "vector": "Red / Sin autenticación",
        "producto": "Fortinet FortiOS SSL-VPN",
        "descripcion": (
            "Heap overflow pre-autenticado en el portal SSL-VPN. "
            "Explotado activamente por múltiples grupos RaaS para acceso inicial. "
            "CISA lo incluyó en el KEV catalog."
        ),
    },
    "CVE-2023-34362": {
        "cvss": 9.8, "severidad": "CRÍTICA",
        "vector": "Red / Sin autenticación",
        "producto": "Progress MOVEit Transfer",
        "descripcion": (
            "SQL injection pre-autenticada que deriva en ejecución de código. "
            "Cl0p (FIN11) comprometió más de 2.000 organizaciones en mayo-junio 2023."
        ),
    },
    "CVE-2023-0669": {
        "cvss": 7.2, "severidad": "ALTA",
        "vector": "Red / Sin autenticación",
        "producto": "Fortra GoAnywhere MFT",
        "descripcion": (
            "Deserialización insegura que permite RCE pre-autenticado. "
            "Cl0p comprometió más de 130 organizaciones en menos de 10 días (febrero 2023)."
        ),
    },
    "CVE-2024-40766": {
        "cvss": 9.3, "severidad": "CRÍTICA",
        "vector": "Red / Sin autenticación",
        "producto": "SonicWall SonicOS (SSLVPN / Management)",
        "descripcion": (
            "Control de acceso incorrecto en SonicOS. "
            "Explotado por Fog y Akira para acceso inicial vía credenciales VPN comprometidas."
        ),
    },
    "CVE-2021-21985": {
        "cvss": 9.8, "severidad": "CRÍTICA",
        "vector": "Red / Sin autenticación",
        "producto": "VMware vCenter Server",
        "descripcion": (
            "RCE mediante plugin Virtual SAN Health Check habilitado por defecto. "
            "Hunters International lo usa para comprometer hipervisores ESXi y cifrar múltiples VMs."
        ),
    },
    "CVE-2024-1709": {
        "cvss": 10.0, "severidad": "CRÍTICA",
        "vector": "Red / Sin autenticación",
        "producto": "ConnectWise ScreenConnect",
        "descripcion": (
            "Authentication bypass total. Puntuación CVSS máxima (10.0). "
            "Medusa y Black Basta lo explotaron masivamente en febrero 2024 — parche de emergencia requerido."
        ),
    },
    "CVE-2022-41082": {
        "cvss": 8.8, "severidad": "ALTA",
        "vector": "Red / Autenticado",
        "producto": "Microsoft Exchange Server (ProxyNotShell)",
        "descripcion": (
            "RCE post-autenticación en Exchange mediante SSRF hacia PowerShell remoto. "
            "Play Ransomware lo explotó combinado con OWASSRF (bypass de mitigación)."
        ),
    },
    "CVE-2018-13379": {
        "cvss": 9.8, "severidad": "CRÍTICA",
        "vector": "Red / Sin autenticación",
        "producto": "Fortinet FortiOS SSL-VPN",
        "descripcion": (
            "Path traversal que expone credenciales de sesión VPN en texto claro. "
            "A pesar de su antigüedad, sigue siendo explotado activamente en 2024-2025 "
            "por falta de parcheo en organizaciones con FortiGate legacy."
        ),
    },
    "CVE-2022-41040": {
        "cvss": 8.8, "severidad": "ALTA",
        "vector": "Red / Autenticado",
        "producto": "Microsoft Exchange Server (ProxyNotShell)",
        "descripcion": (
            "SSRF en Exchange que permite a un atacante autenticado alcanzar endpoints internos. "
            "Explotado como primer eslabón del encadenamiento ProxyNotShell por Play Ransomware."
        ),
    },
}


# ─── Función de enriquecimiento ───────────────────────────────────────────────

def _extraer_cves(texto: str) -> list:
    """Extrae todos los IDs CVE de una cadena de texto."""
    return _re.findall(r"CVE-\d{4}-\d{4,7}", texto)


def obtener_cves_actor(intel: dict) -> list:
    """
    Extrae los CVEs del perfil del actor (herramientas + descripción) y los
    enriquece con datos CVSS de la base de datos local.

    Devuelve una lista de dicts ordenada por CVSS score descendente.
    Si un CVE no está en la base de datos local se incluye igualmente
    con severidad 'N/D' y enlace a NVD para consulta manual.
    """
    cves_vistos = set()
    resultado   = []

    # Buscar en las categorías de herramientas del actor
    for categoria, items in intel.get("tools", {}).items():
        for item in items:
            for cve_id in _extraer_cves(item):
                if cve_id in cves_vistos:
                    continue
                cves_vistos.add(cve_id)
                info = CVE_DB.get(cve_id, {
                    "cvss":        None,
                    "severidad":   "N/D",
                    "vector":      "Consultar NVD",
                    "producto":    "Ver NVD",
                    "descripcion": f"Detalles en https://nvd.nist.gov/vuln/detail/{cve_id}",
                })
                resultado.append({"cve_id": cve_id, "categoria_actor": categoria, **info})

    # Buscar también en la descripción del perfil
    for cve_id in _extraer_cves(intel.get("description", "")):
        if cve_id in cves_vistos:
            continue
        cves_vistos.add(cve_id)
        info = CVE_DB.get(cve_id, {
            "cvss":        None,
            "severidad":   "N/D",
            "vector":      "Consultar NVD",
            "producto":    "Ver NVD",
            "descripcion": f"Detalles en https://nvd.nist.gov/vuln/detail/{cve_id}",
        })
        resultado.append({"cve_id": cve_id, "categoria_actor": "Descripción del actor", **info})

    # Ordenar: CVSS descendente, los sin puntuación al final
    resultado.sort(key=lambda x: x["cvss"] if x["cvss"] is not None else 0, reverse=True)
    return resultado

"""
OSINT IoC Enrichment Module — Motor CTI TFM
============================================
Fuentes utilizadas:
  - ip-api.com       : Geolocalización + ASN (gratuito, sin key)
                       https://ip-api.com/docs/api:json
  - AbuseIPDB        : Reputación IP, reportes de abuso (1.000/día gratis)
                       https://docs.abuseipdb.com/#check-endpoint
  - AlienVault OTX   : Pulsos de amenaza para IP, dominio y hash (gratis)
                       https://otx.alienvault.com/api
  - VirusTotal v3    : Detecciones AV para hash SHA256 (500/día gratis)
                       https://developers.virustotal.com/reference/file-info
"""

import json
import os
import urllib.request
import urllib.error
import urllib.parse
import time

# ─── Claves desde config.py ───────────────────────────────────────────────────
try:
    from config import ABUSEIPDB_API_KEY
except (ImportError, AttributeError):
    ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")

try:
    from config import VIRUSTOTAL_API_KEY
except (ImportError, AttributeError):
    VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")

try:
    from config import ALIENVAULT_OTX_API_KEY
except (ImportError, AttributeError):
    ALIENVAULT_OTX_API_KEY = os.environ.get("ALIENVAULT_OTX_API_KEY", "")

_TIMEOUT = 8  # segundos por request


def _get_json(url: str, headers: dict = None) -> dict:
    """GET request que devuelve JSON o {} en caso de error."""
    try:
        req = urllib.request.Request(url, headers=headers or {})
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        print(f"    [OSINT] Error en {url[:60]}... — {exc}")
        return {}


# ─── ip-api.com — Geolocalización + ASN (sin key) ────────────────────────────

def _ip_api(ip: str) -> dict:
    """
    Fuente: https://ip-api.com/docs/api:json
    Campos solicitados: status, country, countryCode, city, isp, org, as
    Sin key, completamente gratuito.
    """
    url = (
        f"http://ip-api.com/json/{urllib.parse.quote(ip)}"
        f"?fields=status,country,countryCode,city,isp,org,as&lang=es"
    )
    data = _get_json(url)
    if data.get("status") != "success":
        return {}
    return {
        "pais": data.get("country", ""),
        "pais_codigo": data.get("countryCode", ""),
        "ciudad": data.get("city", ""),
        "isp": data.get("isp", ""),
        "org": data.get("org", ""),
        "asn": data.get("as", ""),
    }


# ─── AbuseIPDB — Reputación de IP ─────────────────────────────────────────────

def _abuseipdb(ip: str) -> dict:
    """
    Fuente: https://docs.abuseipdb.com/#check-endpoint
    Requiere ABUSEIPDB_API_KEY en config.py.
    Free tier: 1.000 checks/día.
    """
    if not ABUSEIPDB_API_KEY:
        return {}
    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90"
    data = _get_json(url, headers={
        "Key": ABUSEIPDB_API_KEY,
        "Accept": "application/json",
    })
    d = data.get("data", {})
    if not d:
        return {}
    ultimo = d.get("lastReportedAt", "") or ""
    if "T" in ultimo:
        ultimo = ultimo.split("T")[0]
    return {
        "abuse_score": d.get("abuseConfidenceScore", 0),
        "abuse_reportes": d.get("totalReports", 0),
        "abuse_ultimo": ultimo,
        "abuse_tipo_uso": d.get("usageType", ""),
        "abuse_dominio": d.get("domain", ""),
    }


# ─── AlienVault OTX — Pulsos de amenaza ──────────────────────────────────────

def _otx_ip(ip: str) -> dict:
    """
    Fuente: https://otx.alienvault.com/api (endpoint /indicators/IPv4/{ip}/general)
    Requiere ALIENVAULT_OTX_API_KEY en config.py.
    Free tier: generoso.
    """
    if not ALIENVAULT_OTX_API_KEY:
        return {}
    url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{urllib.parse.quote(ip)}/general"
    data = _get_json(url, headers={"X-OTX-API-KEY": ALIENVAULT_OTX_API_KEY})
    pulsos = data.get("pulse_info", {}).get("count", 0)
    return {"otx_pulsos": pulsos}


def _otx_dominio(dominio: str) -> dict:
    """
    Fuente: https://otx.alienvault.com/api (endpoint /indicators/domain/{domain}/general)
    """
    if not ALIENVAULT_OTX_API_KEY:
        return {}
    # limpiar dominio (quitar protocolo si viene con http://)
    dominio_limpio = dominio.replace("https://", "").replace("http://", "").split("/")[0]
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(dominio_limpio)}/general"
    data = _get_json(url, headers={"X-OTX-API-KEY": ALIENVAULT_OTX_API_KEY})
    pulsos = data.get("pulse_info", {}).get("count", 0)
    malicioso = len(data.get("validation", [])) > 0
    return {"otx_pulsos": pulsos, "otx_malicioso": malicioso}


def _otx_hash(hash_val: str) -> dict:
    """
    Fuente: https://otx.alienvault.com/api (endpoint /indicators/file/{hash}/general)
    """
    if not ALIENVAULT_OTX_API_KEY:
        return {}
    url = f"https://otx.alienvault.com/api/v1/indicators/file/{urllib.parse.quote(hash_val)}/general"
    data = _get_json(url, headers={"X-OTX-API-KEY": ALIENVAULT_OTX_API_KEY})
    pulsos = data.get("pulse_info", {}).get("count", 0)
    return {"otx_pulsos": pulsos}


# ─── VirusTotal v3 — Reputación de hash ──────────────────────────────────────

def _virustotal_hash(hash_val: str) -> dict:
    """
    Fuente: https://developers.virustotal.com/reference/file-info
    Requiere VIRUSTOTAL_API_KEY en config.py.
    Free tier: 500 lookups/día, 4/minuto.
    """
    if not VIRUSTOTAL_API_KEY:
        return {}
    url = f"https://www.virustotal.com/api/v3/files/{urllib.parse.quote(hash_val)}"
    data = _get_json(url, headers={"x-apikey": VIRUSTOTAL_API_KEY})
    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    if not stats:
        return {"vt_no_encontrado": True}
    malicioso = stats.get("malicious", 0)
    total = sum(stats.values())
    categoria = ""
    # intentar extraer categoria de amenaza
    nombres = attrs.get("popular_threat_classification", {})
    if nombres:
        cats = nombres.get("suggested_threat_label", "")
        categoria = cats
    return {
        "vt_malicioso": malicioso,
        "vt_total": total,
        "vt_categoria": categoria,
    }


# ─── Función principal ────────────────────────────────────────────────────────

def enriquecer_iocs(ataque: dict) -> dict:
    """
    Enriquece todos los IoCs del log de ataque con fuentes OSINT.
    Devuelve un dict con claves: ip, dominio, hash.
    Las claves ausentes significan que la API no está configurada o falló.
    """
    resultado = {}
    ioc_source = ataque.get("_ioc_source", "synthetic")

    # ── IP de origen ──────────────────────────────────────────────────────────
    ip = ataque.get("ip_origen", "")
    if ip:
        print(f"  [OSINT] Enriqueciendo IP {ip}...")
        geo = _ip_api(ip)
        time.sleep(0.3)
        abuse = _abuseipdb(ip)
        time.sleep(0.3)
        otx = _otx_ip(ip)
        resultado["ip"] = {**geo, **abuse, **otx, "ioc_source": ioc_source}

    # ── Dominio C2 ────────────────────────────────────────────────────────────
    dominio = ataque.get("dominio", "")
    if dominio:
        print(f"  [OSINT] Enriqueciendo dominio {dominio}...")
        otx_dom = _otx_dominio(dominio)
        time.sleep(0.3)
        resultado["dominio"] = {**otx_dom, "ioc_source": ioc_source}

    # ── Hash del payload ──────────────────────────────────────────────────────
    hash_val = ataque.get("hash_payload", "")
    if hash_val:
        print(f"  [OSINT] Enriqueciendo hash {hash_val[:16]}...")
        vt = _virustotal_hash(hash_val)
        time.sleep(0.3)
        otx_h = _otx_hash(hash_val)
        resultado["hash"] = {**vt, **otx_h, "ioc_source": ioc_source}

    return resultado

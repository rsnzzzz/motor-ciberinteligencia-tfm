"""
ioc_export.py — Exportación de IoCs a CSV (estándar CTI)

Genera un CSV con todos los Indicadores de Compromiso del incidente,
organizados por tipo, con metadatos CTI: actor, TLP, kill-chain, TTPs.
Compatible con importación directa en MISP, OpenCTI y TheHive.
"""
import csv
import os
from datetime import datetime


_COLUMNAS = [
    "tipo_ioc",
    "valor",
    "actor_amenaza",
    "familia_malware",
    "confianza_pct",
    "nivel_confianza",
    "tlp_nivel",
    "fase_kill_chain",
    "ttps_mitre",
    "fecha_informe",
    "fuente",
    "notas",
]


def _detectar_hash_type(valor: str) -> str:
    n = len(valor.replace(" ", ""))
    if n == 32:  return "Hash-MD5"
    if n == 40:  return "Hash-SHA1"
    if n == 64:  return "Hash-SHA256"
    return "Hash"


def exportar_iocs_csv(log_ataque: dict, resultado_analisis: dict,
                      tlp: dict = None, kill_chain: list = None) -> dict:
    """
    Exporta todos los IoCs del log a un fichero CSV.
    Devuelve un dict con metadatos para el anexo del PDF.
    """
    # ── Recolectar IoCs de todos los campos ───────────────────────────────────
    ips      = log_ataque.get("ips_todas")      or ([log_ataque["ip_origen"]]    if log_ataque.get("ip_origen")    else [])
    dominios = log_ataque.get("dominios_todos") or ([log_ataque["dominio"]]      if log_ataque.get("dominio")      else [])
    hashes   = log_ataque.get("hashes_todos")   or ([log_ataque["hash_payload"]] if log_ataque.get("hash_payload") else [])
    uas      = log_ataque.get("user_agents_todos") or ([log_ataque["user_agent"]] if log_ataque.get("user_agent")  else [])
    pdns     = log_ataque.get("passive_dns", []) or []

    # ── Metadatos comunes ─────────────────────────────────────────────────────
    actor    = resultado_analisis.get("grupo", "Desconocido")
    malware  = resultado_analisis.get("malware", "Desconocido")
    conf_pct = resultado_analisis.get("confianza", "0%").replace("%", "")
    conf_niv = resultado_analisis.get("confianza_nivel", "Sin evidencia")
    tlp_niv  = tlp.get("nivel", "AMBER") if tlp else "AMBER"
    ttps     = "; ".join(resultado_analisis.get("tecnicas", [])[:6])
    # kill_chain devuelve {"fases": [...], "fases_activas": [nombre, ...]}
    if kill_chain and isinstance(kill_chain, dict):
        activas = kill_chain.get("fases_activas", [])
        kc_fase = activas[0] if activas else "Unknown"
    elif kill_chain and isinstance(kill_chain, list):
        kc_fase = kill_chain[0]
    else:
        kc_fase = "Unknown"
    fecha    = datetime.now().strftime("%Y-%m-%d")

    filas = []

    for ip in ips:
        if ip:
            filas.append(["IP", ip, actor, malware, conf_pct, conf_niv,
                          tlp_niv, kc_fase, ttps, fecha, "Motor CTI TFM", "C2 / Origen"])

    for dom in dominios:
        if dom:
            filas.append(["Dominio", dom, actor, malware, conf_pct, conf_niv,
                          tlp_niv, kc_fase, ttps, fecha, "Motor CTI TFM", "C2 / Exfiltración"])

    for dom in pdns:
        if dom and dom not in dominios:
            filas.append(["Dominio-PDNS", dom, actor, malware, conf_pct, conf_niv,
                          tlp_niv, kc_fase, ttps, fecha, "Motor CTI TFM", "Passive DNS"])

    for h in hashes:
        if h:
            tipo = _detectar_hash_type(h)
            filas.append([tipo, h, actor, malware, conf_pct, conf_niv,
                          tlp_niv, kc_fase, ttps, fecha, "Motor CTI TFM", "Payload / Artefacto"])

    for ua in uas:
        if ua:
            filas.append(["User-Agent", ua[:120], actor, malware, conf_pct, conf_niv,
                          tlp_niv, kc_fase, ttps, fecha, "Motor CTI TFM", "Herramienta / Beacon"])

    # ── Escribir CSV ──────────────────────────────────────────────────────────
    nombre_csv = "iocs_export.csv"
    with open(nombre_csv, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(_COLUMNAS)
        w.writerows(filas)

    total = len(filas)
    print(f"[IoC Export] {total} indicadores → {nombre_csv}")

    # ── Contadores por tipo para el PDF ──────────────────────────────────────
    contadores = {}
    muestras   = {}
    for fila in filas:
        t = fila[0]
        contadores[t] = contadores.get(t, 0) + 1
        if t not in muestras:
            muestras[t] = []
        if len(muestras[t]) < 5:
            muestras[t].append(fila[1])

    return {
        "fichero":    nombre_csv,
        "total":      total,
        "por_tipo":   contadores,
        "muestras":   muestras,
        "actor":      actor,
        "tlp":        tlp_niv,
        "fecha":      fecha,
        "tiene_lote": total > 1,
    }

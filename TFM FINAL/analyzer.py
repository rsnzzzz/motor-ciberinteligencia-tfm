import json

def cargar_pool_amenazas(ruta_json='threat_pool.json'):
    with open(ruta_json, 'r') as f:
        return json.load(f)['scenarios']

def analizar_ataque(log):
    """
    Analiza un log devuelto por get_random_attack() y aplica
    el sistema estricto de puntuación basado en indicadores reales.

    Devuelve el grupo ganador más una lista 'hipotesis' con el top-3
    (Analysis of Competing Hypotheses) para que el analista pueda
    evaluar la solidez de la atribución.
    """
    scenarios = cargar_pool_amenazas()

    resultados = []

    # Normalizar campos a listas para soportar tanto modo sintético (1 valor)
    # como modo incidente real (lote de IoCs)
    _ips      = log.get("ips_todas")      or ([log["ip_origen"]]    if log.get("ip_origen")    else [])
    _dominios = log.get("dominios_todos") or ([log["dominio"]]      if log.get("dominio")      else [])
    _hashes   = log.get("hashes_todos")   or ([log["hash_payload"]] if log.get("hash_payload") else [])
    _uas      = log.get("user_agents_todos") or ([log["user_agent"]] if log.get("user_agent")  else [])

    for apt in scenarios:
        tecnicas = []
        infra_pts = malware_pts = ttp_pts = victim_pts = 0

        # 1. Infraestructura (Máx 20) — OR sobre el lote completo
        if apt["ip"] and apt["ip"] in _ips:
            infra_pts += 6
        if apt["domain"] and apt["domain"] in _dominios:
            infra_pts += 8
        log_pdns = log.get("passive_dns", [])
        if isinstance(log_pdns, list) and any(pdns in apt["passive_dns"] for pdns in log_pdns):
            infra_pts += 6

        # 2. Malware / Herramientas (Máx 25) — OR sobre el lote completo
        if apt["user_agent"] and any(apt["user_agent"] in ua for ua in _uas):
            malware_pts += 10
        if apt["payload_hash"] and apt["payload_hash"] in _hashes:
            malware_pts += 15

        # 3. TTP / MITRE ATT&CK (Máx 40 en total)
        if apt["path"] in log.get("ruta_y_payload", ""):
            ttp_pts += 10
            tecnicas.append(apt["mitre_id"])
        log_tacticas = log.get("tacticas_secundarias", [])
        if isinstance(log_tacticas, list) and any(t in apt["secondary_tactics"] for t in log_tacticas):
            ttp_pts += 30
            for t in log_tacticas:
                if t in apt["secondary_tactics"] and t not in tecnicas:
                    tecnicas.append(t)

        # 4. Victimología / Targeting (Máx 15 en total)
        if log.get("sector_victima") == apt["target_sector"]:
            victim_pts += 8
        if log.get("pais_victima") == apt["target_country"]:
            victim_pts += 7

        puntos = infra_pts + malware_pts + ttp_pts + victim_pts

        if puntos > 0:
            resultados.append({
                "grupo":   apt["name"],
                "malware": apt.get("malware_name", "Desconocido"),
                "tecnicas": tecnicas,
                "puntos":  puntos,
                "scores_eje": {
                    "ttp":          {"pts": ttp_pts,     "max": 40, "pct": round(ttp_pts / 40 * 100)},
                    "malware":      {"pts": malware_pts, "max": 25, "pct": round(malware_pts / 25 * 100)},
                    "infra":        {"pts": infra_pts,   "max": 20, "pct": round(infra_pts / 20 * 100)},
                    "victimologia": {"pts": victim_pts,  "max": 15, "pct": round(victim_pts / 15 * 100)},
                },
            })

    _scores_vacio = {
        "ttp":          {"pts": 0, "max": 40, "pct": 0},
        "malware":      {"pts": 0, "max": 25, "pct": 0},
        "infra":        {"pts": 0, "max": 20, "pct": 0},
        "victimologia": {"pts": 0, "max": 15, "pct": 0},
    }
    if not resultados:
        return {
            "grupo": "Desconocido",
            "malware": "Ninguno detectado",
            "tecnicas": [],
            "confianza": "0%",
            "hipotesis": [],
            "scores_eje": _scores_vacio,
        }

    resultados.sort(key=lambda x: x["puntos"], reverse=True)
    ganador = resultados[0]

    # QW-1 — Mapa de confianza numérica a niveles MITRE CTI
    _pts = ganador["puntos"]
    if _pts >= 70:
        _nivel = "Probable"
    elif _pts >= 40:
        _nivel = "Posible"
    elif _pts > 0:
        _nivel = "No confirmado"
    else:
        _nivel = "Sin evidencia"

    # QW-2 — Detección de atribución ambigua (gap ACH < 15 %)
    _ambigua = False
    if len(resultados) >= 2:
        h2_pts = resultados[1]["puntos"]
        if _pts > 0 and ((_pts - h2_pts) / _pts) < 0.15:
            _ambigua = True

    # Top-3 para ACH (Analysis of Competing Hypotheses)
    hipotesis = [
        {"grupo": r["grupo"], "malware": r["malware"], "puntos": r["puntos"]}
        for r in resultados[:3]
    ]

    return {
        "grupo":              ganador["grupo"],
        "malware":            ganador["malware"],
        "tecnicas":           ganador["tecnicas"],
        "confianza":          f"{_pts}%",
        "confianza_nivel":    _nivel,
        "atribucion_ambigua": _ambigua,
        "hipotesis":          hipotesis,
        "scores_eje":         ganador["scores_eje"],
    }

if __name__ == "__main__":
    # Test rápido
    import generator
    log_prueba = generator.get_random_attack()
    print("Log:")
    print(json.dumps(log_prueba, indent=2))
    print("\nAnálisis:")
    print(json.dumps(analizar_ataque(log_prueba), indent=2))

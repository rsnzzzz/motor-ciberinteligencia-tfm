"""
eval_scorer.py — Evaluación del motor de atribución CTI

Ejecuta el motor sobre los 34 escenarios del pool y mide cuántos atribuye
correctamente. El resultado esperado es 100% porque los datos de prueba son
los mismos que usa el motor para puntuar (scoring circular por diseño).

Esto NO es una métrica de precisión real — es una validación de que el
pipeline funciona correctamente de principio a fin. La limitación está
documentada en la memoria del TFM (sección de Evaluación).

Uso:
    python eval_scorer.py              # Evaluación completa
    python eval_scorer.py --noisy      # Añade ruido a los IoCs (test de robustez)
    python eval_scorer.py --resumen    # Solo muestra la tabla final
"""

import argparse
import json
import random
import sys

from analyzer import cargar_pool_amenazas, analizar_ataque


def _construir_log(escenario: dict, modo_noisy: bool = False) -> dict:
    """
    Construye un log_ataque a partir de un escenario del pool.
    En modo noisy, corrompe algunos IoCs para simular datos imperfectos.
    """
    ip     = escenario["ip"]
    dominio = escenario["domain"]
    hash_p  = escenario["payload_hash"]
    ua      = escenario["user_agent"]
    ruta    = escenario["path"]

    if modo_noisy:
        # Corrompe aleatoriamente 1 o 2 IoCs para simular incertidumbre
        ruido = random.sample(["ip", "domain", "hash", "ua"], k=random.randint(1, 2))
        if "ip"     in ruido: ip      = f"10.{random.randint(0,255)}.{random.randint(0,255)}.1"
        if "domain" in ruido: dominio = f"noise-{random.randint(1000,9999)}.example.com"
        if "hash"   in ruido: hash_p  = "a" * len(hash_p)
        if "ua"     in ruido: ua      = "Mozilla/5.0 (compatible; GenericBot/1.0)"

    return {
        "ip_origen":            ip,
        "dominio":              dominio,
        "hash_payload":         hash_p,
        "user_agent":           ua,
        "ruta_y_payload":       ruta,
        "passive_dns":          escenario.get("passive_dns", []),
        "tacticas_secundarias": escenario.get("secondary_tactics", []),
        "sector_victima":       escenario.get("target_sector", ""),
        "pais_victima":         escenario.get("target_country", ""),
        "metodo_http":          escenario.get("method", "POST"),
        "hostname":             escenario.get("hostname", ""),
        "nombre_malware":       escenario.get("malware_name", ""),
        "timestamp":            "01/Jan/2026:00:00:00 +0000",
        "codigo_http":          200,
        "tamaño":               0,
        "protocolo":            "HTTP/1.1",
        "_ioc_source":          "eval",
    }


def evaluar(modo_noisy: bool = False, verbose: bool = True) -> dict:
    """
    Ejecuta el motor sobre todos los escenarios y devuelve las métricas.
    """
    escenarios = cargar_pool_amenazas()
    total      = len(escenarios)

    correctos  = 0
    fallidos   = []
    resultados = []

    for esc in escenarios:
        nombre_real = esc["name"]
        log         = _construir_log(esc, modo_noisy=modo_noisy)
        analisis    = analizar_ataque(log)
        predicho    = analisis.get("grupo", "Desconocido")
        confianza   = analisis.get("confianza", "0%")
        nivel       = analisis.get("confianza_nivel", "Sin evidencia")
        acierto     = (predicho == nombre_real)

        if acierto:
            correctos += 1
        else:
            fallidos.append({
                "real":     nombre_real,
                "predicho": predicho,
                "confianza": confianza,
            })

        resultados.append({
            "escenario": nombre_real,
            "predicho":  predicho,
            "confianza": confianza,
            "nivel":     nivel,
            "acierto":   acierto,
        })

    precision = round(correctos / total * 100, 1)

    if verbose:
        _imprimir_resultados(resultados, fallidos, total, correctos, precision, modo_noisy)

    return {
        "total":     total,
        "correctos": correctos,
        "fallidos":  len(fallidos),
        "precision": precision,
        "detalle":   resultados,
    }


def _imprimir_resultados(resultados, fallidos, total, correctos, precision, modo_noisy):
    modo_str = " [MODO NOISY — IoCs con ruido aleatorio]" if modo_noisy else ""
    print("\n" + "="*62)
    print(f"  EVALUACIÓN DEL MOTOR CTI — eval_scorer.py{modo_str}")
    print("="*62)
    print(f"\n  Pool evaluado : {total} escenarios")
    print(f"  Correctos     : {correctos}")
    print(f"  Fallidos      : {len(fallidos)}")
    print(f"  Precisión     : {precision}%")
    print()

    # Tabla de resultados
    print(f"  {'Escenario':<38} {'Predicho':<15} {'Conf':>6}  {'OK':>3}")
    print("  " + "-"*67)
    for r in resultados:
        marca = "✓" if r["acierto"] else "✗"
        esc   = r["escenario"][:37]
        pred  = r["predicho"][:14]
        print(f"  {esc:<38} {pred:<15} {r['confianza']:>6}  {marca:>3}")

    if fallidos:
        print("\n  CASOS FALLIDOS:")
        for f in fallidos:
            print(f"    ✗ Real: {f['real']} → Predicho: {f['predicho']} ({f['confianza']})")

    print("\n" + "="*62)

    if not modo_noisy:
        print("""
  NOTA METODOLÓGICA (importante para la defensa del TFM):
  ────────────────────────────────────────────────────────
  El resultado 100% es esperado y no representa precisión
  real del sistema. Los 34 escenarios de prueba contienen
  exactamente los mismos IoCs que el motor usa para puntuar
  (scoring circular por diseño del modo sintético).

  Este experimento valida que:
    1. El pipeline funciona de principio a fin sin errores
    2. La lógica de scoring es consistente y determinista
    3. No hay regresiones en el motor de atribución

  La precisión sobre datos reales depende de la cobertura
  del pool y se evalúa con el modo analizar_incidente.py.
  Esta limitación está documentada en la memoria del TFM.
        """)
    else:
        print("""
  MODO NOISY — Interpretación:
  ────────────────────────────
  Con IoCs corrompidos, el motor depende más de TTPs y
  victimología (ejes de mayor peso en la Pirámide del Dolor).
  Los fallos esperados revelan qué escenarios dependen
  demasiado de indicadores de bajo nivel (IPs, hashes).
        """)


def main():
    parser = argparse.ArgumentParser(
        description="Evalúa el motor de atribución CTI sobre los 34 escenarios del pool",
        epilog="Ver README.md sección 'Evaluación del sistema' para interpretación de resultados."
    )
    parser.add_argument("--noisy",   action="store_true", help="Corrompe IoCs aleatoriamente (test de robustez)")
    parser.add_argument("--resumen", action="store_true", help="Solo muestra métricas finales, sin tabla detallada")
    args = parser.parse_args()

    metricas = evaluar(modo_noisy=args.noisy, verbose=not args.resumen)

    if args.resumen:
        modo = "NOISY" if args.noisy else "NORMAL"
        print(f"[eval_scorer] Modo: {modo} | Total: {metricas['total']} | "
              f"Correctos: {metricas['correctos']} | Precisión: {metricas['precision']}%")

    sys.exit(0 if metricas["fallidos"] == 0 else 1)


if __name__ == "__main__":
    main()

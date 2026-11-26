"""
Módulo de narrativa dinámica CTI — Google Gemini 2.0 Flash
Genera texto contextualizado para los informes de inteligencia.
Fallback automático a texto estático si la API no está disponible.
"""
import os

try:
    from google import genai
    from google.genai import types
    _GEMINI_OK = True
except ImportError:
    _GEMINI_OK = False

_MODELO = "gemini-2.5-flash"


def _clientes():
    """Devuelve una lista de clientes Gemini, uno por cada API key disponible."""
    try:
        from config import GEMINI_API_KEYS
        keys = [k for k in GEMINI_API_KEYS if k]
    except (ImportError, AttributeError):
        keys = []

    if not keys:
        # Fallback a clave única
        try:
            from config import GEMINI_API_KEY
            keys = [GEMINI_API_KEY]
        except (ImportError, AttributeError):
            keys = [os.environ.get("GEMINI_API_KEY", "")]

    keys = [k for k in keys if k]
    if not keys:
        raise ValueError("No hay GEMINI_API_KEYS definidas en config.py ni en variables de entorno.")
    return [genai.Client(api_key=k) for k in keys]


def _generar_con_fallback(prompt: str, max_tokens: int) -> str:
    """
    Intenta generar contenido con cada API key en orden.
    Si una falla por cuota (429) o error, prueba la siguiente.
    """
    for i, cliente in enumerate(_clientes()):
        try:
            respuesta = cliente.models.generate_content(
                model=_MODELO,
                contents=prompt,
                config=types.GenerateContentConfig(
                    max_output_tokens=max_tokens,
                    thinking_config=types.ThinkingConfig(thinking_budget=0),
                ),
            )
            if i > 0:
                print(f"[LLM] Usando clave {i + 1} de {len(_clientes())}")
            return respuesta.text.strip()
        except Exception as exc:
            msg = str(exc)
            if "429" in msg or "quota" in msg.lower() or "exhausted" in msg.lower():
                print(f"[LLM] Clave {i + 1} sin cuota — probando siguiente...")
                continue
            raise  # Error distinto a cuota → propagar
    raise RuntimeError("Todas las claves Gemini han agotado su cuota.")


def _contexto(ataque: dict, analisis: dict, intel: dict) -> str:
    herramientas = []
    for items in intel.get("tools", {}).values():
        herramientas.extend(items[:2])

    return (
        f"Actor atribuido: {analisis.get('grupo', 'N/D')}\n"
        f"Confianza: {analisis.get('confianza', 'N/D')}\n"
        f"Modelo operativo: {intel.get('model', 'N/D')}\n"
        f"Victimas totales conocidas: {intel.get('victims_total', 'N/D')}\n"
        f"Sector objetivo: {ataque.get('sector_victima', 'N/D')}\n"
        f"Pais objetivo: {ataque.get('pais_victima', 'N/D')}\n"
        f"IP de origen: {ataque.get('ip_origen', 'N/D')}\n"
        f"Dominio C2: {ataque.get('dominio', 'N/D')}\n"
        f"Tecnicas MITRE ATT&CK: {', '.join(analisis.get('tecnicas', []))}\n"
        f"Herramientas del actor: {', '.join(herramientas[:6])}\n"
        f"Timestamp del incidente: {ataque.get('timestamp', 'N/D')}\n"
        f"Malware detectado: {analisis.get('malware', 'N/D')}\n"
    )


def generar_narrativa_bluf(ataque: dict, analisis: dict, intel: dict) -> str:
    """
    Genera el parrafo ejecutivo contextualizado para la seccion BLUF.
    Fallback a intel.description si la API no esta disponible.
    """
    fallback = intel.get("description", "Perfil de inteligencia no disponible.")

    if not _GEMINI_OK:
        return fallback

    try:
        contexto = _contexto(ataque, analisis, intel)
        prompt = (
            "Eres un analista de Ciberinteligencia (CTI) senior especializado en atribucion de amenazas. "
            "Escribe un parrafo ejecutivo en espanol (3-4 oraciones, maximo 120 palabras) para un informe CTI profesional.\n\n"
            "RESTRICCION CRITICA — ANTI-ALUCINACION:\n"
            "- USA UNICAMENTE los datos proporcionados en la seccion 'Datos del incidente' mas abajo.\n"
            "- NO inventes IPs, dominios, hashes, CVEs, tecnicas MITRE ni nombres de herramientas que no aparezcan en esos datos.\n"
            "- NO anadas informacion de conocimiento general sobre el actor que no este en los datos proporcionados.\n"
            "- Si un dato no esta disponible (N/D), omitelo; no lo sustituyas por un valor inventado.\n\n"
            "El parrafo debe:\n"
            "1. Contextualizar el incidente vinculando el actor con el sector y pais afectados (usando solo los datos reales)\n"
            "2. Mencionar las tecnicas MITRE detectadas tal como aparecen en los datos\n"
            "3. Indicar el nivel de riesgo y urgencia para el equipo de respuesta\n"
            "Usa lenguaje tecnico preciso, tono neutro y profesional. Solo el parrafo, sin titulo ni listas.\n\n"
            f"Datos del incidente (fuente verificada — no anadir datos externos):\n{contexto}"
        )
        texto = _generar_con_fallback(prompt, max_tokens=400)
        print(f"[LLM] Narrativa BLUF generada ({len(texto)} chars)")
        return texto

    except Exception as exc:
        print(f"[LLM] Fallback BLUF — {exc}")
        return fallback


def generar_valoracion_analista(ataque: dict, analisis: dict, intel: dict) -> dict:
    """
    Genera la valoracion de cierre del analista (seccion 10) en formato estructurado.
    El nivel de amenaza NO se pide aqui: el informe ya lo calcula de forma determinista
    a partir del % de confianza (ver sev_lbl/sev_col en la plantilla), y pedirselo tambien
    al LLM arriesga una clasificacion divergente e inconsistente con ese badge.
    Devuelve {} si la API no esta disponible o la respuesta no es JSON valido.
    """
    fallback = {}
    if not _GEMINI_OK:
        return fallback

    try:
        import json as _json
        contexto = _contexto(ataque, analisis, intel)
        prompt = (
            "Eres un analista de Ciberinteligencia (CTI) senior. "
            "A partir de los datos del incidente, redacta la valoracion de cierre para un informe CTI.\n\n"
            "RESTRICCION CRITICA — ANTI-ALUCINACION:\n"
            "- USA UNICAMENTE los datos proporcionados en la seccion 'Datos del incidente' mas abajo.\n"
            "- NO inventes IPs, dominios, hashes, CVEs, tecnicas MITRE ni nombres de herramientas adicionales.\n"
            "- NO cites campanas, incidentes, fechas ni victimas concretas que no esten en los datos.\n"
            "- Si un dato no esta disponible (N/D), omitelo sin inventar un sustituto.\n"
            "- NO clasifiques el nivel de amenaza (CRITICO/ALTO/MEDIO): eso ya lo calcula el sistema por separado.\n\n"
            "Devuelve UNICAMENTE un objeto JSON con este formato exacto (sin markdown, sin texto extra):\n"
            "{\n"
            '  "estado_campana": "<etiqueta de 2-4 palabras, ej. Incidente focalizado / Posible campana activa / Ataque oportunista aislado>",\n'
            '  "justificacion_campana": "<1-2 frases: por que, basandote solo en los datos>",\n'
            '  "outlook_evolucion": "<1-2 frases: proyeccion a corto plazo — probabilidad de reintento o escalada, o de que se apague, segun el patron del actor>",\n'
            '  "acciones_criticas_liderazgo": ["<decision ejecutiva 1>", "<decision ejecutiva 2>"],\n'
            '  "recomendacion_escalado": "<1-2 frases: a quien notificar/escalar y por que>"\n'
            "}\n\n"
            "Reglas para 'acciones_criticas_liderazgo':\n"
            "- Maximo 3 items. Son DECISIONES DE NEGOCIO que requieren autoridad ejecutiva "
            "(ej. aislar un segmento aunque pare operativa, autorizar contacto con negociador o aseguradora, "
            "activar comunicacion a clientes), NO tareas tecnicas de SOC — esas ya estan en la Seccion 8 del informe.\n"
            "- SOLO JSON valido, sin bloques ```json ni texto fuera del objeto.\n\n"
            f"Datos del incidente (fuente verificada — no anadir datos externos):\n{contexto}"
        )
        texto = _generar_con_fallback(prompt, max_tokens=500)
        texto = texto.strip()
        if texto.startswith("```"):
            texto = texto.split("\n", 1)[-1]
        if texto.endswith("```"):
            texto = texto.rsplit("```", 1)[0]
        resultado = _json.loads(texto.strip())
        print(f"[LLM] Valoracion analista generada (estado: {resultado.get('estado_campana', 'N/D')})")
        return resultado

    except Exception as exc:
        print(f"[LLM] Fallback valoracion analista — {exc}")
        return fallback


def generar_pirs_multiples(ataque: dict, analisis: dict, intel: dict) -> list:
    """
    Genera una lista de 3-4 PIRs (Priority Intelligence Requirements) para el informe.
    Cubre 4 ángulos distintos: actividad actual, infraestructura C2, alcance de campaña
    y evolución del malware/TTPs.
    Fallback automático a PIRs de plantilla si la API no está disponible.
    Ref: SANS — Priority Intelligence Requirements.
    """
    grupo    = analisis.get("grupo",          "el actor")
    sector   = ataque.get("sector_victima",   "el sector objetivo")
    pais     = ataque.get("pais_victima",     "la región objetivo")
    dominio  = ataque.get("dominio",          "N/D")
    malware  = analisis.get("malware",        "el malware detectado")
    tecnicas = analisis.get("tecnicas", [])
    tecnica_acceso = tecnicas[0] if tecnicas else "técnicas avanzadas"

    fallback = [
        f"¿Está {grupo} ejecutando una campaña activa contra el sector {sector} en {pais} mediante {tecnica_acceso}?",
        f"¿Sigue operativa la infraestructura C2 ({dominio}) asociada a este incidente?",
        f"¿Han sido comprometidas otras organizaciones del sector {sector} por {grupo} en los últimos 30 días?",
        f"¿Ha evolucionado {malware} respecto a muestras anteriores conocidas en bases de datos de amenazas?",
    ]

    if not _GEMINI_OK:
        return fallback

    try:
        contexto = _contexto(ataque, analisis, intel)
        prompt = (
            "Eres un analista de Ciberinteligencia senior. "
            "Genera exactamente 4 PIRs (Priority Intelligence Requirements) en español para este incidente CTI. "
            "Cada PIR debe ser una pregunta específica, accionable y distinta, relevante para el CISO. "
            "Máximo 30 palabras por PIR. "
            "Los 4 PIRs deben cubrir estos ángulos distintos:\n"
            "  1. Actividad actual del actor (¿sigue activo? ¿campaña en curso?)\n"
            "  2. Estado de la infraestructura C2 identificada\n"
            "  3. Alcance de la campaña (otros sectores, países, víctimas)\n"
            "  4. Evolución del malware o las TTPs observadas\n\n"
            "RESTRICCIÓN: Devuelve SOLO las 4 preguntas, una por línea, "
            "sin numeración, viñetas, títulos ni texto adicional.\n\n"
            f"Datos:\n{contexto}"
        )
        texto = _generar_con_fallback(prompt, max_tokens=280)
        lineas = [l.strip().lstrip("0123456789.-) ") for l in texto.splitlines() if l.strip()]
        lineas = [l for l in lineas if "?" in l]
        if len(lineas) >= 2:
            print(f"[LLM] {len(lineas)} PIRs generados")
            return lineas[:4]
        return fallback
    except Exception as exc:
        print(f"[LLM] Fallback PIRs múltiples — {exc}")
        return fallback


def generar_arsenal_narrativa(actor: str, intel: dict, cves: list) -> dict:
    """
    Para cada herramienta del arsenal genera una descripción de cómo la usa el actor.
    Devuelve: {"herramientas": {nombre: descripcion}, "cve_usos": {cve_id: descripcion}}
    Fallback: dicts vacíos.
    """
    fallback = {"herramientas": {}, "cve_usos": {}}

    if not _GEMINI_OK:
        return fallback

    try:
        # Construir lista plana de todas las herramientas con su categoría
        tools_dict = intel.get("tools", {})
        herramientas_txt = ""
        todas_herramientas = []
        for categoria, items in tools_dict.items():
            for tool in items:
                herramientas_txt += f"  [{categoria}] {tool}\n"
                todas_herramientas.append(tool)

        cves_txt = ""
        for c in cves:
            cves_txt += f"  - {c['cve_id']} ({c.get('producto', '')}, CVSS {c.get('cvss', '?')})\n"

        if not todas_herramientas and not cves_txt:
            return fallback

        prompt = (
            "Eres un analista CTI senior especializado en grupos de ransomware y APT. "
            "Usa SOLO los datos proporcionados — no inventes herramientas ni CVEs adicionales.\n\n"
            f"Actor: {actor}\n\n"
            f"Herramientas del arsenal (formato [Categoría] Herramienta):\n"
            f"{herramientas_txt or '  (no disponible)'}\n"
            f"CVEs documentados:\n{cves_txt or '  (no disponible)'}\n\n"
            "Devuelve ÚNICAMENTE un objeto JSON con este formato exacto (sin markdown, sin texto extra):\n"
            "{\n"
            '  "herramientas": {\n'
            '    "<nombre exacto de la herramienta tal como aparece en la lista>": '
            '"<1-2 frases en español: para qué fase del ataque la usa este actor y cómo la emplea concretamente>"\n'
            "  },\n"
            '  "cve_usos": {\n'
            '    "<cve_id>": "<1 frase: cómo explota este actor este CVE>"\n'
            "  }\n"
            "}\n\n"
            "Requisitos:\n"
            "- herramientas: incluye TODAS las herramientas de la lista, sin excepción\n"
            "- Cada descripción: 20-40 palabras, técnica, específica para este actor\n"
            "- Usa los nombres de herramienta EXACTAMENTE como aparecen en la lista\n"
            "- cve_usos: incluye solo los CVEs de la lista; si no hay CVEs devuelve {}\n"
            "- SOLO JSON válido, sin bloques ```json ni texto fuera del objeto"
        )

        import json as _json
        texto = _generar_con_fallback(prompt, max_tokens=1500)

        texto = texto.strip()
        if texto.startswith("```"):
            texto = texto.split("\n", 1)[-1]
        if texto.endswith("```"):
            texto = texto.rsplit("```", 1)[0]
        texto = texto.strip()

        resultado = _json.loads(texto)
        n_tools = len(resultado.get("herramientas", {}))
        n_cves  = len(resultado.get("cve_usos", {}))
        print(f"[LLM] Arsenal narrativa generada ({n_tools} herramientas, {n_cves} CVEs)")
        return {
            "herramientas": resultado.get("herramientas", {}),
            "cve_usos":     resultado.get("cve_usos", {}),
        }

    except Exception as exc:
        print(f"[LLM] Fallback arsenal narrativa — {exc}")
        return fallback


def generar_mitigaciones_llm(grupo: str, tecnicas: list, cves: list) -> list:
    """
    Genera una mitigación específica por cada TTP detectada en el incidente.
    Devuelve: [{"tid": str, "tecnica": str, "mitigacion": str, "prioridad": str}]
    Prioridad: CRÍTICA / ALTA / MEDIA
    Fallback: lista vacía.
    """
    fallback = []
    if not _GEMINI_OK or not tecnicas:
        return fallback

    try:
        import json as _json

        tids_txt = "\n".join(f"  - {t}" for t in tecnicas[:12])
        cves_txt = "\n".join(f"  - {c['cve_id']} ({c.get('producto','')})" for c in cves[:5]) or "  (ninguno)"

        prompt = (
            "Eres un analista CTI senior. Genera una contramedida técnica concreta "
            "por cada técnica MITRE ATT&CK detectada en el incidente.\n\n"
            f"Actor: {grupo}\n"
            f"TTPs detectadas:\n{tids_txt}\n"
            f"CVEs explotados:\n{cves_txt}\n\n"
            "Devuelve ÚNICAMENTE un JSON válido con este formato (sin markdown, sin texto extra):\n"
            '{"mitigaciones": [\n'
            '  {"tid": "T1486", "tecnica": "Data Encrypted for Impact", '
            '"mitigacion": "Acción técnica concreta de 20-35 palabras en español.", '
            '"prioridad": "CRÍTICA"}\n'
            "]}\n\n"
            "Reglas:\n"
            "- Una entrada por cada TID de la lista. No inventes TTPs adicionales.\n"
            "- tecnica: nombre oficial MITRE en inglés (máx 6 palabras).\n"
            "- mitigacion: acción inmediata y concreta, orientada a blue team.\n"
            "- prioridad: CRÍTICA (impacto directo/ransomware/exfil), "
            "ALTA (persistence/lateral movement), MEDIA (reconnaissance/discovery).\n"
            "- SOLO JSON válido."
        )

        texto = _generar_con_fallback(prompt, max_tokens=1200)
        texto = texto.strip()
        if texto.startswith("```"):
            texto = texto.split("\n", 1)[-1]
        if texto.endswith("```"):
            texto = texto.rsplit("```", 1)[0]
        texto = texto.strip()

        resultado = _json.loads(texto)
        mits = resultado.get("mitigaciones", [])
        print(f"[LLM] Mitigaciones LLM generadas ({len(mits)} TTPs)")
        return mits

    except Exception as exc:
        print(f"[LLM] Fallback mitigaciones — {exc}")
        return fallback


def generar_pir(ataque: dict, analisis: dict, intel: dict) -> str:
    """
    Genera la Pregunta de Inteligencia Prioritaria (PIR) del informe.
    Fallback automatico sin LLM: construye la pregunta desde plantilla.
    Ref: SANS — Priority Intelligence Requirements https://www.sans.org/blog/
    """
    grupo = analisis.get("grupo", "el actor")
    sector = ataque.get("sector_victima", "el sector objetivo")
    pais = ataque.get("pais_victima", "la region objetivo")
    tecnicas = analisis.get("tecnicas", [])
    tecnica_acceso = tecnicas[0] if tecnicas else "tecnicas avanzadas"

    # Fallback: PIR generado por plantilla (no requiere LLM)
    fallback = (
        f"¿Esta {grupo} ejecutando una campana activa contra el sector "
        f"{sector} en {pais} mediante {tecnica_acceso}?"
    )

    if not _GEMINI_OK:
        return fallback

    try:
        contexto = _contexto(ataque, analisis, intel)
        prompt = (
            "Eres un analista de Ciberinteligencia senior. "
            "Genera UNA SOLA pregunta de inteligencia prioritaria (PIR) en espanol "
            "para este incidente. Maximo 25 palabras. "
            "La pregunta debe ser especifica, accionable y relevante para el CISO. "
            "Empieza con '¿Esta', '¿Ha', '¿Existe' o similar. "
            "Solo la pregunta, sin explicaciones ni puntuacion adicional.\n\n"
            f"Datos:\n{contexto}"
        )
        texto = _generar_con_fallback(prompt, max_tokens=60)
        print(f"[LLM] PIR generado: {texto[:80]}")
        return texto

    except Exception as exc:
        print(f"[LLM] Fallback PIR — usando plantilla")
        return fallback

"""
detection_rules.py — Genera reglas de detección Sigma y YARA
a partir de los IoCs y TTPs observados en el incidente.

Sigma v1.0: https://sigmahq.io/
YARA: https://yara.readthedocs.io/
"""
import hashlib
import os
import re

try:
    from google import genai
    from google.genai import types
    _GEMINI_OK = True
except ImportError:
    _GEMINI_OK = False

_MODELO = "gemini-2.5-flash"


def _clientes():
    try:
        from config import GEMINI_API_KEYS
        keys = [k for k in GEMINI_API_KEYS if k]
    except (ImportError, AttributeError):
        keys = []
    if not keys:
        try:
            from config import GEMINI_API_KEY
            keys = [GEMINI_API_KEY]
        except (ImportError, AttributeError):
            keys = [os.environ.get("GEMINI_API_KEY", "")]
    keys = [k for k in keys if k]
    if not keys:
        raise ValueError("Sin GEMINI_API_KEYS.")
    return [genai.Client(api_key=k) for k in keys]


def _llm(prompt: str, max_tokens: int) -> str:
    for i, cliente in enumerate(_clientes()):
        try:
            resp = cliente.models.generate_content(
                model=_MODELO,
                contents=prompt,
                config=types.GenerateContentConfig(
                    max_output_tokens=max_tokens,
                    thinking_config=types.ThinkingConfig(thinking_budget=0),
                ),
            )
            return resp.text.strip()
        except Exception as exc:
            msg = str(exc)
            if "429" in msg or "quota" in msg.lower():
                continue
            raise
    raise RuntimeError("Cuota Gemini agotada.")


def _sigma_id(ip: str, dominio: str) -> str:
    raw = f"{ip}{dominio}".encode()
    h = hashlib.md5(raw).hexdigest()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def _safe_var(s: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]", "_", s)[:30]


# ─── Sigma ────────────────────────────────────────────────────────────────────

def generar_sigma(log_ataque: dict, resultado_analisis: dict, intel: dict = None) -> str:
    """
    Genera una regla Sigma v1.0 a partir de los IoCs del incidente.
    Fallback a plantilla estructurada si el LLM no está disponible.
    """
    ip       = log_ataque.get("ip_origen", "")
    dominio  = log_ataque.get("dominio", "")
    ua       = log_ataque.get("user_agent", "")
    ruta     = log_ataque.get("ruta_y_payload", "")
    grupo    = resultado_analisis.get("grupo", "Actor desconocido")
    malware  = resultado_analisis.get("malware", "")
    tecnicas = resultado_analisis.get("tecnicas", [])
    fecha    = log_ataque.get("timestamp", "")[:11].replace("/", "-") or "2026-06-24"

    tids = list(dict.fromkeys(
        re.match(r"T\d{4}", t).group() for t in tecnicas if re.match(r"T\d{4}", t)
    ))
    _all_tags = ["attack.command_and_control"] + [f"attack.{t.lower()}" for t in tids]
    tags_lines = "\n".join(f"    - {tag}" for tag in _all_tags) if tids else "    - attack.command_and_control\n    - attack.t1071"
    sig_id = _sigma_id(ip, dominio)

    fallback = f"""title: Detección — {grupo} ({malware})
id: {sig_id}
status: experimental
description: >
    Detecta actividad de {grupo} ({malware}) basada en IoCs del incidente CTI.
    IP C2 {ip}, dominio {dominio}. TTPs: {', '.join(tids[:4]) or 'N/D'}.
references:
    - https://attack.mitre.org/
author: Motor de Ciberinteligencia CTI — TFM
date: {fecha}
tags:
{tags_lines}
logsource:
    category: network_connection
    product: windows
detection:
    ip_c2:
        DestinationIp: '{ip}'
    dominio_c2:
        dns.question.name: '{dominio}'
    ruta_sospechosa:
        cs-uri-stem|contains: '{ruta}'
    condition: ip_c2 or dominio_c2 or ruta_sospechosa
falsepositives:
    - Tráfico legítimo hacia estas IPs/dominios (verificar contexto)
    - Herramientas de auditoría internas
level: high"""

    if not _GEMINI_OK:
        return fallback

    try:
        prompt = (
            "Eres un experto en detección de amenazas. "
            "Genera UNA regla Sigma v1.0 en YAML para detectar actividad del actor de amenaza descrito. "
            "RESTRICCIÓN CRÍTICA — ANTI-ALUCINACIÓN:\n"
            "  - Usa ÚNICAMENTE los IoCs proporcionados: IPs, dominios, rutas, user-agent y técnicas listadas.\n"
            "  - NO inventes claves de registro, nombres de proceso, rutas de fichero ni CVEs no indicados.\n"
            "  - El campo 'id' debe ser el UUID proporcionado sin modificar.\n"
            "  - El resultado debe ser YAML puro, sin bloques de código markdown.\n\n"
            f"IoCs verificados:\n"
            f"  ip_c2: {ip}\n"
            f"  dominio_c2: {dominio}\n"
            f"  user_agent: {ua}\n"
            f"  ruta_payload: {ruta}\n"
            f"  grupo: {grupo}\n"
            f"  malware: {malware}\n"
            f"  tecnicas_mitre: {', '.join(tids[:6])}\n"
            f"  sigma_id: {sig_id}\n"
            f"  fecha: {fecha}\n\n"
            "Genera la regla Sigma ahora (YAML puro, sin ``` ni etiquetas):"
        )
        texto = _llm(prompt, max_tokens=600)
        texto = re.sub(r"^```yaml\s*", "", texto, flags=re.M)
        texto = re.sub(r"^```\s*", "", texto, flags=re.M)
        if "title:" in texto and "detection:" in texto:
            print(f"[Rules] Sigma generado por LLM ({len(texto)} chars)")
            return texto.strip()
        return fallback
    except Exception as exc:
        print(f"[Rules] Fallback Sigma — {exc}")
        return fallback


# ─── YARA ─────────────────────────────────────────────────────────────────────

def generar_yara(log_ataque: dict, resultado_analisis: dict) -> str:
    """
    Genera una regla YARA a partir de IoCs del incidente.
    Fallback a plantilla estructurada si el LLM no está disponible.
    """
    ip      = log_ataque.get("ip_origen", "")
    dominio = log_ataque.get("dominio", "")
    hash_v  = log_ataque.get("hash_payload", "")
    ua      = log_ataque.get("user_agent", "")
    grupo   = resultado_analisis.get("grupo", "Actor")
    malware = resultado_analisis.get("malware", "Malware")
    fecha   = log_ataque.get("timestamp", "")[:11].replace("/", " ") or "2026-06-24"
    tecnicas = resultado_analisis.get("tecnicas", [])
    tids     = [re.match(r"T\d{4}", t).group() for t in tecnicas if re.match(r"T\d{4}", t)]

    hlen = len(hash_v)
    hash_import    = ""
    hash_condition = ""
    if hlen == 32:
        hash_import    = 'import "hash"\n\n'
        hash_condition = f'\n        or hash.md5(0, filesize) == "{hash_v}"'
    elif hlen == 64:
        hash_import    = 'import "hash"\n\n'
        hash_condition = f'\n        or hash.sha256(0, filesize) == "{hash_v}"'

    rule_name = _safe_var(f"{grupo}_{malware}_IOC")
    ua_short  = ua[:60].replace('"', "'") if ua else ""

    fallback = f"""{hash_import}rule {rule_name} {{
    meta:
        description = "Detecta artefactos de {malware} ({grupo}) — Informe CTI"
        author      = "Motor de Ciberinteligencia CTI — TFM"
        date        = "{fecha}"
        mitre       = "{', '.join(tids[:4])}"
        reference   = "https://attack.mitre.org/"
        tlp         = "AMBER"

    strings:
        $c2_domain  = "{dominio}" ascii nocase
        $c2_ip      = "{ip}" ascii
        $ua_string  = "{ua_short}" ascii nocase

    condition:
        any of ($c2_domain, $c2_ip, $ua_string){hash_condition}
}}"""

    if not _GEMINI_OK:
        return fallback

    try:
        prompt = (
            "Eres un experto en análisis de malware. "
            "Genera UNA regla YARA para detectar el malware/actividad descrita. "
            "RESTRICCIÓN CRÍTICA — ANTI-ALUCINACIÓN:\n"
            "  - Usa ÚNICAMENTE los IoCs proporcionados: hash, IP, dominio, user-agent.\n"
            "  - NO inventes strings de código, offsets ni patrones de bytes no indicados.\n"
            "  - El resultado debe ser código YARA puro, sin bloques de código markdown.\n\n"
            f"IoCs verificados:\n"
            f"  hash_payload: {hash_v} (longitud {hlen}: {'MD5' if hlen==32 else 'SHA256' if hlen==64 else 'otro'})\n"
            f"  ip_c2: {ip}\n"
            f"  dominio_c2: {dominio}\n"
            f"  user_agent: {ua[:80]}\n"
            f"  grupo: {grupo}\n"
            f"  malware: {malware}\n"
            f"  rule_name: {rule_name}\n"
            f"  fecha: {fecha}\n\n"
            "Genera la regla YARA ahora (código puro, sin ``` ni etiquetas):"
        )
        texto = _llm(prompt, max_tokens=500)
        texto = re.sub(r"^```yara\s*", "", texto, flags=re.M)
        texto = re.sub(r"^```\s*", "", texto, flags=re.M)
        if "rule " in texto and "condition:" in texto:
            print(f"[Rules] YARA generada por LLM ({len(texto)} chars)")
            return texto.strip()
        return fallback
    except Exception as exc:
        print(f"[Rules] Fallback YARA — {exc}")
        return fallback

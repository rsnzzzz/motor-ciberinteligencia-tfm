#!/usr/bin/env python3
"""
==========================================================================
 GENERADOR DINÁMICO DE ATAQUES CON ACTUALIZACIÓN EN TIEMPO REAL
 Motor de Ciberinteligencia - TFM
==========================================================================
 Este script:
   1. Se conecta a la API PRO de ransomware.live
   2. Obtiene grupos activos, TTPs, IoCs y víctimas recientes
   3. Construye nuevos escenarios y actualiza threat_pool.json
   4. Genera un ataque simulado basado en el pool actualizado
==========================================================================
"""

import json
import random
import hashlib
import time
import os
import sys
from datetime import datetime

# ─── Configuración ────────────────────────────────────────────────────────────
from config import RANSOMWARE_LIVE_API_KEY as API_KEY
API_BASE = "https://api-pro.ransomware.live"
POOL_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "threat_pool.json")
MIN_VICTIMS = 40         # Solo considerar grupos con >= N víctimas
MAX_NEW_GROUPS = 10      # Máximo de grupos nuevos por ejecución
REQUEST_DELAY = 0.35     # Pausa entre requests (fair use)


# ─── Utilidades de Red ────────────────────────────────────────────────────────

def _api_get(endpoint):
    """Hace una petición GET a la API PRO de ransomware.live."""
    import urllib.request
    import urllib.error

    url = f"{API_BASE}{endpoint}"
    req = urllib.request.Request(url, headers={
        "X-API-KEY": API_KEY,
        "Accept": "application/json",
        "User-Agent": "TFM-CyberIntel-Engine/1.0"
    })

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        print(f"  ⚠ HTTP {e.code} en {endpoint}")
        return None
    except urllib.error.URLError as e:
        print(f"  ⚠ Error de conexión en {endpoint}: {e.reason}")
        return None
    except Exception as e:
        print(f"  ⚠ Error inesperado en {endpoint}: {e}")
        return None


# ─── Carga y Guardado del Pool ────────────────────────────────────────────────

def cargar_pool():
    """Carga el threat_pool.json actual."""
    if os.path.exists(POOL_FILE):
        with open(POOL_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {"scenarios": []}


def guardar_pool(pool_data):
    """Guarda el pool actualizado a disco."""
    with open(POOL_FILE, "w", encoding="utf-8") as f:
        json.dump(pool_data, f, indent=2, ensure_ascii=False)


def get_nombres_existentes(pool_data):
    """Devuelve un set con los nombres de grupo ya existentes en el pool."""
    return {s["name"] for s in pool_data["scenarios"]}


# ─── Generadores de Campos Realistas ─────────────────────────────────────────

# Mapeo de rutas de ataque según técnica de acceso inicial
PATHS_POR_TECNICA = {
    "T1190": [
        "/remote/logincheck",
        "/vpn/auth/credentials",
        "/autodiscover/autodiscover.json",
        "/owa/auth/logon.aspx",
        "/api/v1/auth/session",
        "/cgi-bin/upload.cgi",
        "/.env",
        "/phpmyadmin/setup/index.php",
        "/wp-admin/admin-ajax.php",
        "/sense/app/migration?next=/qmc",
        "/ecp/CurrentVersion/exporttool",
        "/guestaccess.aspx?cmd=upload",
        "/remote/fgt_lang?lang=../../etc/passwd",
    ],
    "T1566": [
        "/rest/user/login",
        "/api/v2/auth/token",
        "/admin/screenconnect/setup",
    ],
    "T1133": [
        "/vpn/portal/access",
        "/remote/logincheck",
        "/ssl-vpn/hipreport.esp",
    ],
    "T1078": [
        "/rdp/gateway/login",
        "/api/v1/session/create",
    ],
    "DEFAULT": [
        "/api/v1/auth/session",
        "/admin/login",
        "/rest/api/latest/auth",
    ]
}

SECTORES = [
    "Salud / Farmacéutico", "Educación / Investigación",
    "Gubernamental / Defensa", "Financiero / Seguros",
    "Tecnológico / Telecomunicaciones", "Manufactura / Industrial",
    "Energía / Infraestructura Crítica", "Legal / Servicios Profesionales",
    "Logística / Transporte", "Retail / Comercio",
    "Construcción / Inmobiliario", "Medios / Entretenimiento",
]

# Mapeo de código de país ISO-2 a nombre
PAISES = {
    "US": "Estados Unidos", "GB": "Reino Unido", "DE": "Alemania",
    "FR": "Francia", "CA": "Canadá", "AU": "Australia",
    "BR": "Brasil", "MX": "México", "ES": "España",
    "IT": "Italia", "JP": "Japón", "KR": "Corea del Sur",
    "IN": "India", "CL": "Chile", "AR": "Argentina",
    "CO": "Colombia", "PE": "Perú", "NL": "Países Bajos",
    "SE": "Suecia", "CH": "Suiza", "ID": "Indonesia",
    "ZA": "Sudáfrica", "SA": "Arabia Saudita", "AE": "Emiratos Árabes",
    "PL": "Polonia", "CZ": "República Checa", "AT": "Austria",
    "BE": "Bélgica", "IL": "Israel", "SG": "Singapur",
    "CR": "Costa Rica", "UA": "Ucrania", "PT": "Portugal",
    "NO": "Noruega", "DK": "Dinamarca", "FI": "Finlandia",
    "IE": "Irlanda", "NZ": "Nueva Zelanda", "TH": "Tailandia",
}

# Mapeo de sector de la API a nuestro formato
SECTOR_MAP = {
    "Healthcare": "Salud / Farmacéutico",
    "Education": "Educación / Investigación",
    "Government": "Gubernamental / Defensa",
    "Financial": "Financiero / Seguros",
    "Finance": "Financiero / Seguros",
    "Technology": "Tecnológico / Telecomunicaciones",
    "Manufacturing": "Manufactura / Industrial",
    "Energy": "Energía / Infraestructura Crítica",
    "Legal": "Legal / Servicios Profesionales",
    "Construction": "Construcción / Inmobiliario",
    "Transportation": "Logística / Transporte",
    "Transportation/Logistics": "Logística / Transporte",
    "Retail": "Retail / Comercio",
    "Business Services": "Legal / Servicios Profesionales",
    "Hospitality": "Retail / Comercio",
    "Media": "Medios / Entretenimiento",
}


def _generar_ip():
    """Genera una IP realista (evitando rangos privados y reservados)."""
    while True:
        octets = [random.randint(1, 254) for _ in range(4)]
        # Evitar rangos privados
        if octets[0] in (10, 127):
            continue
        if octets[0] == 172 and 16 <= octets[1] <= 31:
            continue
        if octets[0] == 192 and octets[1] == 168:
            continue
        return ".".join(str(o) for o in octets)


def _generar_hash_falso(semilla):
    """Genera un hash MD5 determinístico basado en una semilla."""
    return hashlib.md5(semilla.encode()).hexdigest()


def _generar_user_agent(grupo, malware):
    """Genera un User-Agent simulado basado en las herramientas del grupo."""
    herramientas = [
        "CobaltStrike-Beacon", "Rclone-Exfil", "Chisel-Tunnel",
        "Mimikatz-Dump", "PsExec-Remote", "AnyDesk-Bridge",
        "Sliver-Implant", "BruteRatel-C4", "SharpRhino-RAT",
        "GoLang-Backdoor", "Metasploit-Handler", "SystemBC-Proxy",
    ]
    tool = random.choice(herramientas)
    version = f"{random.randint(1, 5)}.{random.randint(0, 9)}"
    return f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) {tool}/{version}"


def _generar_dominio(grupo):
    """Genera un dominio C2 plausible para el grupo."""
    sufijos = [".onion.ws", ".top", ".xyz", ".click", ".net", ".cloud"]
    palabras = ["support", "decryptor", "chat", "portal", "blog", "leaks",
                "update", "service", "help", "news"]
    nombre = grupo.replace("_", "-").lower()
    return f"{nombre}-{random.choice(palabras)}{random.choice(sufijos)}"


def _generar_hostname(grupo):
    """Genera un hostname víctima plausible."""
    prefijos = ["dc-prod", "exchange-01", "fileserver", "vpn-gw",
                "ad-controller", "esxi-host", "web-dmz", "db-master",
                "backup-srv", "citrix-gw"]
    sufijos = [".corp.local", ".victim.local", ".internal", ".ad.local"]
    return f"{random.choice(prefijos)}{random.choice(sufijos)}"


def _generar_passive_dns(grupo, dominio):
    """Genera registros passive DNS plausibles."""
    temas = [
        f"{grupo.split('_')[0].lower()}-mirror",
        "vpn-auth-patch", "ssl-cert-update", "rdp-gateway-check",
        "exchange-autodiscover", "fortinet-config-sync",
        "sso-portal-verify", "mfa-bypass-check",
    ]
    tlds = [".com", ".net", ".org", ".xyz", ".top"]
    dns1 = f"{random.choice(temas)}{random.choice(tlds)}"
    dns2 = f"{random.choice(temas)}{random.choice(tlds)}"
    return [dns1, dns2]


def _extraer_tacticas_secundarias(ttps_data):
    """Extrae tácticas secundarias del formato TTPs de la API."""
    tacticas = []
    if not ttps_data or not isinstance(ttps_data, list):
        return tacticas

    for tactica in ttps_data:
        for tecnica in tactica.get("techniques", []):
            tid = tecnica.get("technique_id", "")
            tname = tecnica.get("technique_name", "")
            if tid and tname:
                tacticas.append(f"{tid} ({tname})")

    return tacticas


def _seleccionar_mitre_primario(ttps_data):
    """Selecciona el MITRE ID primario (prioriza Initial Access)."""
    if not ttps_data:
        return "T1190"

    # Priorizar por orden: Initial Access > Execution > Impact
    prioridad = ["TA0001", "TA0002", "TA0040"]
    for tactic_id in prioridad:
        for tactica in ttps_data:
            if tactica.get("tactic_id") == tactic_id:
                tecnicas = tactica.get("techniques", [])
                if tecnicas:
                    return tecnicas[0].get("technique_id", "T1190")
    return "T1190"


def _determinar_path(mitre_id):
    """Determina la ruta HTTP basada en la técnica MITRE primaria."""
    # Buscar por ID base (sin subtécnica)
    base_id = mitre_id.split(".")[0] if "." in mitre_id else mitre_id
    for key in PATHS_POR_TECNICA:
        if base_id.startswith(key.replace("T", "")):
            return random.choice(PATHS_POR_TECNICA[key])
        if key == base_id:
            return random.choice(PATHS_POR_TECNICA[key])

    return random.choice(PATHS_POR_TECNICA["DEFAULT"])


# ─── Lógica Principal de Actualización ────────────────────────────────────────

def obtener_grupos_activos():
    """Obtiene la lista de grupos activos de la API."""
    print("  📡 Consultando grupos activos...")
    data = _api_get("/groups")
    if not data:
        return []

    grupos = data.get("groups", [])
    # Filtrar por número mínimo de víctimas
    activos = [g for g in grupos if g.get("victims", 0) >= MIN_VICTIMS]
    activos.sort(key=lambda g: g["victims"], reverse=True)
    print(f"  ✓ {len(activos)} grupos con ≥{MIN_VICTIMS} víctimas encontrados")
    return activos


def obtener_detalle_grupo(nombre_grupo):
    """Obtiene TTPs y descripción de un grupo específico."""
    data = _api_get(f"/groups/{nombre_grupo}")
    if not data:
        return None
    return data


def obtener_iocs_grupo(nombre_grupo):
    """Obtiene los IoCs (hashes, IPs) de un grupo."""
    data = _api_get(f"/iocs/{nombre_grupo}")
    if not data or "error" in data:
        return {"md5": [], "sha256": [], "ip": []}
    return data


def obtener_victimas_recientes_grupo(nombre_grupo):
    """Obtiene las víctimas recientes para inferir sector y país."""
    data = _api_get(f"/victims/recent")
    if not data:
        return []

    victimas = data if isinstance(data, list) else data.get("victims", [])
    # Filtrar por este grupo
    return [v for v in victimas if v.get("group") == nombre_grupo][:10]


def _inferir_sector_pais(nombre_grupo, victimas):
    """Infiere sector y país predominante de las víctimas."""
    sectores_count = {}
    paises_count = {}

    for v in victimas:
        sector_raw = v.get("activity", "")
        pais_code = v.get("country", "")

        if sector_raw:
            # Mapear al formato nuestro
            for key in SECTOR_MAP:
                if key.lower() in sector_raw.lower():
                    mapped = SECTOR_MAP[key]
                    sectores_count[mapped] = sectores_count.get(mapped, 0) + 1
                    break

        if pais_code and pais_code in PAISES:
            pais = PAISES[pais_code]
            paises_count[pais] = paises_count.get(pais, 0) + 1

    # Seleccionar los más frecuentes, o aleatorio si no hay datos
    sector = max(sectores_count, key=sectores_count.get) if sectores_count else random.choice(SECTORES)
    pais = max(paises_count, key=paises_count.get) if paises_count else random.choice(list(PAISES.values()))

    return sector, pais


def construir_escenario(nombre_grupo, detalle, iocs, victimas):
    """Construye un escenario completo a partir de los datos de la API."""
    ttps = detalle.get("ttps", [])
    descripcion = detalle.get("description", "")

    # MITRE ID primario
    mitre_id = _seleccionar_mitre_primario(ttps)

    # Tácticas secundarias (máximo 4 para mantener consistencia)
    todas_tacticas = _extraer_tacticas_secundarias(ttps)
    # Excluir la primaria de las secundarias
    secundarias = [t for t in todas_tacticas if not t.startswith(mitre_id)]
    random.shuffle(secundarias)
    secundarias = secundarias[:4]

    # IP: preferir IoC real, sino generar
    ips_reales = iocs.get("ip", [])
    ip = random.choice(ips_reales) if ips_reales else _generar_ip()

    # Hash: preferir IoC real (MD5), sino generar
    hashes_md5 = iocs.get("md5", [])
    hashes_sha = iocs.get("sha256", [])
    if hashes_md5:
        payload_hash = random.choice(hashes_md5)
    elif hashes_sha:
        payload_hash = random.choice(hashes_sha)  # SHA256 completo (64 chars)
    else:
        payload_hash = _generar_hash_falso(nombre_grupo + str(datetime.now()))

    # Conservar el conjunto COMPLETO de hashes/IPs reales (deduplicado, SHA primero)
    # para poder listarlos en el informe sin perder IoCs. El informe los renderiza
    # de forma acotada para no desbordar el documento.
    todos_hashes = []
    for h in hashes_sha + hashes_md5:
        if h and h not in todos_hashes:
            todos_hashes.append(h)

    # Nombre del malware
    altname = detalle.get("altname", "")
    malware_name = f"{nombre_grupo.replace('_', ' ').title()}"
    if altname:
        malware_name += f" ({altname})"

    # Inferir sector y país de víctimas
    sector, pais = _inferir_sector_pais(nombre_grupo, victimas)

    # Método HTTP
    method = "POST" if any(t in mitre_id for t in ["1566", "1078", "1133"]) else random.choice(["GET", "POST"])

    # Path de ataque
    path = _determinar_path(mitre_id)

    # Nombre normalizado
    nombre_safe = nombre_grupo.replace("-", "").replace(" ", "_").title()
    nombre_escenario = f"{nombre_safe}_Ransomware_Live"

    dominio = _generar_dominio(nombre_grupo)
    hostname = _generar_hostname(nombre_grupo)

    return {
        "name": nombre_escenario,
        "ip": ip,
        "method": method,
        "path": path,
        "user_agent": _generar_user_agent(nombre_grupo, malware_name),
        "mitre_id": mitre_id,
        "domain": dominio,
        "hostname": hostname,
        "passive_dns": _generar_passive_dns(nombre_grupo, dominio),
        "payload_hash": payload_hash,
        "hashes_todos": todos_hashes,
        "ips_todas": list(dict.fromkeys(ips_reales)),
        "malware_name": malware_name,
        "secondary_tactics": secundarias if secundarias else ["T1486 (Data Encrypted for Impact)"],
        "target_sector": sector,
        "target_country": pais,
    }


def actualizar_pool():
    """
    Función principal de actualización:
    1. Carga el pool existente
    2. Consulta la API de ransomware.live
    3. Construye nuevos escenarios para grupos no presentes
    4. Guarda el pool actualizado
    Retorna: (pool_data, num_nuevos_añadidos)
    """
    print("=" * 65)
    print(" 🔄 ACTUALIZANDO THREAT POOL DESDE RANSOMWARE.LIVE")
    print("=" * 65)

    pool = cargar_pool()
    existentes = get_nombres_existentes(pool)
    print(f"  📂 Pool actual: {len(pool['scenarios'])} escenarios")

    # 1. Obtener grupos activos
    grupos = obtener_grupos_activos()
    if not grupos:
        print("  ⚠ No se pudieron obtener grupos. Usando pool existente.")
        return pool, 0

    # 2. Filtrar grupos que ya existen en el pool (por nombre parcial)
    nombres_existentes_lower = {n.lower().split("_")[0] for n in existentes}
    candidatos = []
    for g in grupos:
        nombre = g["group"]
        # Verificar si ya existe alguna variante
        if nombre.lower() not in nombres_existentes_lower:
            candidatos.append(g)

    if not candidatos:
        print("  ℹ Todos los grupos activos ya están en el pool.")
        return pool, 0

    # Limitar a MAX_NEW_GROUPS
    candidatos = candidatos[:MAX_NEW_GROUPS]
    print(f"  🆕 {len(candidatos)} grupos nuevos candidatos a añadir")

    # 3. Obtener víctimas recientes (una sola llamada)
    print("  📡 Obteniendo víctimas recientes...")
    victimas_recientes = _api_get("/victims/recent")
    if victimas_recientes is None:
        victimas_recientes = []
    elif isinstance(victimas_recientes, dict):
        victimas_recientes = victimas_recientes.get("victims", [])
    time.sleep(REQUEST_DELAY)

    # 4. Para cada candidato, obtener detalle + IoCs y construir escenario
    nuevos = 0
    for g in candidatos:
        nombre = g["group"]
        print(f"\n  ── Procesando: {nombre} ({g['victims']} víctimas) ──")

        # Obtener TTPs
        detalle = obtener_detalle_grupo(nombre)
        time.sleep(REQUEST_DELAY)

        # Obtener IoCs antes de decidir si descartar
        iocs = obtener_iocs_grupo(nombre)
        time.sleep(REQUEST_DELAY)

        tiene_ttps = detalle and detalle.get("ttps")
        tiene_iocs = iocs and (iocs.get("md5") or iocs.get("sha256") or iocs.get("ip"))

        if not tiene_ttps and not tiene_iocs:
            print(f"    ⚠ Sin TTPs ni IoCs disponibles, saltando.")
            continue

        if not tiene_ttps:
            print(f"    ℹ Sin TTPs en API — se usarán TTPs genéricos de ransomware.")
            # Inyectar TTPs genéricos de ransomware para no descartar el grupo
            detalle = detalle or {}
            detalle["ttps"] = [
                {"tactic_id": "TA0001", "tactic_name": "Initial Access",
                 "techniques": [{"technique_id": "T1190", "technique_name": "Exploit Public-Facing Application"}]},
                {"tactic_id": "TA0040", "tactic_name": "Impact",
                 "techniques": [{"technique_id": "T1486", "technique_name": "Data Encrypted for Impact"},
                                 {"technique_id": "T1490", "technique_name": "Inhibit System Recovery"}]},
                {"tactic_id": "TA0005", "tactic_name": "Defense Evasion",
                 "techniques": [{"technique_id": "T1562.001", "technique_name": "Disable or Modify Tools"}]}
            ]

        # Filtrar víctimas de este grupo
        victimas_grupo = [v for v in victimas_recientes if v.get("group") == nombre]

        # Construir escenario
        escenario = construir_escenario(nombre, detalle, iocs, victimas_grupo)
        escenario["_ioc_source"] = "real" if tiene_iocs else "synthetic"

        pool["scenarios"].append(escenario)
        nuevos += 1
        print(f"    ✓ Añadido: {escenario['name']}")
        print(f"      Malware: {escenario['malware_name']}")
        print(f"      MITRE:   {escenario['mitre_id']} + {len(escenario['secondary_tactics'])} tácticas")
        print(f"      Target:  {escenario['target_sector']} → {escenario['target_country']}")

    # 5. Guardar pool actualizado
    if nuevos > 0:
        guardar_pool(pool)
        print(f"\n  💾 Pool guardado: {len(pool['scenarios'])} escenarios totales (+{nuevos} nuevos)")
    else:
        print(f"\n  ℹ No se añadieron escenarios nuevos.")

    return pool, nuevos


# ─── Generador de Ataques ────────────────────────────────────────────────────

def generar_ataque(pool_data=None):
    """
    Genera un ataque simulado a partir del pool.
    Si no se pasa pool_data, lo carga desde disco.
    """
    if pool_data is None:
        pool_data = cargar_pool()

    scenarios = pool_data["scenarios"]
    if not scenarios:
        print("ERROR: El pool de amenazas está vacío.")
        return None

    # Elegir un escenario al azar
    scenario = random.choice(scenarios)

    # Construir el log de ataque (compatible con el formato original)
    attack_data = {
        # --- CAMPOS ORIGINALES (8) ---
        "ip_origen": scenario["ip"],
        "timestamp": datetime.now().strftime("%d/%b/%Y:%H:%M:%S +0000"),
        "metodo_http": scenario["method"],
        "ruta_y_payload": scenario["path"],
        "protocolo": "HTTP/1.1",
        "codigo_http": 200 if scenario["method"] == "GET" else 401,
        "tamaño": random.randint(200, 4500),
        "user_agent": scenario["user_agent"],

        # --- CAMPOS DE ATRIBUCIÓN (Modelo Diamante) ---
        "dominio": scenario["domain"],
        "hostname": scenario["hostname"],
        "passive_dns": scenario["passive_dns"],
        "hash_payload": scenario["payload_hash"],
        "hashes_todos": scenario.get("hashes_todos", []),
        "ips_todas": scenario.get("ips_todas", []),
        "nombre_malware": scenario["malware_name"],
        "tacticas_secundarias": scenario["secondary_tactics"],
        "sector_victima": scenario["target_sector"],
        "pais_victima": scenario["target_country"],
        "_ioc_source": scenario.get("_ioc_source", "synthetic"),
    }
    return attack_data


# ─── Punto de Entrada Principal ──────────────────────────────────────────────

def main():
    """
    Flujo principal:
    1. Actualiza el pool desde la API
    2. Genera un ataque de prueba
    3. Muestra el resultado
    """
    print()
    print("╔══════════════════════════════════════════════════════════════════╗")
    print("║     MOTOR DE GENERACIÓN DE ATAQUES - CIBERINTELIGENCIA TFM     ║")
    print("╠══════════════════════════════════════════════════════════════════╣")
    print(f"║  Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S'):>53} ║")
    print("╚══════════════════════════════════════════════════════════════════╝")
    print()

    # Paso 1: Actualizar el pool
    pool, nuevos = actualizar_pool()

    # Paso 2: Generar un ataque
    print()
    print("=" * 65)
    print(" 🎯 GENERANDO ATAQUE SIMULADO")
    print("=" * 65)

    ataque = generar_ataque(pool)
    if ataque:
        print()
        print(json.dumps(ataque, indent=2, ensure_ascii=False))
        print()
        print(f"  ✓ Ataque generado exitosamente")
        print(f"  ✓ Pool total: {len(pool['scenarios'])} escenarios")
        if nuevos > 0:
            print(f"  ✓ Nuevos escenarios añadidos en esta ejecución: {nuevos}")
    else:
        print("  ✗ Error al generar el ataque")

    print()
    return ataque


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
stix_export.py — Exporta los datos del informe de atribución generado por el
motor CTI a un fichero .json en formato **STIX 2.1** (Structured Threat
Information eXpression), el estándar OASIS para el intercambio de inteligencia
de amenazas.

Librería oficial: stix2 de OASIS  (pip install stix2)

Mapeo de los datos del informe a objetos STIX 2.1:
  - Actor atribuido        -> intrusion-set   (igual que MITRE ATT&CK modela los grupos)
  - Malware                -> malware
  - TTPs MITRE             -> attack-pattern  (con external_references a attack.mitre.org)
  - IoCs (IP/dominio/hash) -> indicator       (con patrón STIX)
  - Víctima (sector/país)  -> identity
  - Motor CTI (productor)  -> identity (created_by_ref de todo el bundle)
  - Relaciones             -> relationship    (uses / targets / indicates) con confidence
  - Nivel de confianza     -> propiedad `confidence` (0-100) en el intrusion-set y SROs

Función pública:
    exportar_stix(ataque, analisis, intel, ruta="informe.stix.json") -> ruta
"""
import re
from datetime import datetime, timedelta, timezone

import stix2


_RE_ID = re.compile(r'(TA\d{4}|T\d{4}(?:\.\d{3})?)')


# ─── Utilidades ──────────────────────────────────────────────────────────────

def _confianza_int(analisis):
    """Convierte '87%' -> 87 (entero 0-100); 0 si no se puede parsear."""
    try:
        return max(0, min(100, int(str(analisis.get("confianza", "0")).replace("%", "").strip())))
    except (ValueError, AttributeError):
        return 0


def _parse_tecnica(texto):
    """De 'T1566.001 (Spearphishing)' -> ('T1566.001', 'Spearphishing'). None si no hay ID."""
    s = str(texto)
    m = _RE_ID.search(s)
    if not m:
        return None
    tid = m.group(1)
    nm = re.search(r'\(([^)]+)\)', s)
    nombre = nm.group(1).strip() if nm else tid
    return tid, nombre


def _url_mitre(tid):
    if tid.startswith("TA"):
        return f"https://attack.mitre.org/tactics/{tid}/"
    if "." in tid:
        base, sub = tid.split(".", 1)
        return f"https://attack.mitre.org/techniques/{base}/{sub}/"
    return f"https://attack.mitre.org/techniques/{tid}/"


def _alg_hash(h):
    """Algoritmo STIX según la longitud del hash hexadecimal."""
    n = len(h)
    return {32: "MD5", 40: "SHA-1", 64: "SHA-256"}.get(n, "SHA-256")


# ─── Exportador principal ────────────────────────────────────────────────────

def exportar_stix(ataque, analisis, intel, ruta="informe.stix.json"):
    ataque = ataque or {}
    analisis = analisis or {}
    intel = intel or {}

    ahora = datetime.now(timezone.utc)
    conf = _confianza_int(analisis)
    objetos = []

    # TTL de IoCs: valid_from = fecha del incidente, valid_until = +90 días
    ts_str = (ataque or {}).get("timestamp", "")
    try:
        m = re.match(r"(\d{2}/\w{3}/\d{4})", ts_str)
        ioc_valid_from = datetime.strptime(m.group(1), "%d/%b/%Y").replace(tzinfo=timezone.utc) if m else ahora
    except Exception:
        ioc_valid_from = ahora
    ioc_valid_until = ioc_valid_from + timedelta(days=90)

    # 1) Identidad del productor (created_by_ref del resto del bundle)
    productor = stix2.Identity(
        name="Motor de Ciberinteligencia — TFM",
        identity_class="system",
        description="Motor automatizado de atribución CTI (Modelo del Diamante + MITRE ATT&CK).",
    )
    objetos.append(productor)
    autor = {"created_by_ref": productor.id}

    # 2) Actor atribuido -> intrusion-set
    grupo = analisis.get("grupo", "Desconocido")
    desc_actor = intel.get("description", "") if isinstance(intel, dict) else ""
    modelo = intel.get("model", "") if isinstance(intel, dict) else ""
    intrusion = stix2.IntrusionSet(
        name=grupo,
        description=(desc_actor or f"Actor de amenaza atribuido por el motor CTI. Modelo: {modelo}.").strip(),
        confidence=conf,
        **autor,
    )
    objetos.append(intrusion)

    # 3) Malware
    nombre_malware = analisis.get("malware", "")
    malware = None
    if nombre_malware and nombre_malware.lower() not in ("desconocido", "ninguno detectado", "no detectado"):
        malware = stix2.Malware(
            name=nombre_malware,
            is_family=True,
            malware_types=["ransomware"],
            confidence=conf,
            **autor,
        )
        objetos.append(malware)
        objetos.append(stix2.Relationship(
            relationship_type="uses", source_ref=intrusion.id, target_ref=malware.id,
            confidence=conf, **autor,
        ))

    # 4) TTPs MITRE -> attack-pattern (técnicas primarias + tácticas secundarias)
    vistas = set()
    fuentes_ttp = list(analisis.get("tecnicas", []) or []) + list(ataque.get("tacticas_secundarias", []) or [])
    for item in fuentes_ttp:
        parsed = _parse_tecnica(item)
        if not parsed:
            continue
        tid, nombre = parsed
        if tid in vistas:
            continue
        vistas.add(tid)
        ap = stix2.AttackPattern(
            name=nombre,
            external_references=[stix2.ExternalReference(
                source_name="mitre-attack", external_id=tid, url=_url_mitre(tid),
            )],
            **autor,
        )
        objetos.append(ap)
        objetos.append(stix2.Relationship(
            relationship_type="uses", source_ref=intrusion.id, target_ref=ap.id,
            confidence=conf, **autor,
        ))

    # 5) Víctima -> identity, y relación targets
    sector = ataque.get("sector_victima", "N/D")
    pais = ataque.get("pais_victima", "N/D")
    victima = stix2.Identity(
        name=f"Víctima — {sector} ({pais})",
        identity_class="organization",
        description=f"Organización objetivo. Sector: {sector}. País: {pais}. "
                    f"Host comprometido: {ataque.get('hostname', 'N/D')}.",
        **autor,
    )
    objetos.append(victima)
    objetos.append(stix2.Relationship(
        relationship_type="targets", source_ref=intrusion.id, target_ref=victima.id,
        confidence=conf, **autor,
    ))

    # 6) IoCs -> indicator (IP, dominios, hashes) + relación indicates
    def _add_indicator(nombre, patron, tipos=("malicious-activity",)):
        ind = stix2.Indicator(
            name=nombre,
            pattern=patron,
            pattern_type="stix",
            valid_from=ioc_valid_from,
            valid_until=ioc_valid_until,
            indicator_types=list(tipos),
            confidence=conf,
            **autor,
        )
        objetos.append(ind)
        objetos.append(stix2.Relationship(
            relationship_type="indicates", source_ref=ind.id, target_ref=intrusion.id,
            confidence=conf, **autor,
        ))

    # IPs (la principal + todas las reales, deduplicadas)
    ips = []
    for ip in [ataque.get("ip_origen")] + list(ataque.get("ips_todas", []) or []):
        if ip and ip not in ips:
            ips.append(ip)
    for ip in ips:
        tipo_obj = "ipv6-addr" if ":" in ip else "ipv4-addr"
        _add_indicator(f"IP maliciosa {ip}", f"[{tipo_obj}:value = '{ip}']")

    # Dominios (C2 + passive DNS)
    dominios = []
    for dom in [ataque.get("dominio")] + list(ataque.get("passive_dns", []) or []):
        if dom and dom not in dominios:
            dominios.append(dom)
    for dom in dominios:
        _add_indicator(f"Dominio malicioso {dom}", f"[domain-name:value = '{dom}']")

    # Hashes (el principal + todos los asociados, deduplicados)
    hashes = []
    for h in [ataque.get("hash_payload")] + list(ataque.get("hashes_todos", []) or []):
        if h and h not in hashes:
            hashes.append(h)
    for h in hashes:
        alg = _alg_hash(h)
        _add_indicator(f"Hash de payload ({alg})", f"[file:hashes.'{alg}' = '{h}']")

    # 7) Empaquetar todo en un Bundle STIX 2.1 y serializar a JSON
    bundle = stix2.Bundle(objects=objetos)
    with open(ruta, "w", encoding="utf-8") as f:
        f.write(bundle.serialize(pretty=True))
    return ruta


if __name__ == "__main__":
    # Prueba rápida con datos de muestra
    ruta = exportar_stix(
        {"ip_origen": "185.220.101.45", "dominio": "secure-update-portal.com",
         "hash_payload": "983a20479a281a182d33b75c0945e447",
         "hashes_todos": ["983a20479a281a182d33b75c0945e447",
                          "d8178a5471455dae78b873a7506283b7"],
         "passive_dns": ["leaks.example.onion.ws"],
         "tacticas_secundarias": ["T1566.001 (Spearphishing Attachment)", "T1059"],
         "sector_victima": "Salud", "pais_victima": "España", "hostname": "SRV-DB-01"},
        {"grupo": "LockBit 3.0", "malware": "LockBit Encryptor",
         "tecnicas": ["T1486 (Data Encrypted for Impact)", "T1190"], "confianza": "87%"},
        {"model": "RaaS", "description": "Grupo de ransomware como servicio."},
        ruta="informe.stix.json",
    )
    print(f"OK -> {ruta}")

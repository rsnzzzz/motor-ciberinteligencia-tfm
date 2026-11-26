#!/usr/bin/env python3
"""
diamante_grafico.py — Render del Modelo del Diamante (Diamond Model of
Intrusion Analysis) como imagen PNG de alta resolución para embeber en el
informe CTI (xhtml2pdf no soporta SVG ni transform:rotate, sí PNG vía <img>).

Dibuja el rombo canónico con los cuatro vértices nucleares —Adversario,
Capacidad, Infraestructura y Víctima— conectados por las aristas del diamante
y los dos ejes meta (socio-político vertical, técnico horizontal), poblados con
los datos reales de la atribución.

Función pública:
    generar_diamante_png(analisis, ataque, intel, ruta="diamante_v3.png") -> str
"""
from PIL import Image, ImageDraw, ImageFont

# ── Paleta monocroma (coherente con plantilla_v3.html) ──────────────────────
C_FONDO      = (255, 255, 255)
C_TINTA      = (43, 43, 43)      # #2b2b2b  texto / aristas / borde fuerte
C_MUTED      = (107, 118, 130)   # #6b7682  texto secundario
C_BORDE      = (217, 222, 227)   # #d9dee3  borde suave interior
C_CABECERA   = (244, 246, 248)   # #f4f6f8  fondo cabecera de nodo
C_EJE        = (174, 182, 191)   # #aeb6bf  ejes meta (discontinuos)

SCALE = 3  # se renderiza a 3x y se deja escalar al PDF -> nitidez

_FUENTES = "C:/Windows/Fonts/"


def _font(nombre, px):
    try:
        return ImageFont.truetype(_FUENTES + nombre, px * SCALE)
    except Exception:
        return ImageFont.load_default()


def _wrap(texto, maximo):
    """Envuelve texto a un máximo de caracteres por línea (corte por palabras)."""
    texto = str(texto)
    palabras, lineas, actual = texto.split(), [], ""
    for p in palabras:
        prueba = (actual + " " + p).strip()
        if len(prueba) <= maximo:
            actual = prueba
        else:
            if actual:
                lineas.append(actual)
            actual = p
    if actual:
        lineas.append(actual)
    return lineas or [""]


def _dashed_line(d, p0, p1, color, width, dash=14, gap=10):
    """Línea discontinua entre p0 y p1 (PIL no la trae nativa)."""
    (x0, y0), (x1, y1) = p0, p1
    dx, dy = x1 - x0, y1 - y0
    largo = (dx ** 2 + dy ** 2) ** 0.5
    if largo == 0:
        return
    ux, uy = dx / largo, dy / largo
    recorrido = 0.0
    while recorrido < largo:
        a = recorrido
        b = min(recorrido + dash, largo)
        d.line([(x0 + ux * a, y0 + uy * a), (x0 + ux * b, y0 + uy * b)],
               fill=color, width=width)
        recorrido += dash + gap


def _nodo(d, centro, w, h, titulo, lineas, f_titulo, f_valor, f_muted):
    """Dibuja un vértice del diamante: caja con cabecera + cuerpo de datos."""
    cx, cy = centro
    x0, y0 = cx - w / 2, cy - h / 2
    x1, y1 = cx + w / 2, cy + h / 2
    cab_h = 30 * SCALE  # alto de la cabecera

    # cuerpo (relleno blanco que tapa las aristas que pasan por detrás)
    d.rounded_rectangle([x0, y0, x1, y1], radius=6 * SCALE,
                        fill=C_FONDO, outline=C_TINTA, width=2 * SCALE)
    # cabecera
    d.rounded_rectangle([x0, y0, x1, y0 + cab_h], radius=6 * SCALE,
                        fill=C_CABECERA, outline=None)
    d.rectangle([x0, y0 + cab_h - 6 * SCALE, x1, y0 + cab_h], fill=C_CABECERA)
    d.line([(x0, y0 + cab_h), (x1, y0 + cab_h)], fill=C_TINTA, width=1 * SCALE)
    d.rounded_rectangle([x0, y0, x1, y1], radius=6 * SCALE,
                        outline=C_TINTA, width=2 * SCALE)
    # título (cabecera, mayúsculas)
    d.text((cx, y0 + cab_h / 2), titulo.upper(), font=f_titulo,
           fill=C_TINTA, anchor="mm")

    # cuerpo: líneas (cada una puede ser ("etiqueta", "valor") o "texto")
    pad = 9 * SCALE
    interlin = 23 * SCALE
    # nº de líneas reales (con envoltura) para centrar verticalmente el bloque
    n_lineas = 0
    for item in lineas:
        val = item[1] if isinstance(item, tuple) else item
        n_lineas += len(_wrap(val, 22 if isinstance(item, tuple) else 26))
    cuerpo_top = y0 + cab_h
    bloque_h = n_lineas * interlin
    ty = cuerpo_top + max(pad, (y1 - cuerpo_top - bloque_h) / 2) + interlin / 2
    for item in lineas:
        if isinstance(item, tuple):
            etq, val = item
            d.text((x0 + pad, ty), etq, font=f_muted, fill=C_MUTED, anchor="lm")
            wlab = d.textlength(etq + "  ", font=f_muted)
            for sub in _wrap(val, 22):
                d.text((x0 + pad + wlab, ty), sub, font=f_valor,
                       fill=C_TINTA, anchor="lm")
                ty += interlin
            if not _wrap(val, 22):
                ty += interlin
        else:
            for sub in _wrap(item, 26):
                d.text((x0 + pad, ty), sub, font=f_valor, fill=C_TINTA, anchor="lm")
                ty += interlin


def generar_diamante_png(analisis, ataque, intel, ruta="diamante_v3.png"):
    analisis = analisis or {}
    ataque   = ataque or {}
    intel    = intel or {}

    grupo     = analisis.get("grupo", "Desconocido")
    confianza = analisis.get("confianza", "0%")
    malware   = analisis.get("malware", "No detectado")
    tecnicas  = analisis.get("tecnicas", []) or []
    n_tec     = len(tecnicas)

    sector = ataque.get("sector_victima", "N/D")
    pais   = ataque.get("pais_victima", "N/D")
    host   = ataque.get("hostname", "N/D")
    ip     = ataque.get("ip_origen", "N/D")
    dom    = ataque.get("dominio", "N/D")

    modelo = intel.get("model", "N/D") if isinstance(intel, dict) else "N/D"

    # ── Lienzo (coordenadas lógicas * SCALE) ──
    W, H = 620, 470
    img = Image.new("RGB", (W * SCALE, H * SCALE), C_FONDO)
    d = ImageDraw.Draw(img)

    f_titulo = _font("arialbd.ttf", 11)
    f_valor  = _font("arial.ttf", 9)
    f_muted  = _font("arial.ttf", 8)
    f_eje    = _font("ariali.ttf", 8)

    # Centros de los cuatro vértices (lógico * SCALE)
    adv = (310 * SCALE,  62 * SCALE)   # Adversario  — arriba
    vic = (310 * SCALE, 408 * SCALE)   # Víctima     — abajo
    cap = (118 * SCALE, 235 * SCALE)   # Capacidad   — izquierda
    inf = (502 * SCALE, 235 * SCALE)   # Infraestruct— derecha

    # ── Aristas del diamante (conectan vértices adyacentes) ──
    for a, b in [(adv, inf), (inf, vic), (vic, cap), (cap, adv)]:
        d.line([a, b], fill=C_TINTA, width=2 * SCALE)

    # ── Ejes meta (diagonales discontinuas) ──
    _dashed_line(d, adv, vic, C_EJE, 1 * SCALE)   # vertical: socio-político
    _dashed_line(d, cap, inf, C_EJE, 1 * SCALE)   # horizontal: técnico

    # ── Relaciones del Modelo del Diamante (verbos sobre las aristas) ──
    cx, cy = 310 * SCALE, 235 * SCALE

    def _etiqueta(px, py, txt):
        wt = d.textlength(txt, font=f_eje)
        d.rectangle([px - wt / 2 - 4 * SCALE, py - 9 * SCALE,
                     px + wt / 2 + 4 * SCALE, py + 9 * SCALE], fill=C_FONDO)
        d.text((px, py), txt, font=f_eje, fill=C_MUTED, anchor="mm")

    def _hacia_centro(p, frac):
        return (p[0] + (cx - p[0]) * frac, p[1] + (cy - p[1]) * frac)

    # Verbo sobre cada arista, desplazado hacia el centro para no pisar la línea
    for (a, b), verbo in [((cap, adv), "Desarrolla"), ((adv, inf), "Usa"),
                          ((inf, vic), "Conecta con"), ((vic, cap), "Explota")]:
        mx, my = (a[0] + b[0]) / 2, (a[1] + b[1]) / 2
        px, py = _hacia_centro((mx, my), 0.34)
        _etiqueta(px, py, verbo)

    # Relación técnica central: Capacidad <-> Infraestructura
    _etiqueta(cx, cy, "Desplegada vía")

    # ── Nodos (se dibujan al final para tapar las aristas por detrás) ──
    _nodo(d, adv, 250 * SCALE, 104 * SCALE, "Adversario",
          [("Actor: ", grupo), ("Confianza: ", confianza)],
          f_titulo, f_valor, f_muted)

    _nodo(d, cap, 196 * SCALE, 112 * SCALE, "Capacidad",
          [("Malware: ", malware), ("ATT&CK: ", f"{n_tec} técnica(s)")],
          f_titulo, f_valor, f_muted)

    _nodo(d, inf, 196 * SCALE, 112 * SCALE, "Infraestructura",
          [("IP: ", ip), ("C2: ", dom)],
          f_titulo, f_valor, f_muted)

    _nodo(d, vic, 250 * SCALE, 104 * SCALE, "Víctima",
          [("Sector: ", sector), ("País: ", pais)],
          f_titulo, f_valor, f_muted)

    img.save(ruta, "PNG")
    return ruta


if __name__ == "__main__":
    # Prueba rápida con datos de muestra
    generar_diamante_png(
        {"grupo": "LockBit 3.0", "confianza": "87%",
         "malware": "LockBit Encryptor", "tecnicas": ["T1486", "T1190", "T1059"]},
        {"sector_victima": "Salud", "pais_victima": "España",
         "hostname": "SRV-DB-01", "ip_origen": "185.220.101.45",
         "dominio": "secure-update-portal.com"},
        {"model": "RaaS"},
        ruta="diamante_v3.png",
    )
    print("OK -> diamante_v3.png")

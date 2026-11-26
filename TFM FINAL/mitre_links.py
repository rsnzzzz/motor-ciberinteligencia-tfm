#!/usr/bin/env python3
"""
mitre_links.py — Filtro Jinja que convierte identificadores MITRE ATT&CK
presentes en un texto (técnicas T####, sub-técnicas T####.### y tácticas
TA####) en hipervínculos directos a https://attack.mitre.org.

xhtml2pdf renderiza <a href> como enlaces clicables en el PDF, de modo que
desde el informe se puede saltar a la ficha oficial de cada TTP.

Uso en plantilla:
    {{ "T1486" | mitre }}
    {{ ataque.tacticas_secundarias | join(' | ') | mitre }}
"""
import re
from markupsafe import Markup

# Tácticas (TA####) primero para que no las capture el patrón de técnica.
_RE_MITRE = re.compile(r'\b(TA\d{4}|T\d{4}(?:\.\d{3})?)\b')


def _url(tid):
    if tid.startswith("TA"):
        return f"https://attack.mitre.org/tactics/{tid}/"
    if "." in tid:
        base, sub = tid.split(".", 1)
        return f"https://attack.mitre.org/techniques/{base}/{sub}/"
    return f"https://attack.mitre.org/techniques/{tid}/"


def mitre_link(valor):
    """Devuelve el texto con cada ID MITRE envuelto en un enlace a attack.mitre.org.

    No escapa el resto del texto a propósito: las plantillas usan entidades como
    &nbsp; en los separadores y el Environment del proyecto no tiene autoescape.
    Las entradas son cadenas controladas (IDs y nombres de TTP), sin HTML.
    """
    texto = "" if valor is None else str(valor)

    def repl(m):
        tid = m.group(1)
        return f'<a href="{_url(tid)}" class="mitre">{tid}</a>'

    return Markup(_RE_MITRE.sub(repl, texto))


if __name__ == "__main__":
    for prueba in [
        "T1486 (Data Encrypted for Impact)",
        "T1059.001 | T1566 | TA0001",
        "Sin técnicas",
        None,
    ]:
        print(repr(prueba), "->", mitre_link(prueba))

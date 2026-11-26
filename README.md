# Motor de Ciberinteligencia (TFM)

**Autor:** Miguel José Reyes Sánchez · Trabajo Final del Máster en Ciberinteligencia, KSchool (2026) · [LinkedIn](https://www.linkedin.com/in/miguel-reyes-sanchez)

Sistema en Python que analiza los indicadores de un ciberataque, lo **atribuye a un actor de amenaza** y genera un **informe CTI profesional en PDF**.

## Qué hace

- **Atribución** con Diamond Model, MITRE ATT&CK, Pirámide del Dolor, ACH (hipótesis en competencia) y Cyber Kill Chain, sobre 34 escenarios reales de ransomware/APT.
- **Enriquecimiento OSINT** automático con AbuseIPDB, VirusTotal, AlienVault OTX y ransomware.live.
- **Reglas de detección** Sigma (SIEM) y YARA (EDR), capa de ATT&CK Navigator, IoCs en CSV para MISP/OpenCTI y bundle STIX 2.1.
- **Informe** con BLUF, PIRs, código Admiralty, TLP v2.0, plan de remediación e implicaciones NIS2/GDPR/DORA.

## Ejemplo de salida

- Informe generado: [`informe_inteligencia.pdf`](TFM%20FINAL/informe_inteligencia.pdf)
- Modelo del Diamante: [`diamante_v3.png`](TFM%20FINAL/diamante_v3.png)

## Código y documentación completa

Todo el código y la documentación técnica (arquitectura, scoring, instalación y ejecución) están en la carpeta [`TFM FINAL`](TFM%20FINAL/) — ver su [README](TFM%20FINAL/README.md).

**Tecnologías:** Python · Jinja2 · Playwright · Pillow · APIs REST · Gemini 2.5 Flash

# Plantilla de configuración del motor CTI.
# Copia este fichero a `config.py` y rellena tus propias claves de API.
# `config.py` está excluido en .gitignore para no exponer credenciales.

# ransomware.live  — https://my.ransomware.live  (plan API PRO, gratuito)
RANSOMWARE_LIVE_API_KEY = "TU_API_KEY_AQUI"

# Google Gemini (narrativa CTI por LLM) — https://aistudio.google.com/app/apikey
GEMINI_API_KEY = "TU_API_KEY_AQUI"
GEMINI_API_KEYS = [
    "TU_API_KEY_AQUI",
    # añade más claves para rotación si lo necesitas
]

# OSINT IoC Enrichment — registro gratuito en cada plataforma
# AbuseIPDB:      https://www.abuseipdb.com/account/api
# VirusTotal:     https://www.virustotal.com/gui/my-apikey
# AlienVault OTX: https://otx.alienvault.com/api
ABUSEIPDB_API_KEY      = "TU_API_KEY_AQUI"
VIRUSTOTAL_API_KEY     = "TU_API_KEY_AQUI"
ALIENVAULT_OTX_API_KEY = "TU_API_KEY_AQUI"

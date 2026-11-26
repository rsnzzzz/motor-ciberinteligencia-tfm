import argparse
from datetime import datetime
from jinja2 import Environment, FileSystemLoader

from generador_ataques import actualizar_pool, generar_ataque
from analyzer import analizar_ataque
from llm_narrativa import generar_narrativa_bluf, generar_valoracion_analista, generar_pir, generar_pirs_multiples, generar_arsenal_narrativa, generar_mitigaciones_llm
from osint_enricher import enriquecer_iocs
from cti_enhancements import clasificar_tlp, mapear_kill_chain, calcular_admiralty, evaluar_regulatorio, generar_plan_remediacion, calcular_ioc_ttl
from report_counter import generar_report_id
from detection_rules import generar_sigma, generar_yara
from cve_database import obtener_cves_actor
from ioc_export import exportar_iocs_csv
from mitre_links import mitre_link
from diamante_grafico import generar_diamante_png

# ─── Base de Conocimiento de Actores ──────────────────────────────────────────
# Perfiles investigados desde: MITRE ATT&CK Groups, Palo Alto Unit42,
# Sophos Threat Intelligence, CrowdStrike, Mandiant, CISA Advisories,
# SentinelOne, Arctic Wolf, Rapid7, Huntress Labs.

INTEL_DATABASE = {
    "LockBit3_Black_Russia": {
        "description": (
            "LockBit 3.0 (LockBit Black) es el grupo de ransomware más prolífico de la historia con más de "
            "2.000 víctimas documentadas. Opera como RaaS con un sofisticado programa de afiliados que perciben "
            "el 80% del rescate. Introdujo el primer bug bounty de ransomware. Pese a la Operación Cronos "
            "(Europol, febrero 2024) que desmanteló su infraestructura, sus afiliados siguen activos bajo "
            "LockBit 4.0 y grupos derivados."
        ),
        "tools": {
            "Credential dumping": ["Mimikatz", "LaZagne", "NirSoft", "ProcDump", "Veeam-Get-Creds"],
            "Evasión de defensas": ["TDSSKiller", "PCHunter", "GMER", "Defender Control", "Backstab"],
            "Exfiltración": ["StealBit", "RClone", "MEGA", "FileZilla", "WinSCP"],
            "Ofensivo": ["Cobalt Strike", "Impacket", "Metasploit", "PowerShell Empire"],
            "Acceso remoto": ["AnyDesk", "ScreenConnect", "TeamViewer", "Splashtop", "Action1"],
        },
        "firstseen": "2019", "lastseen": "2025", "victims_total": "2016",
        "model": "RaaS — afiliados con comisión del 20%",
        "has_negotiations": True, "ransom_avg": "$85.000 – $1.5M",
        "mitigations": [
            "Mantener backups offline con política 3-2-1 y test de restauración periódico",
            "Implementar EDR con detección de drivers maliciosos en modo kernel",
            "Bloquear herramientas de administración remota no autorizadas (AnyDesk, TeamViewer)",
        ],
    },
    "Akira_Ransomware_Russia": {
        "description": (
            "Akira es un grupo RaaS activo desde marzo de 2023 con más de 1.400 víctimas. Desarrollado en "
            "C++ (Windows) y Go (Linux/ESXi), explota principalmente credenciales VPN comprometidas y "
            "vulnerabilidades en Cisco ASA/FTD (CVE-2023-20269). Notable por sus técnicas de evasión de EDR "
            "y por haber comprometido organizaciones de infraestructura crítica en todo el mundo."
        ),
        "tools": {
            "Acceso inicial": ["Cisco VPN (CVE-2023-20269)", "Credenciales RDP filtradas", "SonicWall VPN"],
            "Credential dumping": ["Mimikatz", "LaZagne", "secretsdump (Impacket)"],
            "Exfiltración": ["RClone", "WinSCP", "MEGA"],
            "Acceso remoto": ["AnyDesk", "RustDesk", "Radmin"],
            "Reconocimiento": ["Advanced IP Scanner", "SoftPerfect NetScan", "AdFind"],
        },
        "firstseen": "2023", "lastseen": "2025", "victims_total": "1493",
        "model": "RaaS — doble extorsión (cifrado + exfiltración)",
        "has_negotiations": True, "ransom_avg": "$200.000 – $4M",
        "mitigations": [
            "Aplicar parche CVE-2023-20269 en Cisco ASA/FTD con carácter urgente",
            "Activar MFA en todas las VPNs corporativas",
            "Monitorizar uso de RClone y herramientas de sincronización con cloud",
        ],
    },
    "BlackBasta_Ransomware_Russia": {
        "description": (
            "Black Basta surgió en abril de 2022 como heredero directo del grupo Conti. Sus filtraciones "
            "internas (febrero 2025) revelaron una estructura con más de 1.000 empleados y más de 107M USD "
            "en pagos de rescate obtenidos. Explotó Microsoft Teams para ingeniería social masiva (vishing) "
            "y cuenta con una cadena de infección altamente automatizada."
        ),
        "tools": {
            "Acceso inicial": ["Qakbot loader", "Phishing Teams (CVE-2023-36884)", "Brute force RDP"],
            "Movimiento lateral": ["PsExec", "WMI", "Pass-the-Hash (Mimikatz)"],
            "Evasión": ["DLL Sideloading", "PowerShell obfuscado", "LOTL techniques"],
            "Exfiltración": ["RClone", "MEGAsync"],
            "Acceso remoto": ["AnyDesk", "ScreenConnect", "Splashtop"],
        },
        "firstseen": "2022", "lastseen": "2025", "victims_total": "523",
        "model": "RaaS — sucesor de Conti, doble extorsión",
        "has_negotiations": True, "ransom_avg": "$500.000 – $5M",
        "mitigations": [
            "Deshabilitar macros de Office para usuarios externos no verificados",
            "Restringir comunicación Teams con dominios externos no aprobados",
            "Aplicar parche MS para CVE-2023-36884 urgentemente",
        ],
    },
    "Rhysida_Ransomware_Unknown": {
        "description": (
            "Rhysida emergió en mayo de 2023 y ganó notoriedad por el ataque al Hospital Universitario "
            "de Dublín (Synnovis, 2024) y la filtración de datos del Ejército de Chile. Subasta sus datos "
            "robados en una plataforma darknet propia. El FBI y CISA emitieron un advisory conjunto en "
            "noviembre de 2023. Su código muestra similitudes con Vice Society."
        ),
        "tools": {
            "Acceso inicial": ["Phishing con malware adjunto", "Credenciales VPN comprometidas"],
            "Reconocimiento AD": ["BloodHound", "AdFind", "ldapdomaindump"],
            "Exfiltración": ["RClone", "WinSCP"],
            "Evasión": ["Eliminación de logs", "Process injection", "LoLBAS"],
            "Cifrado": ["ChaCha20 + RSA-4096"],
        },
        "firstseen": "2023", "lastseen": "2025", "victims_total": "153",
        "model": "Ransomware — subasta de datos robados en darknet",
        "has_negotiations": True, "ransom_avg": "$100.000 – $1M",
        "mitigations": [
            "Implementar filtrado de adjuntos y sandboxing en el correo corporativo",
            "Segmentar Active Directory con principio de mínimo privilegio",
            "Detectar y bloquear ejecución de BloodHound en la red corporativa",
        ],
    },
    "Medusa_Ransomware_Russia": {
        "description": (
            "Medusa es un grupo RaaS activo desde 2022 que opera un blog de víctimas con modelo de extorsión "
            "agresivo (triple extorsión: cifrado + publicación + DDoS). Ha atacado sectores críticos en más "
            "de 45 países, explotando masivamente ConnectWise ScreenConnect (CVE-2024-1709) durante 2024. "
            "CISA y FBI emitieron advisory conjunto en febrero de 2025."
        ),
        "tools": {
            "Acceso inicial": ["ConnectWise ScreenConnect (CVE-2024-1709)", "Fortinet VPN", "Phishing"],
            "Evasión": ["Desactivar Windows Defender", "PowerShell", "Certutil"],
            "Exfiltración": ["RClone", "MEGAsync", "FTP personalizado"],
            "Acceso remoto": ["ScreenConnect", "AnyDesk", "Tactical RMM"],
            "Credential dumping": ["Mimikatz", "secretsdump"],
        },
        "firstseen": "2022", "lastseen": "2025", "victims_total": "517",
        "model": "RaaS — triple extorsión (cifrado + publicación + DDoS)",
        "has_negotiations": True, "ransom_avg": "$100.000 – $2M",
        "mitigations": [
            "Parchear CVE-2024-1709 en ConnectWise ScreenConnect inmediatamente",
            "Deshabilitar PowerShell v2 y auditar su uso mediante logs",
            "Implementar application allowlisting para bloquear herramientas no autorizadas",
        ],
    },
    "Conti_WizardSpider_Russia": {
        "description": (
            "Conti (Wizard Spider) fue el grupo de ransomware dominante de 2021-2022, responsable del colapso "
            "del sistema de salud de Costa Rica y cientos de ataques hospitalarios globales. En mayo de 2022 "
            "un investigador filtró 170.000 mensajes internos revelando una organización criminal con +1.000 "
            "miembros. Su código y afiliados migraron a Black Basta, Royal y otros grupos activos."
        ),
        "tools": {
            "Loaders": ["TrickBot", "BazarLoader", "Emotet (Epoch 4/5)"],
            "Post-explotación": ["Cobalt Strike", "Mimikatz", "PsExec"],
            "Movimiento lateral": ["BloodHound", "ADFind", "Invoke-SMBExec"],
            "Exfiltración": ["RClone", "MEGAsync"],
            "Evasión": ["Rundll32", "Regsvr32", "MSHTA", "CertUtil"],
        },
        "firstseen": "2020", "lastseen": "2022", "victims_total": "800+",
        "model": "RaaS — disuelto en 2022; linaje activo en Black Basta / Royal",
        "has_negotiations": True, "ransom_avg": "$1M – $25M",
        "mitigations": [
            "Bloquear la ejecución de macros en documentos Office recibidos por correo",
            "Aislar sistemas de backup con regla 3-2-1 y verificación periódica",
            "Detectar BazarLoader mediante firmas de red y análisis de DNS",
        ],
    },
    "Clop_FIN11_Russia": {
        "description": (
            "Cl0p (FIN11) es el especialista en explotar vulnerabilidades 0-day en plataformas de "
            "transferencia masiva de ficheros (MFT). Sus campañas más notables: Accellion FTA (2021), "
            "GoAnywhere MFT (+130 víctimas en días, 2023) y MOVEit Transfer (+2.000 organizaciones, 2023). "
            "No cifra los sistemas; exfiltra datos y amenaza con publicación directa."
        ),
        "tools": {
            "Exploits": ["MOVEit SQLi (CVE-2023-34362)", "GoAnywhere RCE (CVE-2023-0669)", "Accellion FTA"],
            "Webshells": ["DEWMODE", "LEMURLOOT", "MODECHECK"],
            "Exfiltración": ["FTP personalizado", "Azure Blob Storage", "Wget / Curl"],
            "Evasión": ["Eliminación de logs", "Indicator Removal", "Timestomping"],
        },
        "firstseen": "2019", "lastseen": "2024", "victims_total": "1254",
        "model": "Extorsión sin cifrado — especialista en MFT zero-day",
        "has_negotiations": True, "ransom_avg": "$500.000 – $10M",
        "mitigations": [
            "Monitorizar activamente CVEs publicados en MOVEit, GoAnywhere y plataformas MFT",
            "Restringir acceso a plataformas de transferencia desde internet público",
            "Implementar DLP para detectar exfiltración masiva de datos sensibles",
        ],
    },
    "ALPHV_BlackCat_Russia": {
        "description": (
            "ALPHV/BlackCat fue el primer ransomware escrito en Rust, con capacidades cross-platform. Sus "
            "afiliados realizaron el mayor ataque a infraestructura médica de la historia: Change Healthcare "
            "(febrero 2024, ~22M USD pagados). En diciembre 2023 el FBI incautó su infraestructura y en "
            "marzo 2024 realizaron un exit scam. Sus afiliados migraron mayoritariamente a RansomHub."
        ),
        "tools": {
            "Acceso inicial": ["Credenciales comprometidas", "CVE-2021-31207 (Exchange)", "Ingeniería social"],
            "Post-explotación": ["ExMatter (exfiltración .NET)", "Cobalt Strike", "Sliver C2"],
            "Movimiento lateral": ["Impacket", "Pass-the-Hash", "Token manipulation"],
            "Cifrado": ["Rust multithread", "AES-128 / ChaCha20 configurable por afiliado"],
        },
        "firstseen": "2021", "lastseen": "2024", "victims_total": "731",
        "model": "RaaS — exit scam en 2024; afiliados migrados a RansomHub",
        "has_negotiations": True, "ransom_avg": "$1M – $22M",
        "mitigations": [
            "Segmentar y proteger sistemas críticos de salud con controles de red estrictos",
            "Monitorizar uso de drivers firmados en modo kernel (POORTRY technique)",
            "Activar MFA en todas las cuentas de servicio y accesos privilegiados",
        ],
    },
    "Play_PlayCrypt_Unknown": {
        "description": (
            "Play (PlayCrypt) es un grupo activo desde junio de 2022 conocido por explotar vulnerabilidades "
            "en servidores Microsoft Exchange (ProxyNotShell, OWASSRF) y sistemas Fortinet. Con más de 1.200 "
            "víctimas en sectores gubernamentales, manufactura y telecomunicaciones, destaca por un tiempo de "
            "dwell inferior a 24h y su scanner personalizado Grixba."
        ),
        "tools": {
            "Exploits": ["ProxyNotShell (CVE-2022-41082)", "OWASSRF", "Fortinet SSL-VPN (CVE-2018-13379)"],
            "Reconocimiento": ["Grixba (scanner custom .NET)", "AdFind", "WinSCP"],
            "Post-explotación": ["Cobalt Strike", "SystemBC proxy", "PsExec"],
            "Exfiltración": ["RClone", "WinSCP"],
        },
        "firstseen": "2022", "lastseen": "2025", "victims_total": "1256",
        "model": "Ransomware — sin afiliados públicos, estructura cerrada",
        "has_negotiations": True, "ransom_avg": "$200.000 – $3M",
        "mitigations": [
            "Aplicar parches de Exchange para ProxyNotShell / OWASSRF inmediatamente",
            "Actualizar Fortinet SSL-VPN a versiones sin CVEs activos",
            "Implementar detección de Autodiscover abuse en Exchange",
        ],
    },
    "Royal_BlackSuit_Russia": {
        "description": (
            "Royal emergió en septiembre 2022 formado por ex-miembros de Conti y evolucionó a BlackSuit en "
            "2024 manteniendo el mismo núcleo operativo. Destaca por usar callback phishing (vishing) y "
            "herramientas legítimas de administración remota para establecer persistencia. El FBI/CISA "
            "atribuyen demandas acumuladas superiores a 275M USD hasta 2023."
        ),
        "tools": {
            "Acceso inicial": ["Callback phishing (vishing)", "HTML Smuggling", "Malvertising"],
            "Post-explotación": ["Cobalt Strike", "Chisel (tunnel)", "NetScan"],
            "Movimiento lateral": ["PsExec", "Pass-the-Hash", "BloodHound"],
            "Acceso remoto": ["AnyDesk", "TeamViewer", "ScreenConnect"],
            "Exfiltración": ["RClone", "MEGAsync"],
        },
        "firstseen": "2022", "lastseen": "2025", "victims_total": "350+",
        "model": "Ransomware — ex-Conti, renombrado a BlackSuit en 2024",
        "has_negotiations": True, "ransom_avg": "$250.000 – $2M",
        "mitigations": [
            "Formar a usuarios en técnicas de callback phishing (vishing)",
            "Bloquear ejecución de HTML smuggling en navegadores corporativos",
            "Monitorizar creación inusual de servicios de Windows y tareas programadas",
        ],
    },
    "BianLian_Ransomware_Russia": {
        "description": (
            "BianLian es un grupo de ransomware basado en Go activo desde 2022. Tras la publicación de un "
            "decryptor gratuito por el FBI (enero 2023), pivotó a extorsión pura sin cifrado, concentrándose "
            "en exfiltración masiva de datos. Explota principalmente VPNs SonicWall y ProxyShell. Con 550+ "
            "víctimas en infraestructuras críticas, CISA emitió un advisory en mayo 2023."
        ),
        "tools": {
            "Acceso inicial": ["SonicWall VPN exploit", "ProxyShell (CVE-2021-34473)", "RDP brute force"],
            "Exfiltración": ["Go backdoor personalizado", "RClone", "FTP"],
            "Reconocimiento": ["SharpHound", "NetScan", "Nmap"],
            "Evasión": ["Desinstalar EDR", "Event log clearing"],
            "Movimiento lateral": ["PsExec", "SMB", "WMI"],
        },
        "firstseen": "2022", "lastseen": "2025", "victims_total": "552",
        "model": "Extorsión pura sin cifrado (desde 2023)",
        "has_negotiations": True, "ransom_avg": "$500.000 – $2M",
        "mitigations": [
            "Parchear ProxyShell en Exchange (CVE-2021-34473) urgentemente",
            "Actualizar firmware de SonicWall VPN a versiones recientes",
            "Implementar DLP y monitorización de transferencias masivas de datos",
        ],
    },
    "HuntersInternational_Hive_Unknown": {
        "description": (
            "Hunters International surgió en octubre de 2023 reutilizando el código fuente de Hive, cuya "
            "infraestructura fue desmantelada por el FBI en enero 2023. Se especializa en comprometer "
            "hipervisores VMware ESXi para cifrar múltiples VMs simultáneamente. Con 400+ víctimas en "
            "sectores hospitalarios y manufactureros, es uno de los grupos más activos de 2024."
        ),
        "tools": {
            "Acceso inicial": ["ESXi exploit (CVE-2021-21985)", "Fortinet VPN", "Credenciales comprometidas"],
            "Cifrado ESXi": ["Hive-derived encryptor (Rust)", "Cifrado masivo de VMs simultáneo"],
            "Exfiltración": ["SharpRhino RAT", "RClone", "WinSCP"],
            "Evasión": ["Disable Windows Defender", "WMIC", "Scheduled tasks"],
            "Acceso remoto": ["AnyDesk", "RustDesk"],
        },
        "firstseen": "2023", "lastseen": "2025", "victims_total": "400+",
        "model": "RaaS — sucesor de Hive, doble extorsión",
        "has_negotiations": True, "ransom_avg": "$300.000 – $2M",
        "mitigations": [
            "Aplicar parche ESXi CVE-2021-21985 y aislar hipervisores de la red corporativa",
            "Implementar MFA en accesos a vSphere y consolas de gestión",
            "Monitorizar y alertar sobre accesos masivos a datastores ESXi",
        ],
    },
    "Cactus_Ransomware_Unknown": {
        "description": (
            "Cactus emergió en marzo de 2023 y se distingue por cifrar su propio ejecutable para evadir "
            "análisis antivirus — técnica única que dificulta la detección estática. Explota masivamente "
            "vulnerabilidades en Qlik Sense (CVE-2023-41265/41266) y VPNs Fortinet. Ha publicado en su blog "
            "de extorsión datos de empresas Fortune 500."
        ),
        "tools": {
            "Exploits": ["Qlik Sense RCE (CVE-2023-41265/41266)", "Fortinet VPN (CVE-2023-27997)", "Splashtop"],
            "Evasión única": ["Self-encrypting executable", "AES-256 config encryption", "Process hollowing"],
            "Movimiento lateral": ["PsExec", "Cobalt Strike", "CrackMapExec"],
            "Exfiltración": ["RClone", "Cloud storage personalizado"],
            "Acceso remoto": ["Splashtop", "AnyDesk", "TeamViewer"],
        },
        "firstseen": "2023", "lastseen": "2025", "victims_total": "400+",
        "model": "Ransomware — binario auto-cifrado, doble extorsión",
        "has_negotiations": True, "ransom_avg": "$250.000 – $3M",
        "mitigations": [
            "Parchear Qlik Sense (CVE-2023-41265 / CVE-2023-41266) urgentemente",
            "Actualizar soluciones VPN Fortinet expuestas a internet",
            "Implementar detección conductual (behavioral) en EDR, no solo por firma",
        ],
    },
    "BrainCipher_LockBitFork_Unknown": {
        "description": (
            "Brain Cipher surgió en junio de 2024 como fork de LockBit Black, aprovechando el código fuente "
            "del builder filtrado en 2022. Ganó notoriedad al atacar el Centro Nacional de Datos de Indonesia "
            "(PDNS 2), cifrando más de 200 servicios gubernamentales críticos incluyendo el sistema de "
            "gestión de inmigración. Exigió 8M USD y finalmente liberó la clave de descifrado gratuitamente."
        ),
        "tools": {
            "Base": ["LockBit Black builder (leaked 2022)"],
            "Acceso inicial": ["CVE-2024-21412 (SmartScreen bypass)", "Phishing", "RDP brute force"],
            "Evasión": ["VSS deletion", "Safe Mode boot encryption", "Antivirus tampering"],
            "Exfiltración": ["Herramienta custom de exfiltración", "RClone"],
            "Movimiento lateral": ["PsExec", "WMI lateral movement"],
        },
        "firstseen": "2024", "lastseen": "2025", "victims_total": "80+",
        "model": "Ransomware — LockBit Black fork, infraestructura pública",
        "has_negotiations": True, "ransom_avg": "$3.8M (caso Indonesia PDNS)",
        "mitigations": [
            "Segmentar infraestructura crítica gubernamental en redes aisladas",
            "Parchear CVE-2024-21412 actualizando Windows a versiones recientes",
            "Monitorizar y alertar sobre eliminación de Shadow Copies (VSS)",
        ],
    },
    "Qilin_Agenda_Russia": {
        "description": (
            "Qilin (Agenda) es un grupo RaaS activo desde 2022 escrito en Go, con versiones para Windows, "
            "Linux y VMware ESXi. En 2024 ganó notoriedad al atacar hospitales del NHS en Londres "
            "(Synnovis), provocando miles de cancelaciones de operaciones. Explota principalmente VPNs "
            "Fortinet y credenciales comprometidas de Citrix. Con 1.800+ víctimas, es uno de los grupos "
            "más activos del panorama actual."
        ),
        "tools": {
            "Acceso inicial": ["Fortinet VPN exploits", "Citrix credentials brute force", "RDP filtrado"],
            "Cifrado": ["Go-based (Windows + Linux + ESXi)", "ChaCha20 + RSA-4096", "Intermittent encryption"],
            "Exfiltración": ["RClone", "WinSCP", "Go tools personalizados"],
            "Movimiento lateral": ["PsExec", "SMB", "RDP"],
            "Evasión": ["Stop/disable services", "Delete VSS", "Clear event logs"],
        },
        "firstseen": "2022", "lastseen": "2025", "victims_total": "1863",
        "model": "RaaS — cross-platform (Win/Linux/ESXi), doble extorsión",
        "has_negotiations": True, "ransom_avg": "$300.000 – $3M",
        "mitigations": [
            "Actualizar Fortinet FortiGate / FortiOS a versiones sin CVEs activos",
            "Implementar MFA en accesos Citrix y todas las VPNs corporativas",
            "Monitorizar cifrado masivo de ficheros en hipervisores ESXi",
        ],
    },
    "Fog_Ransomware_Unknown": {
        "description": (
            "Fog es un grupo de ransomware emergente detectado en mayo de 2024 especializado en explotar "
            "credenciales VPN comprometidas, principalmente de SonicWall (CVE-2024-40766) y Fortinet. Ha "
            "focalizado sus ataques en el sector educativo de Estados Unidos. Su rapidez de ejecución "
            "(tiempo hasta cifrado inferior a 2h desde el acceso inicial) y el uso de doble extorsión lo "
            "convierten en una amenaza de rápido crecimiento."
        ),
        "tools": {
            "Acceso inicial": ["SonicWall VPN (CVE-2024-40766)", "Fortinet SSL-VPN credentials"],
            "Credential dumping": ["LSASS dump", "Extracción de ficheros de credenciales"],
            "Exfiltración": ["RClone", "MEGAsync"],
            "Evasión": ["Disable Windows Defender", "Delete VSS", "Clear event logs"],
            "Cifrado": ["AES-256 + RSA-2048", "Intermittent encryption mode"],
        },
        "firstseen": "2024", "lastseen": "2025", "victims_total": "189",
        "model": "Ransomware — educación / salud, doble extorsión",
        "has_negotiations": True, "ransom_avg": "$200.000 – $1.5M",
        "mitigations": [
            "Aplicar CVE-2024-40766 en SonicWall VPN con carácter urgente",
            "Activar MFA en todos los accesos VPN sin excepción",
            "Auditar y rotar credenciales VPN comprometidas (verificar en HIBP)",
        ],
    },
    "Trigona_Ransomware_Unknown": {
        "description": (
            "Trigona es un grupo de ransomware activo desde finales de 2022, conocido por explotar servidores "
            "MS-SQL expuestos a internet mediante ataques de fuerza bruta y credenciales filtradas. En "
            "octubre 2023, el Ukrainian Cyber Alliance desmanteló su infraestructura darknet y exfiltró "
            "datos de su panel de administración. El grupo continuó operaciones con nueva infraestructura "
            "comprometiendo organizaciones en manufactura y sector financiero."
        ),
        "tools": {
            "Acceso inicial": ["MS-SQL brute force", "Valid accounts (credenciales robadas)", "RDP exploitation"],
            "Ejecución en SQL": ["CLR stored procedures en SQL Server", "PowerShell scripts"],
            "Evasión": ["CLR injection en SQL", "Disable AV services", "Log deletion"],
            "Exfiltración": ["FTP personalizado", "pCloud"],
            "Cifrado": ["AES-256 intermittent", "RSA-4096 key protection"],
        },
        "firstseen": "2022", "lastseen": "2024", "victims_total": "190+",
        "model": "Ransomware — especialista en MS-SQL, doble extorsión",
        "has_negotiations": True, "ransom_avg": "$50.000 – $500.000",
        "mitigations": [
            "No exponer MS-SQL a internet — usar VPN o bastión dedicado",
            "Forzar contraseñas robustas en cuentas SA y deshabilitar cuentas por defecto",
            "Monitorizar ejecución de stored procedures CLR inusuales en SQL Server",
        ],
    },
    "RaWorld_BabukFork_Unknown": {
        "description": (
            "RaWorld (Ra Group) es un grupo de ransomware activo desde abril 2023 basado en el código fuente "
            "de Babuk (filtrado en 2021). Ha comprometido más de 125 organizaciones principalmente en Asia "
            "y Europa, con preferencia por sectores industrial y legal. Destaca por usar herramientas de "
            "administración legítimas (AnyDesk, Atera Agent) para establecer persistencia y evadir "
            "detecciones conductuales de los EDR modernos."
        ),
        "tools": {
            "Acceso inicial": ["Exchange exploit (ProxyShell/OWA)", "RDP brute force", "Valid accounts"],
            "Persistencia": ["AnyDesk agent", "Atera Agent (RMM legítimo)", "Scheduled tasks"],
            "Exfiltración": ["RClone", "MEGA", "FTP personalizado"],
            "Movimiento lateral": ["PsExec", "SMB exploitation", "WMI"],
            "Cifrado": ["Babuk-derived (Golang)", "AES-256 + Curve25519"],
        },
        "firstseen": "2023", "lastseen": "2025", "victims_total": "126",
        "model": "Ransomware — Babuk fork, doble extorsión",
        "has_negotiations": True, "ransom_avg": "$100.000 – $800.000",
        "mitigations": [
            "Auditar herramientas RMM (AnyDesk, Atera) autorizadas vs. no autorizadas",
            "Parchear ProxyShell en Exchange (CVE-2021-34473)",
            "Bloquear acceso RDP directamente expuesto a internet",
        ],
    },
    "Lynx_INCFork_Unknown": {
        "description": (
            "Lynx es un grupo de ransomware activo desde julio 2024 basado en el código fuente de INC "
            "Ransom. Ha comprometido más de 400 organizaciones en sectores legal, manufacturero y de "
            "servicios profesionales en Europa y América del Norte. Destaca por una cadena de infección "
            "rápida (1-2 días hasta cifrado completo) y uso intensivo de técnicas living-off-the-land "
            "para evadir EDRs modernos."
        ),
        "tools": {
            "Acceso inicial": ["Spearphishing con adjuntos", "RDP compromise", "VPN credentials"],
            "Post-explotación": ["Cobalt Strike", "Impacket", "CrackMapExec"],
            "Movimiento lateral": ["Pass-the-Hash", "RDP lateral", "SMB exploitation"],
            "Evasión": ["Event log clearing", "AV tampering", "Signed binary proxy execution"],
            "Exfiltración": ["RClone", "WinSCP", "HTTP exfil personalizado"],
        },
        "firstseen": "2024", "lastseen": "2025", "victims_total": "410",
        "model": "Ransomware — INC Ransom fork, doble extorsión",
        "has_negotiations": True, "ransom_avg": "$150.000 – $1.5M",
        "mitigations": [
            "Proteger RDP con MFA y Network Level Authentication obligatorio",
            "Detectar Pass-the-Hash mediante Windows Credential Guard",
            "Monitorizar uso de CrackMapExec e Impacket en la red interna",
        ],
    },
}

_INTEL_FALLBACK = {
    "description": "Grupo de amenaza activo. Perfil de inteligencia en construcción.",
    "tools": {"Herramientas observadas": ["Cobalt Strike", "RClone", "Custom malware"]},
    "firstseen": "Desconocido", "lastseen": "Activo",
    "victims_total": "N/D",
    "model": "Ransomware / Extorsión doble",
    "has_negotiations": True,
    "ransom_avg": "No disponible",
    "mitigations": [
        "Mantener todos los sistemas actualizados con los últimos parches de seguridad",
        "Implementar MFA en accesos remotos (VPN, RDP, OWA)",
        "Realizar backups offline periódicos con verificación de integridad",
    ],
}


def obtener_intel(nombre_grupo):
    return INTEL_DATABASE.get(nombre_grupo, _INTEL_FALLBACK)


# ─── Modo ingesta manual de incidente real ────────────────────────────────────

def cargar_ioc_manual(ruta_fichero):
    """
    Construye log_ataque desde un JSON con IoCs de un incidente real.
    Campos obligatorios: ip_origen, hash_payload.
    El resto tiene defaults razonables para que el pipeline funcione completo.
    """
    import json as _json
    with open(ruta_fichero, "r", encoding="utf-8") as f:
        datos = _json.load(f)

    ip = datos.get("ip_origen", "0.0.0.0")
    hash_p = datos.get("hash_payload", "")

    hashes = datos.get("hashes_todos", [])
    if hash_p and hash_p not in hashes:
        hashes.insert(0, hash_p)

    ips = datos.get("ips_todas", [])
    if ip and ip not in ips:
        ips.insert(0, ip)

    log = {
        "ip_origen":            ip,
        "timestamp":            datos.get("timestamp", datetime.now().strftime("%d/%b/%Y:%H:%M:%S +0000")),
        "metodo_http":          datos.get("metodo_http", "POST"),
        "ruta_y_payload":       datos.get("ruta_y_payload", "/"),
        "protocolo":            datos.get("protocolo", "HTTP/1.1"),
        "codigo_http":          datos.get("codigo_http", 200),
        "tamaño":               datos.get("tamaño", 0),
        "user_agent":           datos.get("user_agent", ""),
        "dominio":              datos.get("dominio", ""),
        "hostname":             datos.get("hostname", ""),
        "passive_dns":          datos.get("passive_dns", []),
        "hash_payload":         hash_p,
        "hashes_todos":         hashes,
        "ips_todas":            ips,
        "nombre_malware":       datos.get("nombre_malware", "Desconocido"),
        "tacticas_secundarias": datos.get("tacticas_secundarias", ["T1486 (Data Encrypted for Impact)"]),
        "sector_victima":       datos.get("sector_victima", "Desconocido"),
        "pais_victima":         datos.get("pais_victima", "Desconocido"),
        "_ioc_source":          "real",
    }

    print(f"[Modo Manual] Incidente cargado desde: {ruta_fichero}")
    print(f"  IP: {log['ip_origen']}  |  Hash: {log['hash_payload'][:20]}{'...' if len(log['hash_payload']) > 20 else ''}")
    print(f"  Sector: {log['sector_victima']}  |  País: {log['pais_victima']}")
    return log


# ─── Pipeline principal ────────────────────────────────────────────────────────

_parser = argparse.ArgumentParser(description="Motor CTI — TFM")
_parser.add_argument(
    "--ioc", metavar="FICHERO.JSON",
    help="Ruta a JSON con IoCs de un incidente real (omite ransomware.live)"
)
_args = _parser.parse_args()

# 1. Adquisición: API ransomware.live o incidente real manual
if _args.ioc:
    log_ataque = cargar_ioc_manual(_args.ioc)
else:
    pool, nuevos = actualizar_pool()
    log_ataque = generar_ataque(pool)

if not log_ataque:
    print("Error: el pool está vacío. Revisa la conexión con la API.")
    exit(1)

# 2. Analizar el log con el sistema de atribución
resultado_analisis = analizar_ataque(log_ataque)

# 3. Obtener inteligencia del actor atribuido
intel = obtener_intel(resultado_analisis["grupo"])
cves  = obtener_cves_actor(intel)
print(f"[CVE] {len(cves)} vulnerabilidades identificadas en el perfil del actor.")

# 4. Enriquecer IoCs con OSINT
print("Enriqueciendo IoCs con fuentes OSINT...")
osint = enriquecer_iocs(log_ataque)

# GA-3 — OSINT retroalimenta la puntuación de infraestructura (AbuseIPDB)
_abuse = osint.get("ip", {}).get("abuse_score", 0)
if _abuse >= 80:
    _bonus_infra = 6
elif _abuse >= 50:
    _bonus_infra = 3
else:
    _bonus_infra = 0

if _bonus_infra > 0:
    _infra_actual = resultado_analisis["scores_eje"]["infra"]["pts"]
    _infra_nueva  = min(20, _infra_actual + _bonus_infra)
    resultado_analisis["scores_eje"]["infra"]["pts"] = _infra_nueva
    resultado_analisis["scores_eje"]["infra"]["pct"] = round(_infra_nueva / 20 * 100)
    _pts_nuevo = min(100, int(resultado_analisis["confianza"].replace("%", "")) + (_infra_nueva - _infra_actual))
    resultado_analisis["confianza"] = f"{_pts_nuevo}%"
    if _pts_nuevo >= 70:
        resultado_analisis["confianza_nivel"] = "Probable"
    elif _pts_nuevo >= 40:
        resultado_analisis["confianza_nivel"] = "Posible"
    elif _pts_nuevo > 0:
        resultado_analisis["confianza_nivel"] = "No confirmado"
    resultado_analisis["osint_bonus"] = f"+{_infra_nueva - _infra_actual} pts infra (AbuseIPDB: {_abuse}%)"
    print(f"  [OSINT→Score] Bonus aplicado: {resultado_analisis['osint_bonus']}")
else:
    resultado_analisis["osint_bonus"] = None

# 5. Calcular metadatos CTI (TLP, Kill Chain, Admiralty Code, Regulatorio, Plan)
confianza_pct    = int(resultado_analisis["confianza"].replace("%", ""))
tlp              = clasificar_tlp(resultado_analisis["grupo"], log_ataque.get("sector_victima", ""), confianza_pct)
kill_chain       = mapear_kill_chain(resultado_analisis["tecnicas"], intel.get("tools", {}))
admiralty        = calcular_admiralty(resultado_analisis["confianza"], log_ataque.get("_ioc_source", "synthetic"))
regulatorio      = evaluar_regulatorio(log_ataque.get("sector_victima", ""), log_ataque.get("pais_victima", ""))
plan_remediacion = generar_plan_remediacion(intel, log_ataque)
ioc_ttl          = calcular_ioc_ttl(log_ataque)
report_id        = generar_report_id()

# 6. Generar narrativa dinámica con LLM (Gemini 2.5 Flash)
print("Generando reglas de detección (Sigma + YARA)...")
sigma_rule = generar_sigma(log_ataque, resultado_analisis, intel)
yara_rule  = generar_yara(log_ataque, resultado_analisis)

with open("sigma_rule.yml", "w", encoding="utf-8") as _f:
    _f.write(sigma_rule)
with open("yara_rule.yar", "w", encoding="utf-8") as _f:
    _f.write(yara_rule)
print("  -> sigma_rule.yml y yara_rule.yar escritos a disco.")

print("Generando narrativa CTI con LLM...")
narrativa_bluf       = generar_narrativa_bluf(log_ataque, resultado_analisis, intel)
valoracion_analista  = generar_valoracion_analista(log_ataque, resultado_analisis, intel)
pir                  = generar_pir(log_ataque, resultado_analisis, intel)
pirs                 = generar_pirs_multiples(log_ataque, resultado_analisis, intel)
arsenal_narrativa    = generar_arsenal_narrativa(resultado_analisis["grupo"], intel, cves)
mitigaciones_llm     = generar_mitigaciones_llm(resultado_analisis["grupo"], resultado_analisis["tecnicas"], cves)

# 6b. Exportar IoCs a CSV
ioc_export_data = exportar_iocs_csv(log_ataque, resultado_analisis, tlp, kill_chain)

# 7. Renderizar plantilla
entorno = Environment(loader=FileSystemLoader("."))

def _grupo_display(nombre):
    partes = nombre.split("_")
    origen_map = {"Russia": "Rusia", "Unknown": "Origen no atribuido", "Live": "En seguimiento activo"}
    if partes[-1] in origen_map:
        partes = partes[:-1]
    return " / ".join(partes)

def _grupo_origen(nombre):
    partes = nombre.split("_")
    origen_map = {"Russia": "Rusia", "Unknown": "Origen no atribuido", "Live": "En seguimiento activo"}
    return origen_map.get(partes[-1], partes[-1])

entorno.filters["mitre"]         = mitre_link
entorno.filters["grupo_display"] = _grupo_display
entorno.filters["grupo_origen"]  = _grupo_origen
entorno.globals["diamante"]      = generar_diamante_png

plantilla = entorno.get_template("plantilla_v3.html")

# Calcular días que lleva activo el actor (desde firstseen hasta hoy)
_dias_activo = None
try:
    _fs_raw = str(intel.get("firstseen", "")).strip()
    for _fmt, _slice in [("%Y-%m-%d", 10), ("%d/%m/%Y", 10), ("%Y", 4)]:
        try:
            _dias_activo = (datetime.now() - datetime.strptime(_fs_raw[:_slice], _fmt)).days
            break
        except ValueError:
            continue
except Exception:
    pass

html_rellenado = plantilla.render(
    ataque=log_ataque,
    analisis=resultado_analisis,
    intel=intel,
    osint=osint,
    tlp=tlp,
    kill_chain=kill_chain,
    admiralty=admiralty,
    pir=pir,
    pirs=pirs,
    narrativa_bluf=narrativa_bluf,
    valoracion_analista=valoracion_analista,
    arsenal_narrativa=arsenal_narrativa,
    cves=cves,
    plan_remediacion=plan_remediacion,
    mitigaciones_llm=mitigaciones_llm,
    regulatorio=regulatorio,
    ioc_ttl=ioc_ttl,
    report_id=report_id,
    sigma_rule=sigma_rule,
    yara_rule=yara_rule,
    fecha_generacion=datetime.now().strftime("%d/%m/%Y %H:%M"),
    dias_activo=_dias_activo,
    ioc_export=ioc_export_data,
)

# 8. Generar PDF con Playwright (Chromium headless — CSS3 completo)
print("Generando PDF con Playwright/Chromium...")
nombre_pdf = "informe_inteligencia.pdf"
try:
    _pdf_file = open(nombre_pdf, "w+b")
    _pdf_file.close()
except PermissionError:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    nombre_pdf = f"informe_inteligencia_{ts}.pdf"

import base64, os, tempfile
from playwright.sync_api import sync_playwright

# Guardar el HTML en un fichero temporal para que Playwright resuelva rutas relativas
_html_dir = os.path.abspath(os.path.dirname(__file__) or '.')
_tmp_html = os.path.join(_html_dir, "_tmp_informe.html")
with open(_tmp_html, "w", encoding="utf-8") as _f:
    _f.write(html_rellenado)

_tlp_color  = tlp.get("hex", "#c0392b")
_tlp_nivel  = tlp.get("nivel", "WHITE")
_fecha_str  = datetime.now().strftime("%d/%m/%Y %H:%M")

_footer_link_w = 120  # pt — ancho fijo de la columna del enlace al índice (para calcular su rect exacto luego)
_footer_pad_lr = 20   # pt — padding izq/dcha del pie (debe coincidir con el padding CSS de abajo)

_footer_html = f"""
<div style="width:100%; font-family:Consolas,monospace; font-size:7pt; color:#8091a5;
            display:flex; justify-content:space-between; align-items:center;
            border-top:2px solid #0d1b2a; padding:4pt {_footer_pad_lr}pt 0 {_footer_pad_lr}pt; box-sizing:border-box;">
    <span>Motor CTI &mdash; TFM &nbsp;|&nbsp; {_fecha_str}</span>
    <span style="color:{_tlp_color}; font-weight:bold;">TLP:{_tlp_nivel}</span>
    <span style="display:inline-block; width:{_footer_link_w}pt; text-align:right;">
        <span style="display:inline-block; width:11pt; height:11pt; border-radius:50%; background:#0d1b2a;
                     color:#fff; line-height:11pt; text-align:center; font-size:7pt; font-weight:bold; vertical-align:middle;">&uarr;</span>
        &Iacute;ndice &nbsp;&bull;&nbsp; P&aacute;gina <span class="pageNumber"></span> / <span class="totalPages"></span>
    </span>
</div>"""

with sync_playwright() as _pw:
    _browser = _pw.chromium.launch(headless=True)
    _page = _browser.new_page()
    _page.goto(f"file:///{_tmp_html.replace(os.sep, '/')}", wait_until="networkidle")
    _pdf_bytes = _page.pdf(
        format="A4",
        print_background=True,
        display_header_footer=True,
        header_template="<span></span>",
        footer_template=_footer_html,
        margin={"top": "2.2cm", "bottom": "2.4cm", "left": "0", "right": "0"},
    )
    _browser.close()

os.unlink(_tmp_html)
with open(nombre_pdf, "wb") as _f:
    _f.write(_pdf_bytes)

# 9. Post-procesado: enlace real "Volver al índice" incrustado en el pie de página
# (Chromium no soporta hipervínculos funcionales dentro de header/footer templates,
#  así que se añade la anotación de enlace directamente sobre el PDF ya generado,
#  en una zona de ancho fijo del pie que coincide exactamente con el HTML de arriba)
try:
    import fitz  # PyMuPDF
    _doc = fitz.open(nombre_pdf)
    _INDICE_PAGE_IDX = 1  # página 2 (tabla de contenidos), 0-based
    for _pno in range(2, len(_doc)):  # todas menos portada (0) e índice (1)
        _pg = _doc[_pno]
        _w, _h = _pg.rect.width, _pg.rect.height
        _rect = fitz.Rect(
            _w - _footer_pad_lr - _footer_link_w, _h - 20,
            _w - _footer_pad_lr, _h - 2,
        )
        _pg.insert_link({"kind": fitz.LINK_GOTO, "from": _rect, "page": _INDICE_PAGE_IDX, "to": fitz.Point(0, 0)})
    for _pno in (0, 1):  # portada e índice: se oculta la etiqueta "↑ Índice · Página X/Y" (fondo blanco)
        _pg = _doc[_pno]
        _w, _h = _pg.rect.width, _pg.rect.height
        _mask_rect = fitz.Rect(
            _w - _footer_pad_lr - _footer_link_w - 5, _h - 28,
            _w - _footer_pad_lr + 5, _h - 11,
        )
        _pg.add_redact_annot(_mask_rect, fill=(1, 1, 1))
        _pg.apply_redactions()
    _tmp_out = nombre_pdf + ".tmp"
    _doc.save(_tmp_out)
    _doc.close()
    os.replace(_tmp_out, nombre_pdf)
except ImportError:
    print("[Aviso] PyMuPDF no instalado — el PDF no tendrá enlace de retorno al índice en el pie de página.")

print(f"Exito — Grupo atribuido: {resultado_analisis['grupo']} ({resultado_analisis['confianza']})")
print(f"Informe guardado en: {nombre_pdf}")

rule Qilin_Agenda_Russia_Qilin_Agen {
    meta:
        author = "Malware Analysis Expert"
        date = "2026-07-04"
        description = "Detects Qilin/Agenda (Go-based) malware based on provided IoCs"
        hash_payload = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ip_c2 = "185.220.101.47"
        dominio_c2 = "akira-decryptor.onion.ws"
        user_agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CobaltStrike-Beacon/4.9"
        grupo = "Qilin_Agenda_Russia"
        malware = "Qilin/Agenda (Go-based)"
        rule_name = "Qilin_Agenda_Russia_Qilin_Agen"

    strings:
        $s1 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" ascii wide nocase
        $s2 = "185.220.101.47" ascii wide nocase
        $s3 = "akira-decryptor.onion.ws" ascii wide nocase
        $s4 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CobaltStrike-Beacon/4.9" ascii wide nocase

    condition:
        1 of ($s*)
}
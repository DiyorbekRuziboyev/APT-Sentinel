"""Tarmoq oqimi (flow) xususiyatlari.

APT-Sentinel CICFlowMeter / CIC-IDS2017 formatiga yaqin oqim statistikalari
bilan ishlaydi. Har bir yozuv - bitta ikki tomonlama tarmoq oqimi.
"""

# Identifikatsiya ustunlari (ML modelga berilmaydi)
ID_COLUMNS = ["timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
              "dns_query", "tls_sni", "http_host", "ja3"]

# ML model uchun sonli xususiyatlar
NUMERIC_FEATURES = [
    "duration",          # oqim davomiyligi, soniya
    "fwd_packets",       # klient -> server paketlar soni
    "bwd_packets",       # server -> klient paketlar soni
    "fwd_bytes",         # klient -> server baytlar
    "bwd_bytes",         # server -> klient baytlar
    "pkt_len_mean",      # o'rtacha paket uzunligi
    "pkt_len_std",       # paket uzunligi standart chetlanishi
    "iat_mean",          # paketlararo o'rtacha vaqt, ms
    "iat_std",           # paketlararo vaqt chetlanishi, ms
    "syn_count",         # SYN bayroqlari soni
    "rst_count",         # RST bayroqlari soni
    "payload_entropy",   # yuklama (payload) Shannon entropiyasi, 0..8
]

LABELS = {
    "BENIGN": "Normal trafik",
    "RECON": "Razvedka (port skanerlash)",
    "C2_BEACON": "C2 serverga davriy murojaat (beaconing)",
    "DNS_TUNNEL": "DNS tunnellash",
    "LATERAL": "Ichki tarmoqda gorizontal harakat",
    "EXFIL": "Ma'lumotlarni sizdirish",
}

# APT hayot sikli (Cyber Kill Chain) bosqichlari va MITRE ATT&CK taktikalari
KILL_CHAIN = {
    "RECON":      {"stage": 1, "name": "Razvedka",            "tactic": "TA0043 Reconnaissance / TA0007 Discovery", "technique": "T1046 Network Service Discovery"},
    "C2_BEACON":  {"stage": 3, "name": "Boshqaruv kanali (C2)", "tactic": "TA0011 Command and Control",              "technique": "T1071 Application Layer Protocol"},
    "DNS_TUNNEL": {"stage": 3, "name": "Yashirin kanal (DNS)",  "tactic": "TA0011 Command and Control",              "technique": "T1071.004 DNS"},
    "LATERAL":    {"stage": 4, "name": "Gorizontal harakat",    "tactic": "TA0008 Lateral Movement",                 "technique": "T1021 Remote Services"},
    "EXFIL":      {"stage": 5, "name": "Ma'lumot sizdirish",    "tactic": "TA0010 Exfiltration",                     "technique": "T1041 Exfiltration Over C2 Channel"},
}

SEVERITY = {"RECON": "medium", "C2_BEACON": "high", "DNS_TUNNEL": "high",
            "LATERAL": "high", "EXFIL": "critical"}


def is_internal(ip: str) -> bool:
    """RFC1918 xususiy manzilmi."""
    if not isinstance(ip, str):
        return False
    if ip.startswith("10.") or ip.startswith("192.168."):
        return True
    if ip.startswith("172."):
        try:
            return 16 <= int(ip.split(".")[1]) <= 31
        except (IndexError, ValueError):
            return False
    return False

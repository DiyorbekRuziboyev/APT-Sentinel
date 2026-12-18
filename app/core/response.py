"""Oldini olish va javob choralari (Incident Response).

Aniqlangan tahdidlar uchun:
  * tashkiliy-texnik tavsiyalar,
  * xavfsizlik devori (firewall) uchun bloklash qoidalari matni
generatsiya qilinadi. Qoidalar administrator tomonidan ko'rib chiqilib,
qo'lda qo'llanilishi uchun tayyorlanadi.
"""
import re

PLAYBOOK = {
    "RECON": [
        "Skanerlovchi xostni tekshiring: unda ruxsatsiz dastur yoki zararli jarayon bormi.",
        "Ichki segmentlar orasida faqat zarur portlarga ruxsat beruvchi ACL qo'llang.",
        "Xostda EDR/antivirus to'liq tekshiruvini ishga tushiring.",
    ],
    "C2_BEACON": [
        "Tashqi C2 manzilini perimetr xavfsizlik devorida darhol bloklang.",
        "Zararlangan xostni tarmoqdan izolyatsiya qiling (karantin VLAN).",
        "Xost xotirasi va disk tasvirini sud-kompyuter ekspertizasi uchun saqlang.",
        "Chiquvchi trafikni proksi orqali o'tkazish va TLS tekshiruvini yoqing.",
    ],
    "DNS_TUNNEL": [
        "Shubhali domenni ichki DNS serverda sinkhole qiling.",
        "Xostlarning faqat korporativ DNS serverga murojaat qilishini majburlang (53-port egress filter).",
        "DNS so'rovlari uzunligi va chastotasi bo'yicha monitoringni kuchaytiring.",
    ],
    "LATERAL": [
        "Manba xost hisob ma'lumotlarini (parollar, tokenlar) bekor qiling va qayta o'rnating.",
        "SMB/RDP/WinRM portlariga ishchi stansiyalar orasida kirishni cheklang.",
        "Imtiyozli hisoblar uchun ko'p faktorli autentifikatsiya (MFA) joriy qiling.",
    ],
    "EXFIL": [
        "Qabul qiluvchi tashqi manzilni darhol bloklang.",
        "Qaysi ma'lumotlar sizdirilganini aniqlash uchun DLP va fayl server jurnallarini tekshiring.",
        "Hodisa haqida rahbariyat va vakolatli organga (O'zbekiston Kiberxavfsizlik markazi) xabar bering.",
    ],
}

_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
# RFC 1035 domen nomi: faqat harf, raqam, '-' va '.'. Trafikdan olingan nomlar hujumchi nazoratida
# bo'lishi mumkin, shuning uchun konfiguratsiya qoidalariga faqat qat'iy tekshiruvdan o'tganlari kiritiladi.
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")


def valid_ip(v):
    import ipaddress
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def valid_domain(v):
    return bool(_DOMAIN.match(str(v).lower()))


def recommendations(categories):
    out = []
    for c in categories:
        out += [(c, r) for r in PLAYBOOK.get(c, [])]
    return out


def block_rules(alerts):
    """Tashqi tahdid manzillari va domenlar uchun firewall qoidalari."""
    from .features import is_internal
    ips, domains, hosts = set(), set(), set()
    for a in alerts:
        dst = str(a["dst_ip"])
        if a["category"] in ("C2_BEACON", "EXFIL") and valid_ip(dst) and not is_internal(dst):
            ips.add(dst)
        elif a["category"] in ("DNS_TUNNEL", "C2_BEACON") and valid_domain(dst):
            domains.add(dst.lower())
        if a["severity"] in ("high", "critical") and valid_ip(str(a["src_ip"])):
            hosts.add(a["src_ip"])
    ips, domains, hosts = sorted(ips), sorted(domains), sorted(hosts)
    return {
        "ips": ips, "domains": domains, "isolate": hosts,
        "iptables": "\n".join(f"{'ip6tables' if ':' in ip else 'iptables'} -A FORWARD -d {ip} -j DROP "
                              f"-m comment --comment \"APT-Sentinel\"" for ip in ips),
        "windows": "\n".join(f"New-NetFirewallRule -DisplayName \"APT-Sentinel block {ip}\" -Direction Outbound "
                             f"-RemoteAddress {ip} -Action Block" for ip in ips),
        "pfsense": "APT_SENTINEL_BLOCK alias:\n" + "\n".join(ips),
        "dns_sinkhole": "\n".join(f"local-zone: \"{d}\" always_nxdomain" for d in domains),
    }

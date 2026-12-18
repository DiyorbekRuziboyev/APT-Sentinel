# APT-Sentinel

**Tarmoq trafigini chuqur tahlil qilish orqali APT hujumlarini aniqlash va oldini olish tizimi**

Bitiruv malakaviy ishi amaliy qismi · Keldibekov Samandar Dilmurod o'g'li · TATU, "Kiberxavfsizlik va kriminalistika" kafedrasi, 2026

APT-Sentinel tarmoq trafigi yozuvlarini (PCAP, Zeek conn.log, CICFlowMeter CSV) tahlil qiladi. Tizim ko'p bosqichli APT kampaniyalarini **DPI qoidalari**, **sun'iy intellekt** va **korrelyatsiya (SIEM mantiqi)** yordamida aniqlaydi. Natijada Cyber Kill Chain va MITRE ATT&CK bo'yicha hujum xronologiyasini hamda bloklash qoidalarini taqdim etadi.

## Imkoniyatlar

| Modul | Tavsif |
|---|---|
| Trafikni qabul qilish | PCAP/PCAPNG (Wireshark, tcpdump), Zeek conn.log (TSV/JSON), CSV (APT-Sentinel, CICFlowMeter / CIC-IDS2017) |
| Chuqur paket tahlili (DPI) | Ikki tomonlama oqimlarni yig'ish, DNS so'rovlari, TLS SNI, **JA3** barmoq izi, HTTP Host, payload entropiyasi |
| Aniqlash qoidalari | R-001 port skanerlash · R-002 C2 beaconing (RITA uslubidagi kompozit bal) · R-003 DNS tunnellash · R-004 gorizontal harakat · R-005 ma'lumot sizdirish · R-006/007/009 IoC (IP, domen, JA3) · R-008 uzoq ulanishlar |
| Sun'iy intellekt | Random Forest (6 toifa) + Isolation Forest (noma'lum anomaliyalar); o'z datasetingizda qayta o'qitish |
| Korrelyatsiya | Xost bo'yicha Kill Chain zanjiri, xavf bali 0–100, APT kampaniyasini aniqlash |
| Javob choralari | Tavsiyalar, iptables / ip6tables / Windows Firewall / pfSense / DNS sinkhole qoidalari |
| Tahdid razvedkasi | IoC va allowlist; abuse.ch, URLhaus va MISP ro'yxatlarini ommaviy import qilish |
| Hisobot va integratsiya | PDF hisobot, CSV va JSON Lines eksporti (Splunk, ELK, Wazuh uchun), REST API |
| Xavfsizlik | Rollar (admin/tahlilchi), CSRF, nonce asosidagi CSP, brute-force himoyasi, sessiya muddati, audit jurnali |

## O'rnatish va ishga tushirish

Talablar: Python 3.10+ (Windows, Linux, macOS).

```bash
pip install -r requirements.txt
python run.py                      # http://127.0.0.1:5000
```

Windows'da `start.bat` faylini ikki marta bosish kifoya: kutubxonalar o'rnatiladi, server ishga tushadi va brauzer ochiladi.

Birinchi ishga tushirishda namunaviy datasetlar yaratiladi va ML model avtomatik o'qitiladi. Bu taxminan 10 soniya davom etadi.

| Rol | Login | Parol (birinchi kirishdan so'ng albatta o'zgartiring) |
|---|---|---|
| Administrator | `admin` | `Admin@2026` |
| SOC tahlilchisi | `analyst` | `Analyst@2026` |

Lokal tarmoqdan kirish uchun: `python run.py --host 0.0.0.0 --port 8080`. Internetga chiqarishda tizimni HTTPS teskari proksi (nginx, Caddy) ortida joylashtiring.

## Trafikni yozib olish

```bash
# Linux: SPAN/mirror porti yoki tarmoq shlyuzida
sudo tcpdump -i eth0 -w capture.pcap
# Windows (Wireshark bilan birga keladi)
dumpcap -i 1 -a duration:3600 -w capture.pcapng
```

Yozib olingan faylni **Trafik tahlili** sahifasida yuklang.

Real trafik bo'lmasa, laboratoriya uchun xavfsiz sun'iy PCAP yozuvlarini yaratish mumkin (paketlar tarmoqqa yuborilmaydi, faqat faylga yoziladi):

```bash
python scripts/make_demo_pcap.py           # APT ssenariysi: razvedka -> C2 -> DNS tunnel -> gorizontal harakat -> sizdirish (~90 MB)
python scripts/make_demo_pcap.py --clean   # faqat normal trafik: "Tarmog'ingizga moslashtirish" rejimi uchun
```

Model sintetik CSV'da o'qitilgan, shuning uchun real tarmoqda avval **Sun'iy intellekt → Tarmog'ingizga moslashtirish** rejimida hujumsiz kun yozuvini yuklash tavsiya etiladi: sinovda bu anomal deb belgilangan oqimlarni 82,7 % dan 5,5 % gacha kamaytirdi. Zeek o'rnatilgan SOC'larda `conn.log` faylini to'g'ridan-to'g'ri yuklash mumkin.

## Loyiha tuzilmasi

```
app/
  core/
    pcap.py         PCAP -> oqimlar, DPI (DNS, TLS SNI, JA3, HTTP, entropiya)
    zeek.py         Zeek conn.log importi
    analyzer.py     tahlil konveyeri, formatlarni normallashtirish
    rules.py        aniqlash qoidalari R-001…R-009, allowlist
    ml.py           Random Forest + Isolation Forest
    correlation.py  Kill Chain korrelyatsiyasi, xavf bali
    response.py     javob choralari va firewall qoidalari
    dataset.py      namunaviy (sintetik) datasetlar generatori
  views.py          veb-marshrutlar, autentifikatsiya, xavfsizlik
  report.py         PDF hisobot
  templates/, static/
scripts/prepare.py      datasetlar va modelni tayyorlash
scripts/screenshots.py  sahifalar skrinshotlari
scripts/make_demo_pcap.py  paketlar darajasidagi namunaviy APT ssenariysi (PCAP) generatori
tests/                  53 ta avtomatik test (pytest)
docs/                   pentest hisoboti, skrinshotlar
```

## Testlar

```bash
python -m pytest
```

## Cheklovlar

- Namunaviy datasetlar sintetik. Ular CIC-IDS2017 xususiyatlariga o'xshash statistik profillardan generatsiya qilingan. Real tarmoqda ishlatishdan oldin modelni o'sha tashkilot trafigida (yoki CIC-IDS2017 / CSE-CIC-IDS2018 da) qayta o'qitish va qoidalar chegaralarini moslashtirish tavsiya etiladi.
- Shifrlangan trafikning mazmuni tekshirilmaydi. Tahlil metama'lumotlar (SNI, JA3, hajm, vaqt) asosida olib boriladi.
- Tizim yozib olingan trafikni tahlil qiladi (offline / near-real-time). Uzluksiz monitoring uchun Zeek yoki tcpdump bilan davriy rotatsiya qilingan fayllarni yuklash tavsiya etiladi.

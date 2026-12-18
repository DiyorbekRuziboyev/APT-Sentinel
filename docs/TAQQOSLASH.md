# APT-Sentinel va mavjud yechimlarning qiyosiy tahlili

| Mezon | Zeek | Suricata | RITA (Active Countermeasures) | Security Onion | Darktrace (tijorat) | **APT-Sentinel** |
|---|---|---|---|---|---|---|
| Turi | Tarmoq monitoring | IDS/IPS | Beacon/C2 tahlili | SOC platformasi | NDR + AI | NDR + SIEM korrelyatsiya |
| PCAP / DPI | ✅ | ✅ | ➖ (Zeek orqali) | ✅ | ✅ | ✅ |
| TLS SNI, JA3 | ✅ | ✅ | ➖ | ✅ | ✅ | ✅ |
| Signaturaviy aniqlash | skriptlar | ✅ (ET qoidalari) | ➖ | ✅ | ➖ | IoC (IP, domen, JA3) |
| Beaconing tahlili | ➖ | ➖ | ✅ | ✅ (RITA) | ✅ | ✅ (RITA uslubidagi bal) |
| DNS tunnellash | skript | qisman | ✅ | ✅ | ✅ | ✅ |
| Mashinali o'qitish | ➖ | ➖ | ➖ | ➖ | ✅ | ✅ (RF + Isolation Forest) |
| Kill Chain / MITRE ATT&CK korrelyatsiyasi | ➖ | qisman | ➖ | qisman | ✅ | ✅ |
| Avtomatik bloklash qoidalari | ➖ | IPS rejimi | ➖ | ➖ | ✅ | ✅ (firewall, sinkhole) |
| O'zbek tilidagi interfeys | ➖ | ➖ | ➖ | ➖ | ➖ | ✅ |
| Resurs talabi | O'rta | Yuqori | O'rta | Juda yuqori (16+ GB RAM) | Apparat jihoz | Past (oddiy kompyuter) |
| Narxi | Bepul | Bepul | Bepul / tijorat | Bepul | ~$100 000+/yil | Bepul |

**Xulosa.** Zeek va Suricata trafikni yuqori tezlikda real vaqtda qayta ishlashda ustun. Biroq ular APT kampaniyasini yaxlit zanjir sifatida ko'rsatmaydi va tahlilchidan chuqur tajriba talab qiladi. APT-Sentinel deterministik qoidalar, RITA uslubidagi beaconing tahlili, mashinali o'qitish va Kill Chain korrelyatsiyasini bitta yengil tizimda birlashtiradi. Bu uni kichik va o'rta tashkilotlar, ta'lim muassasalari hamda SOC tahlilchilari uchun arzon va tushunarli yechimga aylantiradi. Tizim mavjud Zeek infratuzilmasi bilan ham ishlay oladi (conn.log importi).

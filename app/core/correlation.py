"""Korrelyatsiya dvigateli (SIEM mantiqi).

Alohida ogohlantirishlarni bitta xost atrofida birlashtirib, APT hayot
sikli (Kill Chain) bo'yicha zanjir quradi va xostning xavf darajasini
hisoblaydi. Bir nechta bosqich ketma-ket kuzatilsa - bu APT kampaniyasi
ehtimolini keskin oshiradi.
"""
from collections import defaultdict

SEV_WEIGHT = {"low": 10, "medium": 25, "high": 45, "critical": 70}


def correlate(alerts):
    hosts = defaultdict(list)
    for a in alerts:
        hosts[a["src_ip"]].append(a)

    incidents = []
    for host, items in hosts.items():
        items = sorted(items, key=lambda a: a["first_seen"])
        stages = sorted({a["stage"] for a in items})
        cats = sorted({a["category"] for a in items})
        # Asosiy ball: eng og'ir ogohlantirish + har bir qo'shimcha bosqich uchun bonus
        base = max(SEV_WEIGHT[a["severity"]] * a["score"] for a in items)
        stage_bonus = 12 * (len(stages) - 1)
        both_sources = {a["source"] for a in items} >= {"rule", "ml"}
        confirm_bonus = 8 if both_sources else 0
        risk = min(100, round(base + stage_bonus + confirm_bonus))
        ordered = len(stages) >= 3 and _is_progressive(items)
        if ordered:
            risk = min(100, risk + 10)
        level = "critical" if risk >= 80 else "high" if risk >= 60 else "medium" if risk >= 35 else "low"
        incidents.append({
            "host": host, "risk": risk, "level": level, "stages": stages, "categories": cats,
            "alert_count": len(items), "first_seen": items[0]["first_seen"], "last_seen": max(a["last_seen"] for a in items),
            "is_apt": len(stages) >= 3, "progressive": ordered, "confirmed_by_ml": both_sources,
            "timeline": [{"time": a["first_seen"], "stage": a["stage"], "stage_name": a["stage_name"],
                          "category": a["category"], "rule": a["rule"], "dst": a["dst_ip"]} for a in items],
        })
    return sorted(incidents, key=lambda i: -i["risk"])


def _is_progressive(items):
    """Bosqichlar vaqt bo'yicha o'sib borayotganini tekshirish (razvedka -> C2 -> ... -> sizdirish)."""
    first = {}
    for a in items:
        first.setdefault(a["stage"], a["first_seen"])
    seq = [first[s] for s in sorted(first)]
    return all(seq[i] <= seq[i + 1] for i in range(len(seq) - 1))

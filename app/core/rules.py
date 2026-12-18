"""Evristik va signaturaviy aniqlash qoidalari (Rule Engine).

Har bir qoida oqimlar jadvalini (DataFrame) tahlil qilib, ogohlantirishlar
(alerts) ro'yxatini qaytaradi. Qoidalar APT hujumining tarmoqdagi
xulq-atvor belgilariga asoslangan.
"""
import math
from collections import Counter

import numpy as np
import pandas as pd

from .features import KILL_CHAIN, SEVERITY, is_internal

DEFAULT_THRESHOLDS = {
    "scan_unique_ports": 50,        # bitta xostdan qisqa vaqtda turli portlar soni
    "scan_window_sec": 60,
    "beacon_min_connections": 15,   # davriylikni baholash uchun minimal ulanishlar
    "beacon_min_score": 0.8,        # beaconing kompozit bali (RITA uslubida), 0..1
    "long_conn_sec": 3600,          # uzoq davom etuvchi tashqi ulanish chegarasi, soniya
    "dns_label_len": 35,            # DNS so'rovining eng uzun qismi uzunligi
    "dns_entropy": 3.5,             # DNS nomi entropiyasi
    "dns_min_queries": 30,          # bitta domen ostida so'rovlar soni
    "lateral_unique_hosts": 8,      # admin portlariga ulangan ichki xostlar soni
    "exfil_bytes": 50 * 1024 * 1024,  # tashqariga chiqqan umumiy hajm (bayt)
    "exfil_ratio": 5.0,             # chiquvchi / kiruvchi nisbati
    "ml_min_conf": 0.8,             # ML ogohlantirishi uchun minimal ishonch darajasi
}

# Sozlamalar sahifasida qabul qilinadigan oraliqlar (noto'g'ri qiymatlar aniqlashni o'chirib qo'ymasligi uchun)
THRESHOLD_LIMITS = {
    "scan_unique_ports": (5, 65535), "scan_window_sec": (1, 86400), "beacon_min_connections": (4, 100000),
    "beacon_min_score": (0.5, 0.99), "long_conn_sec": (300, 7 * 86400), "dns_label_len": (10, 63), "dns_entropy": (1.0, 6.0), "dns_min_queries": (3, 1000000),
    "lateral_unique_hosts": (2, 65535), "exfil_bytes": (1024, 10 ** 13), "exfil_ratio": (1.0, 10000.0),
    "ml_min_conf": (0.5, 1.0),
}

ADMIN_PORTS = {22, 135, 139, 445, 3389, 5985, 5986}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def _alert(rule, category, src, dst, ts_first, ts_last, score, evidence, flows):
    kc = KILL_CHAIN[category]
    return {
        "rule": rule, "category": category, "severity": SEVERITY[category],
        "src_ip": src, "dst_ip": dst, "first_seen": str(ts_first), "last_seen": str(ts_last),
        "score": round(float(score), 3), "stage": kc["stage"], "stage_name": kc["name"],
        "tactic": kc["tactic"], "technique": kc["technique"],
        "evidence": evidence, "flow_count": int(flows), "source": "rule",
    }


def detect_recon(df, th):
    alerts = []
    tcp = df[df["protocol"] == "TCP"].copy()
    if tcp.empty:
        return alerts
    tcp["ts"] = pd.to_datetime(tcp["timestamp"])
    for src, g in tcp.groupby("src_ip"):
        g = g.sort_values("ts").set_index("ts")
        short = g[(g["fwd_packets"] <= 2) & (g["duration"] < 1)]
        if short.empty:
            continue
        win = short["dst_port"].rolling(f"{th['scan_window_sec']}s").apply(lambda x: len(set(x)), raw=True)
        peak = win.max()
        if peak >= th["scan_unique_ports"]:
            score = min(1.0, peak / (th["scan_unique_ports"] * 2))
            alerts.append(_alert("R-001 Port skanerlash", "RECON", src, ", ".join(short["dst_ip"].unique()[:3]),
                                 short.index.min(), short.index.max(), 0.5 + score / 2,
                                 f"{int(peak)} ta noyob portga {th['scan_window_sec']} soniyada ulanish; "
                                 f"{int(short['rst_count'].sum())} ta RST javob", len(short)))
    return alerts


def detect_beaconing(df, th):
    alerts = []
    # Beacon - bu kichik hajmli "nazorat" ulanishlari; katta uzatishlar (yuklab olish, sizdirish)
    # davriylik tahliliga aralashmasligi uchun chiqarib tashlanadi.
    ext = df[df["src_ip"].map(is_internal) & ~df["dst_ip"].map(is_internal)
             & (df["fwd_packets"] + df["bwd_packets"] <= 60) & (df["duration"] <= 30)].copy()
    if ext.empty:
        return alerts
    ext["ts"] = pd.to_datetime(ext["timestamp"])
    # Ko'plab xodimlar murojaat qiladigan mashhur xizmatlar (CDN, bulut) - C2 ehtimoli past.
    clients = df.loc[df["src_ip"].map(is_internal), "src_ip"].nunique()
    popular = set()
    if clients >= 10:
        pop = ext.groupby("dst_ip")["src_ip"].nunique()
        popular = set(pop[pop >= clients * 0.3].index)
    for (src, dst), g in ext.groupby(["src_ip", "dst_ip"]):
        if dst in popular or len(g) < th["beacon_min_connections"]:
            continue
        ts = g["ts"].sort_values()
        deltas = ts.diff().dt.total_seconds().dropna()
        deltas = deltas[deltas > 1].to_numpy()
        if len(deltas) < th["beacon_min_connections"] - 1:
            continue
        sc = beacon_score(deltas, g["fwd_bytes"].to_numpy(dtype=float), (ts.iloc[-1] - ts.iloc[0]).total_seconds())
        if sc["score"] >= th["beacon_min_score"]:
            sni = g["tls_sni"].replace("", np.nan).dropna()
            alerts.append(_alert("R-002 C2 beaconing", "C2_BEACON", src, dst, ts.iloc[0], ts.iloc[-1], sc["score"],
                                 f"{len(g)} ta ulanish, mediana interval {sc['median']:.1f}s; beacon bali {sc['score']:.2f} "
                                 f"(vaqt: skew {sc['ts_skew']:.2f}, MAD {sc['ts_mad']:.2f}; hajm: skew {sc['ds_skew']:.2f}, "
                                 f"MAD {sc['ds_mad']:.2f}; qamrov {sc['coverage']:.2f})"
                                 + (f"; SNI: {sni.iloc[0]}" if len(sni) else ""), len(g)))
    return alerts


def _bowley(x):
    """Bowley (kvartil) assimetriya koeffitsiyenti: chetga chiqqan qiymatlarga chidamli.

    Kvartillararo oraliq medianaga nisbatan juda tor (<5%) bo'lsa, taqsimot amalda
    bir nuqtada to'plangan - bunda assimetriya ma'nosiz va 0 deb olinadi.
    """
    q1, q2, q3 = np.percentile(x, [25, 50, 75])
    if q3 == q1 or (q2 and (q3 - q1) / abs(q2) < 0.05):
        return 0.0
    return float((q3 + q1 - 2 * q2) / (q3 - q1))


def beacon_score(deltas, sizes, span):
    """RITA (Active Countermeasures) yondashuviga asoslangan beaconing bali, 0..1.

    Vaqt intervallari va so'rov hajmlari uchun alohida-alohida:
      * skew  - taqsimot simmetrikligi (beacon intervallari mediana atrofida simmetrik);
      * MAD   - mediana absolyut og'ishi / mediana (jitter darajasi, 0 ga yaqin = qat'iy davriy);
    hamda kuzatuv oynasining ulanishlar bilan qamrab olinganligi (coverage).
    O'rtacha/standart chetlanishdan farqli ravishda, o'tkazib yuborilgan beaconlar va
    tasodifiy jitter natijani buzmaydi.
    """
    med = float(np.median(deltas))
    ts_skew = 1 - min(abs(_bowley(deltas)), 1)
    ts_mad = float(np.median(np.abs(deltas - med)) / med) if med else 1.0
    ts_mad_s = max(0.0, 1 - ts_mad / 0.3)
    smed = float(np.median(sizes))
    ds_skew = 1 - min(abs(_bowley(sizes)), 1)
    ds_mad = float(np.median(np.abs(sizes - smed)) / smed) if smed else 1.0
    ds_mad_s = max(0.0, 1 - ds_mad / 0.3)
    coverage = min(1.0, (len(deltas) + 1) / max(span / med, 1)) if med else 0.0
    ts_score = (ts_skew + ts_mad_s + coverage) / 3
    ds_score = (ds_skew + ds_mad_s) / 2
    return {"score": round(0.65 * ts_score + 0.35 * ds_score, 3), "median": med, "ts_skew": ts_skew,
            "ts_mad": ts_mad, "ds_skew": ds_skew, "ds_mad": ds_mad, "coverage": coverage}


def detect_long_connections(df, th):
    """R-008: tashqi manzil bilan uzoq davom etuvchi (doimiy) ulanishlar - interaktiv C2 / reverse shell belgisi."""
    alerts = []
    out = df[df["src_ip"].map(is_internal) & ~df["dst_ip"].map(is_internal) & (df["protocol"] == "TCP")]
    if out.empty:
        return alerts
    clients = out["src_ip"].nunique()
    pop = out.groupby("dst_ip")["src_ip"].nunique()
    popular = set(pop[pop >= max(3, clients * 0.3)].index) if clients >= 10 else set()
    for (src, dst, port), g in out.groupby(["src_ip", "dst_ip", "dst_port"]):
        total = g["duration"].sum()
        if dst in popular or total < th["long_conn_sec"]:
            continue
        a = _alert("R-008 Uzoq ulanish", "C2_BEACON", src, dst, g["timestamp"].min(), g["timestamp"].max(),
                   min(1.0, 0.6 + 0.4 * total / (th["long_conn_sec"] * 8)),
                   f"{port}-port orqali jami {total / 3600:.1f} soat davom etgan ulanish ({len(g)} oqim); "
                   f"uzatilgan {(g['fwd_bytes'].sum() + g['bwd_bytes'].sum()) / 1048576:.1f} MB", len(g))
        a["technique"] = "T1571 Non-Standard Port / T1071" if port not in (80, 443) else "T1071 Application Layer Protocol"
        alerts.append(a)
    return alerts


def _base_domain(q):
    parts = q.strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else q


def detect_dns_tunnel(df, th):
    alerts = []
    dns = df[(df["dst_port"] == 53) & (df["dns_query"].astype(str) != "")].copy()
    if dns.empty:
        return alerts
    dns["first_label"] = dns["dns_query"].astype(str).str.split(".").str[0]
    dns["label_len"] = dns["first_label"].str.len()
    dns["label_entropy"] = dns["first_label"].map(shannon_entropy)
    dns["base"] = dns["dns_query"].astype(str).map(_base_domain)
    sus = dns[(dns["label_len"] >= th["dns_label_len"]) & (dns["label_entropy"] >= th["dns_entropy"])]
    for (src, base), g in sus.groupby(["src_ip", "base"]):
        if len(g) < th["dns_min_queries"]:
            continue
        uniq = g["dns_query"].nunique() / len(g)
        score = min(1.0, 0.6 + 0.2 * uniq + 0.2 * min(len(g) / 300, 1))
        alerts.append(_alert("R-003 DNS tunnellash", "DNS_TUNNEL", src, base, g["timestamp"].min(),
                             g["timestamp"].max(), score,
                             f"{len(g)} ta shubhali so'rov '{base}' domeniga; o'rtacha nom uzunligi "
                             f"{g['label_len'].mean():.0f}, entropiya {g['label_entropy'].mean():.2f}; "
                             f"noyoblik {uniq:.0%}", len(g)))
    return alerts


def _shared_servers(lat):
    """Ko'plab ichki xostlar murojaat qiladigan manzil+port juftliklari (fayl server, domen kontroller).

    Ular orasidagi ulanish normal korporativ faoliyat hisoblanadi va gorizontal harakat tahlilidan chiqariladi.
    """
    clients = lat["src_ip"].nunique()
    if clients < 5:
        return set()
    pop = lat.groupby(["dst_ip", "dst_port"])["src_ip"].nunique()
    return set(pop[pop >= max(3, clients * 0.2)].index)


def detect_lateral(df, th):
    alerts = []
    # Faqat o'rnatilgan sessiyalar (javobsiz skanerlash zondlari R-001 qoidasiga tegishli)
    lat = df[df["src_ip"].map(is_internal) & df["dst_ip"].map(is_internal) & df["dst_port"].isin(ADMIN_PORTS)
             & (df["fwd_packets"] >= 3) & (df["bwd_packets"] >= 1)]
    if lat.empty:
        return alerts
    servers = _shared_servers(lat)
    if servers:
        keys = pd.MultiIndex.from_arrays([lat["dst_ip"], lat["dst_port"]])
        lat = lat[~keys.isin(list(servers))]
    for src, g in lat.groupby("src_ip"):
        peers = g["dst_ip"].nunique()
        if peers >= th["lateral_unique_hosts"]:
            score = min(1.0, 0.5 + peers / (th["lateral_unique_hosts"] * 4))
            ports = ", ".join(str(p) for p in sorted(g["dst_port"].unique()))
            alerts.append(_alert("R-004 Gorizontal harakat", "LATERAL", src, f"{peers} ta ichki xost",
                                 g["timestamp"].min(), g["timestamp"].max(), score,
                                 f"{peers} ta ichki xostga boshqaruv portlari ({ports}) orqali ulanish", len(g)))
    return alerts


def detect_exfil(df, th):
    alerts = []
    out = df[df["src_ip"].map(is_internal) & ~df["dst_ip"].map(is_internal)]
    for (src, dst), g in out.groupby(["src_ip", "dst_ip"]):
        up, down = g["fwd_bytes"].sum(), g["bwd_bytes"].sum()
        ratio = up / max(down, 1)
        if up >= th["exfil_bytes"] and ratio >= th["exfil_ratio"]:
            score = min(1.0, 0.7 + 0.3 * min(up / (th["exfil_bytes"] * 10), 1))
            big = g[g["fwd_bytes"] >= 1024 * 1024]  # sizdirish vaqtini katta uzatishlar bo'yicha belgilash
            big = big if len(big) else g
            alerts.append(_alert("R-005 Ma'lumot sizdirish", "EXFIL", src, dst, big["timestamp"].min(),
                                 big["timestamp"].max(), score,
                                 f"Tashqariga {up / 1024 / 1024:.1f} MB yuborilgan, qabul {down / 1024 / 1024:.1f} MB "
                                 f"(nisbat {ratio:.1f}:1); entropiya {g['payload_entropy'].mean():.2f}", len(g)))
    return alerts


def _domain_match(names, domain):
    """Domenning o'zi yoki subdomeni (evilexample.com example.com ga mos emas)."""
    return (names == domain) | names.str.endswith("." + domain)


def apply_allowlist(df, iocs):
    """Ishonchli (allowlist) manzil va domenlarga tegishli oqimlarni tahlildan chiqarish."""
    allow_ip = {i["value"] for i in iocs or [] if i["type"] == "allow_ip"}
    allow_dom = tuple(i["value"].lower() for i in iocs or [] if i["type"] == "allow_domain")
    mask = df["dst_ip"].isin(allow_ip) | df["src_ip"].isin(allow_ip)
    if allow_dom:
        for col in ("dns_query", "tls_sni", "http_host"):
            v = df[col].astype(str).str.lower()
            for d in allow_dom:
                mask |= _domain_match(v, d)
    return df[~mask], int(mask.sum())


def detect_ioc(df, iocs):
    """Tahdid razvedkasi (Threat Intelligence) indikatorlari bilan solishtirish."""
    alerts = []
    if not iocs:
        return alerts
    ips = {i["value"]: i for i in iocs if i["type"] == "ip"}
    doms = {i["value"].lower(): i for i in iocs if i["type"] == "domain"}
    ja3 = {i["value"].lower(): i for i in iocs if i["type"] == "ja3"}
    if ja3 and "ja3" in df.columns:
        hit = df[df["ja3"].astype(str).str.lower().isin(ja3)]
        for (src, h), g in hit.groupby(["src_ip", "ja3"]):
            a = _alert("R-009 IoC: JA3", "C2_BEACON", src, ", ".join(g["dst_ip"].unique()[:3]), g["timestamp"].min(),
                       g["timestamp"].max(), 0.95, f"TLS klient barmoq izi (JA3 {h}) zararli dastur bilan mos: "
                       f"{ja3[h.lower()].get('description', '')}", len(g))
            a["severity"] = "critical"
            alerts.append(a)
    hit_ip = df[df["dst_ip"].isin(ips)]
    for (src, dst), g in hit_ip.groupby(["src_ip", "dst_ip"]):
        a = _alert("R-006 IoC: IP manzil", "C2_BEACON", src, dst, g["timestamp"].min(), g["timestamp"].max(),
                   0.95, f"Manzil tahdid razvedkasi ro'yxatida: {ips[dst].get('description', '')}", len(g))
        a["severity"] = "critical"
        alerts.append(a)
    if doms:
        names = df[["dns_query", "tls_sni", "http_host"]].astype(str).apply(lambda c: c.str.lower())
        mask = pd.Series(False, index=df.index)
        matched = pd.Series("", index=df.index)
        for d in doms:
            for col in names:
                m = _domain_match(names[col], d)
                matched[m & ~mask] = d
                mask |= m
        for (src, dom), g in df[mask].assign(_m=matched[mask]).groupby(["src_ip", "_m"]):
            a = _alert("R-007 IoC: domen", "C2_BEACON", src, dom, g["timestamp"].min(), g["timestamp"].max(),
                       0.95, f"Domen tahdid razvedkasi ro'yxatida: {doms[dom].get('description', '')}", len(g))
            a["severity"] = "critical"
            alerts.append(a)
    return alerts


def run_all(df, iocs=None, thresholds=None):
    th = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    alerts = []
    for fn in (detect_recon, detect_beaconing, detect_long_connections, detect_dns_tunnel, detect_lateral, detect_exfil):
        alerts += fn(df, th)
    alerts += detect_ioc(df, iocs or [])
    return alerts

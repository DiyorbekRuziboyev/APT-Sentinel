"""Namunaviy (sintetik) oqim statistikasi datasetini yaratish.

Real laboratoriya trafigi bo'lmagan holatda modelni o'qitish va tizimni
namoyish qilish uchun CIC-IDS2017 xususiyatlariga o'xshash statistik
yozuvlar generatsiya qilinadi. Bu faqat sonli jadval (CSV) - hech qanday
tarmoq paketi yuborilmaydi.
"""
import numpy as np
import pandas as pd

from .features import NUMERIC_FEATURES

INTERNAL_HOSTS = [f"10.10.1.{i}" for i in range(10, 60)]
SERVERS = ["10.10.0.5", "10.10.0.6", "10.10.0.10", "10.10.0.20"]
PUBLIC = ["142.250.74.46", "13.107.42.14", "151.101.1.69", "104.16.132.229",
          "52.97.146.162", "185.199.108.153", "31.13.72.36", "213.230.65.10"]
SUSPICIOUS = ["203.0.113.66", "198.51.100.23", "192.0.2.150"]  # hujjatlashtirish (TEST-NET) manzillari
BENIGN_DOMAINS = ["google.com", "microsoft.com", "github.com", "office365.com",
                  "gov.uz", "tuit.uz", "kun.uz", "youtube.com"]
SUSPECT_DOMAIN = "cdn-update-sync.example"


def _row(rng, ts, src, dst, sport, dport, proto, **f):
    base = dict(timestamp=ts, src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport,
                protocol=proto, dns_query="", tls_sni="", http_host="")
    base.update(f)
    for k in NUMERIC_FEATURES:
        base.setdefault(k, 0.0)
    return base


def _benign(rng, ts):
    src = rng.choice(INTERNAL_HOSTS)
    kind = rng.choice(["web", "dns", "smb", "mail"], p=[0.6, 0.25, 0.1, 0.05])
    if kind == "web":
        dst, port = rng.choice(PUBLIC), int(rng.choice([443, 443, 443, 80]))
        fp, bp = int(rng.integers(6, 60)), int(rng.integers(8, 120))
        fb, bb = fp * rng.integers(80, 600), bp * rng.integers(400, 1400)
        r = _row(rng, ts, src, dst, int(rng.integers(49152, 65535)), port, "TCP",
                 tls_sni=rng.choice(BENIGN_DOMAINS) if port == 443 else "",
                 http_host=rng.choice(BENIGN_DOMAINS) if port == 80 else "",
                 duration=rng.gamma(2, 3), payload_entropy=rng.uniform(7.2, 7.95) if port == 443 else rng.uniform(4.0, 6.0),
                 iat_mean=rng.gamma(2, 40), iat_std=rng.gamma(2, 60), syn_count=1, rst_count=int(rng.random() < 0.05))
    elif kind == "dns":
        q = rng.choice(BENIGN_DOMAINS)
        fp, bp = 1, 1
        fb, bb = 40 + len(q) + rng.integers(0, 10), 80 + rng.integers(0, 120)
        r = _row(rng, ts, src, SERVERS[0], int(rng.integers(49152, 65535)), 53, "UDP",
                 dns_query=f"{rng.choice(['www', 'api', 'mail', 'static'])}.{q}",
                 duration=rng.uniform(0.001, 0.05), payload_entropy=rng.uniform(2.5, 3.6),
                 iat_mean=0, iat_std=0)
    elif kind == "smb":
        dst = SERVERS[2]
        fp, bp = int(rng.integers(10, 80)), int(rng.integers(10, 80))
        fb, bb = fp * rng.integers(100, 900), bp * rng.integers(100, 1400)
        r = _row(rng, ts, src, dst, int(rng.integers(49152, 65535)), 445, "TCP",
                 duration=rng.gamma(2, 5), payload_entropy=rng.uniform(3.5, 6.5),
                 iat_mean=rng.gamma(2, 30), iat_std=rng.gamma(2, 40), syn_count=1)
    else:
        fp, bp = int(rng.integers(8, 30)), int(rng.integers(8, 30))
        fb, bb = fp * rng.integers(100, 800), bp * rng.integers(100, 500)
        r = _row(rng, ts, src, SERVERS[3], int(rng.integers(49152, 65535)), 587, "TCP",
                 duration=rng.gamma(2, 2), payload_entropy=rng.uniform(7.0, 7.9),
                 iat_mean=rng.gamma(2, 50), iat_std=rng.gamma(2, 50), syn_count=1)
    r.update(fwd_packets=fp, bwd_packets=bp, fwd_bytes=float(fb), bwd_bytes=float(bb))
    return r, "BENIGN"


def _finish(r, rng):
    tot_p = max(r["fwd_packets"] + r["bwd_packets"], 1)
    r["pkt_len_mean"] = (r["fwd_bytes"] + r["bwd_bytes"]) / tot_p
    r["pkt_len_std"] = r["pkt_len_mean"] * rng.uniform(0.2, 0.9)
    return r


def generate(n_benign=6000, seed=42, start="2026-03-10 09:00:00", scenario=True):
    """Belgilangan (labeled) namunaviy dataset.

    scenario=True bo'lsa, bitta xostga (10.10.1.23) bog'langan izchil APT
    hodisalar zanjiri ham qo'shiladi - korrelyatsiya modulini ko'rsatish uchun.
    """
    rng = np.random.default_rng(seed)
    t0 = pd.Timestamp(start)
    rows, labels = [], []
    span = 8 * 3600

    for _ in range(n_benign):
        r, lab = _benign(rng, t0 + pd.Timedelta(seconds=float(rng.uniform(0, span))))
        rows.append(_finish(r, rng)); labels.append(lab)

    def add(r, lab):
        rows.append(_finish(r, rng)); labels.append(lab)

    victims = ["10.10.1.23"] if scenario else []
    others = list(rng.choice(INTERNAL_HOSTS, 4, replace=False))

    # Oqim statistikasi namunalari: har bir toifa o'ziga xos statistik profilga ega
    for host in victims + others[:2]:
        base = t0 + pd.Timedelta(minutes=30 if host in victims else float(rng.uniform(0, 400)))
        # RECON: ko'p portlarga qisqa, javobsiz ulanishlar
        for i, port in enumerate(rng.choice(range(1, 1024), 120, replace=False)):
            add(_row(rng, base + pd.Timedelta(milliseconds=i * 40), host, rng.choice(SERVERS),
                     int(rng.integers(40000, 60000)), int(port), "TCP",
                     fwd_packets=1, bwd_packets=int(rng.random() < 0.3), fwd_bytes=60.0, bwd_bytes=54.0,
                     duration=rng.uniform(0, 0.01), syn_count=1, rst_count=1, payload_entropy=0.0), "RECON")

    for host in victims + others[1:3]:
        c2 = rng.choice(SUSPICIOUS)
        base = t0 + pd.Timedelta(minutes=50)
        period = rng.choice([60, 120, 300])
        for i in range(int(span / period) // 2):
            jitter = rng.normal(0, period * 0.03)
            add(_row(rng, base + pd.Timedelta(seconds=i * period + jitter), host, c2,
                     int(rng.integers(49152, 65535)), 443, "TCP", tls_sni=SUSPECT_DOMAIN,
                     fwd_packets=int(rng.integers(4, 7)), bwd_packets=int(rng.integers(3, 6)),
                     fwd_bytes=float(rng.integers(300, 420)), bwd_bytes=float(rng.integers(200, 320)),
                     duration=rng.uniform(0.2, 0.6), payload_entropy=rng.uniform(7.6, 7.99),
                     iat_mean=rng.uniform(40, 90), iat_std=rng.uniform(2, 8), syn_count=1), "C2_BEACON")

    for host in victims + others[2:3]:
        base = t0 + pd.Timedelta(hours=2)
        for i in range(400):
            label = "".join(rng.choice(list("abcdef0123456789"), int(rng.integers(40, 60))))
            add(_row(rng, base + pd.Timedelta(seconds=i * float(rng.uniform(1, 4))), host, SERVERS[0],
                     int(rng.integers(49152, 65535)), 53, "UDP", dns_query=f"{label}.t.{SUSPECT_DOMAIN}",
                     fwd_packets=1, bwd_packets=1, fwd_bytes=float(110 + rng.integers(0, 40)),
                     bwd_bytes=float(rng.integers(150, 260)), duration=rng.uniform(0.001, 0.05),
                     payload_entropy=rng.uniform(4.6, 5.6)), "DNS_TUNNEL")

    for host in victims + others[3:4]:
        base = t0 + pd.Timedelta(hours=3)
        for i, tgt in enumerate(rng.choice(INTERNAL_HOSTS, 25, replace=False)):
            if tgt == host:
                continue
            add(_row(rng, base + pd.Timedelta(seconds=i * 20), host, tgt,
                     int(rng.integers(49152, 65535)), int(rng.choice([445, 3389, 5985, 135])), "TCP",
                     fwd_packets=int(rng.integers(15, 40)), bwd_packets=int(rng.integers(10, 30)),
                     fwd_bytes=float(rng.integers(4000, 15000)), bwd_bytes=float(rng.integers(2000, 9000)),
                     duration=rng.uniform(1, 6), payload_entropy=rng.uniform(6.5, 7.8),
                     iat_mean=rng.uniform(5, 30), iat_std=rng.uniform(5, 30), syn_count=1), "LATERAL")

    for host in victims + others[:1]:
        base = t0 + pd.Timedelta(hours=5)
        dst = rng.choice(SUSPICIOUS)
        for i in range(30):
            fp = int(rng.integers(3000, 9000))
            add(_row(rng, base + pd.Timedelta(minutes=i * 3), host, dst,
                     int(rng.integers(49152, 65535)), int(rng.choice([443, 8443])), "TCP", tls_sni=SUSPECT_DOMAIN,
                     fwd_packets=fp, bwd_packets=int(fp * rng.uniform(0.2, 0.4)),
                     fwd_bytes=float(fp * rng.integers(1200, 1460)), bwd_bytes=float(fp * 20),
                     duration=rng.uniform(60, 240), payload_entropy=rng.uniform(7.9, 7.999),
                     iat_mean=rng.uniform(1, 5), iat_std=rng.uniform(1, 4), syn_count=1), "EXFIL")

    df = pd.DataFrame(rows)
    df["label"] = labels
    df = df.sort_values("timestamp").reset_index(drop=True)
    df["timestamp"] = df["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S.%f").str[:-3]
    return df

"""Paketlar darajasidagi namunaviy APT ssenariysi (PCAP) generatori.

Laboratoriya sinovlari uchun xavfsiz, sun'iy trafik yaratadi: hech qanday real tarmoqqa
paket yuborilmaydi, faqat faylga yoziladi. Ssenariy bir ish kuni davomida kuzatilgan
korporativ tarmoq segmentini taqlid qiladi:

  * 12 ta xodim kompyuterining odatiy DNS, HTTPS (TLS SNI) va HTTP trafigi;
  * 10.20.0.45 xostining zararlanishi va APT hayot sikli:
      razvedka (SYN skanerlash) -> C2 beaconing (TLS) -> DNS tunnellash ->
      gorizontal harakat (SMB/RDP) -> ma'lumotlarni sizdirish.

Fayl hajmi taxminan 90 MB (sizdirish bosqichining o'zi ~64 MB), shuning uchun u loyiha
papkasida saqlanmaydi - kerak bo'lganda shu skript bilan qayta yaratiladi.

    python scripts/make_demo_pcap.py [chiqish_fayli]            # APT ssenariysi
    python scripts/make_demo_pcap.py --clean [chiqish_fayli]    # faqat normal trafik
"""
import os
import random
import socket
import struct
import sys

import dpkt

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUT = os.path.join(ROOT, "data", "demo_apt_capture.pcap")

VICTIM = "10.20.0.45"
GATEWAY_DNS = "10.20.0.1"
C2 = "185.220.101.47"
C2_SNI = "cdn-telemetry-update.net"
TUNNEL_DOMAIN = "srv-sync-api.com"
EXFIL = "91.243.80.12"
STAFF = [f"10.20.0.{i}" for i in range(10, 22)]
SERVERS = [f"10.20.1.{i}" for i in range(10, 22)]
POPULAR = [("142.250.185.78", "www.google.com"), ("20.190.159.2", "login.microsoftonline.com"),
           ("104.244.42.1", "api.twitter.com"), ("185.199.108.153", "github.com"),
           ("151.101.1.140", "www.reddit.com"), ("95.46.98.10", "my.gov.uz"),
           ("213.230.65.85", "kun.uz"), ("87.237.236.11", "lex.uz")]


class Capture:
    def __init__(self, path):
        self.f = open(path, "wb")
        # pcap global sarlavhasi: magic, v2.4, tz, sigfigs, snaplen, linktype=Ethernet
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self.count = 0

    def write(self, ts, src, dst, l4, proto):
        ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=proto, data=l4, ttl=64)
        eth = bytes(dpkt.ethernet.Ethernet(src=b"\x02" * 6, dst=b"\x04" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip))
        sec = int(ts)
        self.f.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(eth), len(eth)))
        self.f.write(eth)
        self.count += 1

    def close(self):
        self.f.close()


def client_hello(host, ciphers=(0x1301, 0x1302, 0xC02B, 0xC02F)):
    name = host.encode()
    sni = (b"\x00\x00" + (len(name) + 5).to_bytes(2, "big") + (len(name) + 3).to_bytes(2, "big")
           + b"\x00" + len(name).to_bytes(2, "big") + name)
    groups = b"\x00\x0a\x00\x06\x00\x04\x00\x1d\x00\x17"
    exts = sni + groups
    cs = b"".join(c.to_bytes(2, "big") for c in ciphers)
    body = (b"\x03\x03" + os.urandom(32) + b"\x00" + len(cs).to_bytes(2, "big") + cs + b"\x01\x00"
            + len(exts).to_bytes(2, "big") + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def tcp_session(cap, t, src, dst, dport, up=(), down=(), rtt=0.02, sport=None):
    """To'liq TCP sessiya: uch tomonlama qo'l siqish, ma'lumot almashinuvi, FIN bilan yopish."""
    sport = sport or random.randint(49152, 65000)
    A, PA, S = dpkt.tcp.TH_ACK, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, dpkt.tcp.TH_SYN
    cap.write(t, src, dst, dpkt.tcp.TCP(sport=sport, dport=dport, flags=S), 6)
    cap.write(t + rtt, dst, src, dpkt.tcp.TCP(sport=dport, dport=sport, flags=S | A), 6)
    cap.write(t + rtt + 0.001, src, dst, dpkt.tcp.TCP(sport=sport, dport=dport, flags=A), 6)
    t += rtt + 0.002
    for i in range(max(len(up), len(down))):
        if i < len(up):
            cap.write(t, src, dst, dpkt.tcp.TCP(sport=sport, dport=dport, flags=PA, data=up[i]), 6)
            t += 0.003
        if i < len(down):
            cap.write(t + rtt, dst, src, dpkt.tcp.TCP(sport=dport, dport=sport, flags=PA, data=down[i]), 6)
            t += rtt + 0.001
    cap.write(t, src, dst, dpkt.tcp.TCP(sport=sport, dport=dport, flags=dpkt.tcp.TH_FIN | A), 6)
    cap.write(t + rtt, dst, src, dpkt.tcp.TCP(sport=dport, dport=sport, flags=dpkt.tcp.TH_FIN | A), 6)
    return t + rtt


def dns_query(cap, t, src, name, qid=None):
    q = dpkt.dns.DNS(id=qid or random.randint(1, 65535), qd=[dpkt.dns.DNS.Q(name=name)])
    sport = random.randint(49152, 65000)
    cap.write(t, src, GATEWAY_DNS, dpkt.udp.UDP(sport=sport, dport=53, data=bytes(q)), 17)
    r = dpkt.dns.DNS(id=q.id, qr=dpkt.dns.DNS_R, qd=q.qd)
    cap.write(t + 0.004, GATEWAY_DNS, src, dpkt.udp.UDP(sport=53, dport=sport, data=bytes(r)), 17)


def generate(path=DEFAULT_OUT, seed=2026, attack=True):
    random.seed(seed)
    start = 1_789_017_600.0 + 9 * 3600     # 2026-09-10 09:00 (UTC)
    events = []                            # (vaqt, funksiya) - keyin vaqt bo'yicha tartiblab yoziladi

    # --- Normal xodimlar trafigi: 8 soatlik ish kuni
    for host in STAFF:
        t = start + random.uniform(0, 600)
        while t < start + 8 * 3600:
            ip, name = random.choice(POPULAR)
            events.append((t, lambda c, t=t, h=host, n=name: dns_query(c, t, h, n)))
            body = [os.urandom(random.randint(300, 1400)) for _ in range(random.randint(2, 8))]
            if random.random() < 0.85:
                events.append((t + 0.01, lambda c, t=t, h=host, ip=ip, n=name, b=body:
                               tcp_session(c, t + 0.01, h, ip, 443, [client_hello(n)] + b[:2], b)))
            else:
                req = f"GET / HTTP/1.1\r\nHost: {name}\r\nUser-Agent: Mozilla/5.0\r\n\r\n".encode()
                events.append((t + 0.01, lambda c, t=t, h=host, ip=ip, b=body, r=req:
                               tcp_session(c, t + 0.01, h, ip, 80, [r], b)))
            t += random.expovariate(1 / 90)
        # fayl serveri va domen kontrolleriga odatiy murojaatlar (gorizontal harakatdan farqlash uchun)
        for k in range(6):
            tt = start + random.uniform(0, 8 * 3600)
            events.append((tt, lambda c, t=tt, h=host: tcp_session(
                c, t, h, "10.20.1.5", 445, [os.urandom(200)] * 3, [os.urandom(600)] * 3, rtt=0.001)))

    if not attack:      # faqat normal trafik: anomaliya modelini tarmoqqa moslashtirish uchun namuna
        events.sort(key=lambda e: e[0])
        cap = Capture(path)
        for _, fn in events:
            fn(cap)
        cap.close()
        return cap.count

    # --- 1. Razvedka: 10:12 da 10.20.1.0/24 segmentidagi serverlar portlarini SYN skanerlash
    t0 = start + 72 * 60
    ports = list(range(1, 1025))
    random.shuffle(ports)
    for i, port in enumerate(ports[:400]):
        tt = t0 + i * 0.05
        tgt = SERVERS[i % 4]

        def scan(c, t=tt, p=port, d=tgt):
            sp = random.randint(40000, 60000)
            c.write(t, VICTIM, d, dpkt.tcp.TCP(sport=sp, dport=p, flags=dpkt.tcp.TH_SYN), 6)
            c.write(t + 0.0005, d, VICTIM, dpkt.tcp.TCP(sport=p, dport=sp, flags=dpkt.tcp.TH_RST | dpkt.tcp.TH_ACK), 6)
        events.append((tt, scan))

    # --- 2. C2 beaconing: 09:40 dan boshlab har ~120 soniyada (±5%) qisqa TLS murojaat
    tb = start + 40 * 60
    while tb < start + 8 * 3600:
        events.append((tb, lambda c, t=tb: tcp_session(c, t, VICTIM, C2, 443,
                                                       [client_hello(C2_SNI), os.urandom(180)], [os.urandom(240)], rtt=0.06)))
        tb += 120 * random.uniform(0.95, 1.05)

    # --- 3. DNS tunnellash: 11:05 dan 300 ta yuqori entropiyali so'rov
    td = start + 125 * 60
    for i in range(300):
        label = os.urandom(24).hex()[:48]
        events.append((td + i * 2.0, lambda c, t=td + i * 2.0, l=label: dns_query(c, t, VICTIM, f"{l}.{TUNNEL_DOMAIN}")))

    # --- 4. Gorizontal harakat: 13:20 da 10 ta serverga SMB (445) va RDP (3389) sessiyalari
    tl = start + 260 * 60
    for i, srv in enumerate(SERVERS[:10]):
        for port in (445, 3389):
            tt = tl + i * 20 + (5 if port == 3389 else 0)
            events.append((tt, lambda c, t=tt, s=srv, p=port: tcp_session(
                c, t, VICTIM, s, p, [os.urandom(400)] * 4, [os.urandom(700)] * 3, rtt=0.001)))

    # --- 5. Ma'lumot sizdirish: 15:30 da 443-port orqali ~64 MB yuborish
    tx = start + 390 * 60

    def exfil(c, t=tx):
        sp = 51515
        A, PA = dpkt.tcp.TH_ACK, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH
        c.write(t, VICTIM, EXFIL, dpkt.tcp.TCP(sport=sp, dport=443, flags=dpkt.tcp.TH_SYN), 6)
        c.write(t + 0.08, EXFIL, VICTIM, dpkt.tcp.TCP(sport=443, dport=sp, flags=dpkt.tcp.TH_SYN | A), 6)
        c.write(t + 0.081, VICTIM, EXFIL, dpkt.tcp.TCP(sport=sp, dport=443, flags=PA, data=client_hello("files-backup-store.org")), 6)
        chunk = os.urandom(64000)           # TSO segmentlari, shifrlangan (yuqori entropiyali) yuklama
        for i in range(1000):
            tt = t + 0.1 + i * 0.025
            c.write(tt, VICTIM, EXFIL, dpkt.tcp.TCP(sport=sp, dport=443, flags=PA, data=chunk), 6)
            if i % 20 == 0:
                c.write(tt + 0.08, EXFIL, VICTIM, dpkt.tcp.TCP(sport=443, dport=sp, flags=A), 6)
    events.append((tx, exfil))

    # Yozish: hodisalarni vaqt bo'yicha tartiblash (har bir hodisa ichidagi paketlar o'z tartibida)
    events.sort(key=lambda e: e[0])
    cap = Capture(path)
    for _, fn in events:
        fn(cap)
    cap.close()
    return cap.count


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--clean"]
    clean = "--clean" in sys.argv
    out = args[0] if args else DEFAULT_OUT.replace(".pcap", "_clean.pcap" if clean else ".pcap")
    n = generate(out, seed=7 if clean else 2026, attack=not clean)
    print(f"{out}: {n} paket, {os.path.getsize(out) / 1048576:.1f} MB")

"""PCAP / PCAPNG fayllardan tarmoq oqimlarini ajratib olish (Deep Packet Inspection).

Har bir paket IP/TCP/UDP darajasida tahlil qilinadi va ikki tomonlama oqimlarga
(bidirectional flow) birlashtiriladi. Paket yuklamasidan (payload) qo'shimcha
ravishda quyidagilar ajratiladi:
  * DNS so'rov nomi (UDP/TCP 53),
  * TLS ClientHello'dagi SNI (server nomi),
  * HTTP so'rovidagi Host sarlavhasi,
  * yuklamaning Shannon entropiyasi (shifrlangan / siqilgan ma'lumot belgisi).
"""
import hashlib
import math
import socket
from collections import Counter

import dpkt
import pandas as pd

IDLE_TIMEOUT = 120.0      # oqim faolsizlik chegarasi, soniya
ACTIVE_TIMEOUT = 1800.0   # oqimning maksimal davomiyligi, soniya
ENTROPY_SAMPLE = 4096     # entropiya uchun har bir oqimdan olinadigan yuklama hajmi, bayt


class PcapError(ValueError):
    pass


def _ip_to_str(raw):
    return socket.inet_ntop(socket.AF_INET6 if len(raw) == 16 else socket.AF_INET, raw)


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


# GREASE qiymatlari (RFC 8701) JA3 hisobida e'tiborga olinmaydi
_GREASE = {0x0A0A + 0x1010 * i for i in range(16)}


def parse_client_hello(payload: bytes):
    """TLS ClientHello'ni tahlil qilish: (SNI, JA3 xeshi).

    JA3 (Salesforce) - TLS klientining barmoq izi: versiya, shifrlar, kengaytmalar,
    elliptik egri chiziqlar va nuqta formatlari ro'yxatidan olingan MD5 xesh. Bir xil
    zararli dastur (masalan, Cobalt Strike, Trickbot) server manzilini o'zgartirsa ham,
    uning JA3 qiymati odatda o'zgarmaydi.
    """
    sni, ja3 = "", ""
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return sni, ja3
        u16 = lambda i: int.from_bytes(payload[i:i + 2], "big")
        version = u16(9)
        p = 43                                    # record(5) + handshake hdr(4) + version(2) + random(32)
        p += 1 + payload[p]                       # session id
        clen = u16(p)
        ciphers = [u16(i) for i in range(p + 2, p + 2 + clen, 2)]
        p += 2 + clen
        p += 1 + payload[p]                       # compression methods
        end = min(p + 2 + u16(p), len(payload))
        p += 2
        exts, curves, pfmt = [], [], []
        while p + 4 <= end:
            etype, elen = u16(p), u16(p + 2)
            body = p + 4
            exts.append(etype)
            if etype == 0 and not sni:            # server_name
                nlen = u16(body + 3)
                sni = payload[body + 5:body + 5 + nlen].decode("ascii", "ignore").lower()
            elif etype == 10:                     # supported_groups
                curves = [u16(i) for i in range(body + 2, body + 2 + u16(body), 2)]
            elif etype == 11:                     # ec_point_formats
                pfmt = list(payload[body + 1:body + 1 + payload[body]])
            p = body + elen
        f = lambda xs: "-".join(str(x) for x in xs if x not in _GREASE)
        ja3_str = f"{version},{f(ciphers)},{f(exts)},{f(curves)},{f(pfmt)}"
        ja3 = hashlib.md5(ja3_str.encode()).hexdigest()
    except (IndexError, ValueError):
        pass
    return sni, ja3


def parse_sni(payload: bytes):
    return parse_client_hello(payload)[0]


def parse_http_host(payload: bytes):
    if not payload[:8].split(b" ")[0] in (b"GET", b"POST", b"PUT", b"HEAD", b"DELETE", b"OPTIONS", b"PATCH", b"CONNECT"):
        return ""
    for line in payload[:2048].split(b"\r\n")[1:]:
        if line.lower().startswith(b"host:"):
            return line[5:].strip().decode("ascii", "ignore").split(":")[0].lower()
        if not line:
            break
    return ""


def parse_dns(payload: bytes):
    try:
        d = dpkt.dns.DNS(payload)
        if d.qr == dpkt.dns.DNS_Q and d.qd:
            return d.qd[0].name.lower()
    except Exception:
        pass
    return ""


class _Running:
    """Welford algoritmi: o'rtacha va dispersiyani xotirada qiymatlarni saqlamasdan hisoblash."""
    __slots__ = ("n", "mean", "m2")

    def __init__(self):
        self.n, self.mean, self.m2 = 0, 0.0, 0.0

    def add(self, x):
        self.n += 1
        d = x - self.mean
        self.mean += d / self.n
        self.m2 += d * (x - self.mean)

    @property
    def std(self):
        return (self.m2 / self.n) ** 0.5 if self.n else 0.0


class _Flow:
    __slots__ = ("key", "first", "last", "fwd_p", "bwd_p", "fwd_b", "bwd_b", "lens", "iat",
                 "syn", "rst", "sample", "dns", "sni", "host", "ja3")

    def __init__(self, key, ts):
        self.key, self.first, self.last = key, ts, ts
        self.fwd_p = self.bwd_p = self.fwd_b = self.bwd_b = self.syn = self.rst = 0
        self.lens, self.iat = _Running(), _Running()
        self.sample = bytearray()
        self.dns = self.sni = self.host = self.ja3 = ""

    def row(self):
        src, sport, dst, dport, proto = self.key
        mean, std, im, istd = self.lens.mean, self.lens.std, self.iat.mean, self.iat.std
        return {
            "timestamp": pd.Timestamp(self.first, unit="s").strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            "src_ip": src, "dst_ip": dst, "src_port": sport, "dst_port": dport, "protocol": proto,
            "duration": self.last - self.first, "fwd_packets": self.fwd_p, "bwd_packets": self.bwd_p,
            "fwd_bytes": self.fwd_b, "bwd_bytes": self.bwd_b, "pkt_len_mean": mean, "pkt_len_std": std,
            "iat_mean": im, "iat_std": istd, "syn_count": self.syn, "rst_count": self.rst,
            "payload_entropy": round(_entropy(bytes(self.sample)), 4),
            "dns_query": self.dns, "tls_sni": self.sni, "http_host": self.host, "ja3": self.ja3,
        }


def _packets(f):
    try:
        reader = dpkt.pcap.Reader(f)
    except (ValueError, dpkt.UnpackError):
        f.seek(0)
        try:
            reader = dpkt.pcapng.Reader(f)
        except (ValueError, dpkt.UnpackError) as e:
            raise PcapError("Fayl PCAP yoki PCAPNG formatida emas.") from e
    dl = reader.datalink()
    for ts, buf in reader:
        try:
            if dl == dpkt.pcap.DLT_EN10MB:
                ip = dpkt.ethernet.Ethernet(buf).data
            elif dl == dpkt.pcap.DLT_LINUX_SLL:
                ip = dpkt.sll.SLL(buf).data
            elif dl in (dpkt.pcap.DLT_RAW, 101, 228, 229):
                ip = dpkt.ip.IP(buf) if (buf[0] >> 4) == 4 else dpkt.ip6.IP6(buf)
            elif dl == dpkt.pcap.DLT_NULL or dl == dpkt.pcap.DLT_LOOP:
                ip = dpkt.loopback.Loopback(buf).data
            else:
                continue
        except (dpkt.UnpackError, IndexError):
            continue
        if isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
            yield ts, ip


def extract_flows(path, max_packets=None):
    """PCAP faylni oqimlar jadvaliga (DataFrame) aylantirish."""
    active, done = {}, []
    count = 0
    with open(path, "rb") as f:
        for ts, ip in _packets(f):
            count += 1
            if max_packets and count > max_packets:
                break
            l4 = ip.data
            if isinstance(l4, dpkt.tcp.TCP):
                proto, sport, dport, payload = "TCP", l4.sport, l4.dport, bytes(l4.data)
            elif isinstance(l4, dpkt.udp.UDP):
                proto, sport, dport, payload = "UDP", l4.sport, l4.dport, bytes(l4.data)
            elif isinstance(l4, (dpkt.icmp.ICMP, dpkt.icmp6.ICMP6)):
                proto, sport, dport, payload = "ICMP", 0, 0, b""
            else:
                continue
            src, dst = _ip_to_str(ip.src), _ip_to_str(ip.dst)
            fkey, rkey = (src, sport, dst, dport, proto), (dst, dport, src, sport, proto)
            flow, forward = active.get(fkey), True
            if flow is None and rkey in active:
                flow, forward = active[rkey], False
            if flow is not None and (ts - flow.last > IDLE_TIMEOUT or ts - flow.first > ACTIVE_TIMEOUT):
                done.append(flow.row())
                del active[flow.key]
                flow = None
            if flow is None:
                # Ulanish tashabbuskori - SYN yuborgan yoki birinchi kuzatilgan tomon;
                # klient porti odatda server portidan katta bo'ladi.
                if proto != "TCP" and sport < dport and sport < 1024:
                    fkey, forward = rkey, False
                flow = _Flow(fkey, ts)
                active[fkey] = flow
            size = len(ip)
            if forward:
                flow.fwd_p += 1
                flow.fwd_b += size
            else:
                flow.bwd_p += 1
                flow.bwd_b += size
            if flow.fwd_p + flow.bwd_p > 1:
                flow.iat.add((ts - flow.last) * 1000)
            flow.last = ts
            flow.lens.add(size)
            if proto == "TCP":
                flow.syn += bool(l4.flags & dpkt.tcp.TH_SYN)
                flow.rst += bool(l4.flags & dpkt.tcp.TH_RST)
            if payload:
                if len(flow.sample) < ENTROPY_SAMPLE:
                    flow.sample += payload[:ENTROPY_SAMPLE - len(flow.sample)]
                if forward:
                    if 53 in (sport, dport) and not flow.dns:
                        flow.dns = parse_dns(payload if proto == "UDP" else payload[2:])
                    elif proto == "TCP" and not flow.ja3 and payload[0] == 0x16:
                        flow.sni, flow.ja3 = parse_client_hello(payload)
                    elif proto == "TCP" and not flow.host:
                        flow.host = parse_http_host(payload)
    rows = done + [f.row() for f in active.values()]
    if not rows:
        raise PcapError("Faylda tahlil qilinadigan IP paketlar topilmadi.")
    return pd.DataFrame(rows), count

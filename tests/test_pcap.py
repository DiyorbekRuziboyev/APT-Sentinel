"""PCAP parser (DPI) testlari: zararsiz test trafigi dpkt yordamida faylga yoziladi."""
import socket

import dpkt
import pytest

from app.core import pcap

CLIENT, DNS_SRV, WEB = "192.168.1.10", "192.168.1.1", "93.184.216.34"


def _eth(ip):
    return bytes(dpkt.ethernet.Ethernet(src=b"\x00" * 6, dst=b"\x11" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def _ip(src, dst, l4, proto):
    return dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=proto, data=l4, ttl=64)


def _client_hello(host):
    name = host.encode()
    sni = (b"\x00\x00" + (len(name) + 5).to_bytes(2, "big") + (len(name) + 3).to_bytes(2, "big")
           + b"\x00" + len(name).to_bytes(2, "big") + name)
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + len(sni).to_bytes(2, "big") + sni
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


@pytest.fixture
def sample_pcap(tmp_path):
    path = tmp_path / "sample.pcap"
    with open(path, "wb") as f:
        w = dpkt.pcap.Writer(f)
        t = 1_700_000_000.0
        q = dpkt.dns.DNS(id=1, qd=[dpkt.dns.DNS.Q(name="www.example.com")])
        w.writepkt(_eth(_ip(CLIENT, DNS_SRV, dpkt.udp.UDP(sport=50000, dport=53, data=bytes(q)), 17)), t)
        w.writepkt(_eth(_ip(DNS_SRV, CLIENT, dpkt.udp.UDP(sport=53, dport=50000, data=b"\x00" * 40), 17)), t + 0.01)
        syn = dpkt.tcp.TCP(sport=50001, dport=443, flags=dpkt.tcp.TH_SYN)
        w.writepkt(_eth(_ip(CLIENT, WEB, syn, 6)), t + 0.1)
        w.writepkt(_eth(_ip(WEB, CLIENT, dpkt.tcp.TCP(sport=443, dport=50001, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK), 6)), t + 0.12)
        hello = dpkt.tcp.TCP(sport=50001, dport=443, flags=dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, data=_client_hello("www.example.com"))
        w.writepkt(_eth(_ip(CLIENT, WEB, hello, 6)), t + 0.13)
        get = dpkt.tcp.TCP(sport=50002, dport=80, flags=dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH,
                           data=b"GET / HTTP/1.1\r\nHost: example.org\r\nUser-Agent: test\r\n\r\n")
        w.writepkt(_eth(_ip(CLIENT, WEB, get, 6)), t + 0.2)
    return path


def test_extract_flows(sample_pcap):
    df, n = pcap.extract_flows(str(sample_pcap))
    assert n == 6
    assert len(df) == 3
    dns = df[df["dst_port"] == 53].iloc[0]
    assert dns["src_ip"] == CLIENT and dns["dns_query"] == "www.example.com"
    assert dns["fwd_packets"] == 1 and dns["bwd_packets"] == 1
    tls = df[df["dst_port"] == 443].iloc[0]
    assert tls["tls_sni"] == "www.example.com"
    assert tls["syn_count"] == 2 and tls["fwd_packets"] == 2 and tls["bwd_packets"] == 1
    assert df[df["dst_port"] == 80].iloc[0]["http_host"] == "example.org"


def test_sni_parser_rejects_garbage():
    assert pcap.parse_sni(b"\x16\x03\x01\x00") == ""
    assert pcap.parse_sni(b"hello world" * 10) == ""


def test_not_a_pcap(tmp_path):
    p = tmp_path / "x.pcap"
    p.write_bytes(b"this is not a capture file at all")
    with pytest.raises(pcap.PcapError):
        pcap.extract_flows(str(p))


def test_ja3_matches_reference_formula():
    import hashlib
    sni, ja3 = pcap.parse_client_hello(_client_hello("www.example.com"))
    # version=771 (TLS1.2), ciphers=4865, extensions=0 (server_name), egri chiziqlar/formatlar yo'q
    assert sni == "www.example.com"
    assert ja3 == hashlib.md5(b"771,4865,0,,").hexdigest()


def test_ja3_ignores_grease():
    import hashlib
    hello = bytearray(_client_hello("a.example"))
    # birinchi shifrni GREASE qiymati (0x0a0a) bilan almashtirib, yangi shifr qo'shmasdan tekshiramiz
    i = hello.index(b"\x13\x01")
    hello[i:i + 2] = b"\x0a\x0a"
    assert pcap.parse_client_hello(bytes(hello))[1] == hashlib.md5(b"771,,0,,").hexdigest()


def test_zeek_conn_log_tsv(tmp_path):
    from app.core import zeek, analyzer
    log = tmp_path / "conn.log"
    log.write_text(
        "#separator \\x09\n#set_separator\t,\n#path\tconn\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes"
        "\tconn_state\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\n"
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tcount\tcount\tcount\tcount\n"
        "1700000000.123\tC1\t10.0.0.5\t50000\t8.8.8.8\t53\tudp\tdns\t0.01\t40\t80\tSF\t1\t68\t1\t108\n"
        "1700000001.0\tC2\t10.0.0.5\t50001\t10.0.0.9\t445\ttcp\t-\t-\t-\t-\tREJ\t1\t60\t1\t40\n"
        "#close\t2023-11-14-22-13-21\n")
    assert zeek.is_zeek(log.read_bytes()[:4096])
    df = analyzer.normalize(zeek.read_conn_log(log))
    assert len(df) == 2 and df.iloc[0]["protocol"] == "UDP" and df.iloc[0]["fwd_bytes"] == 68
    assert df.iloc[1]["rst_count"] == 1 and df.iloc[1]["duration"] == 0


def test_zeek_conn_log_json(tmp_path):
    from app.core import zeek
    log = tmp_path / "conn.json"
    log.write_text('{"ts":1700000000.5,"id.orig_h":"10.0.0.1","id.orig_p":1,"id.resp_h":"1.1.1.1","id.resp_p":443,'
                   '"proto":"tcp","duration":2.5,"orig_pkts":5,"resp_pkts":4,"orig_ip_bytes":500,"resp_ip_bytes":900}\n')
    df = zeek.read_conn_log(log)
    assert df.iloc[0]["dst_port"] == 443 and df.iloc[0]["duration"] == 2.5

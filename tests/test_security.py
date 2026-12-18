"""Xavfsizlik regressiya testlari: pentest davomida topilgan zaifliklar qayta paydo bo'lmasligi uchun."""
import io
import time

import pandas as pd

from app.core import response
from tests.test_web import _csrf, client, login  # noqa: F401  (pytest fixture)


# V1: DNS sinkhole / firewall konfiguratsiyasiga injection
def test_blocklist_rejects_injected_domains():
    evil = 'x.example" always_nxdomain\nlocal-zone: "bank.uz'
    b = response.block_rules([{"category": "DNS_TUNNEL", "dst_ip": evil, "severity": "high", "src_ip": "10.0.0.1"},
                              {"category": "EXFIL", "dst_ip": "1.2.3.4; rm -rf /", "severity": "high", "src_ip": "x"}])
    assert b["domains"] == [] and b["ips"] == [] and b["isolate"] == ["10.0.0.1"]
    assert "bank.uz" not in b["dns_sinkhole"]


def test_blocklist_ipv6_uses_ip6tables():
    b = response.block_rules([{"category": "EXFIL", "dst_ip": "2001:db8::1", "severity": "critical", "src_ip": "10.0.0.1"}])
    assert b["iptables"].startswith("ip6tables")


# V2: PDF hisobotni hujumchi nazoratidagi matn bilan buzish
def test_pdf_escapes_traffic_strings():
    from app.report import build_pdf
    alert = {"severity": "high", "rule": "<b>R", "src_ip": "10.0.0.1", "dst_ip": "<b>x", "technique": "<i>",
             "evidence": "<img src=x onerror=1> & <unclosed", "score": 1, "category": "DNS_TUNNEL"}
    pdf = build_pdf({"id": 1, "name": "<script>", "filename": "a", "created_at": "x"},
                    {"period": ["a", "b"], "flows": 1, "hosts": 1, "elapsed": 1}, [alert],
                    [{"host": "<h>", "risk": 90, "level": "critical", "is_apt": True, "alert_count": 1,
                      "timeline": [{"stage": 3, "stage_name": "<x"}]}],
                    {"ips": [], "domains": [], "isolate": ["<a>"], "iptables": "", "windows": "", "dns_sinkhole": ""},
                    [("C2", "<b>tavsiya")], {"full_name": "<a>", "username": "b"})
    assert pdf[:4] == b"%PDF"


# V3: sozlamalarda cheksiz / manfiy / NaN qiymatlar
def test_settings_reject_out_of_range(client):
    login(client)
    r = client.post("/settings", data={"_csrf": _csrf(client), "exfil_bytes": "1e309", "beacon_min_score": "-5",
                                       "dns_entropy": "nan"}, follow_redirects=True)
    assert r.status_code == 200
    page = r.get_data(as_text=True)
    assert "oraliqdan tashqaridagi" in page and 'value="nan"' not in page and 'value="-5' not in page


def test_security_headers(client):
    r = client.get("/login")
    csp = r.headers["Content-Security-Policy"]
    assert "script-src 'self' 'nonce-" in csp and "frame-ancestors 'none'" in csp
    assert r.headers["X-Frame-Options"] == "DENY" and "Permissions-Policy" in r.headers
    login(client)
    assert client.get("/").headers.get("Cache-Control") == "no-store"
    # sahifadagi barcha <script> teglari nonce bilan
    html = client.get("/analyses").get_data(as_text=True)
    nonce = csp.split("'nonce-")[1].split("'")[0]
    assert "onclick=" not in html and "onsubmit=" not in html and "onchange=" not in html


def test_open_redirect_blocked(client):
    client.get("/login")
    for nxt in ("//evil.example", "/\\evil.example", "https://evil.example", "/\\/evil.example"):
        client.get("/login")
        r = client.post("/login?next=" + nxt, data={"username": "admin", "password": "Admin@2026", "_csrf": _csrf(client)})
        assert "evil" not in r.headers.get("Location", ""), nxt
        client.post("/logout", data={"_csrf": _csrf(client)})


def test_logout_requires_post(client):
    login(client)
    assert client.get("/logout").status_code == 405
    assert client.get("/").status_code == 200


def test_session_idle_timeout(client):
    login(client)
    with client.session_transaction() as s:
        s["seen"] = time.time() - 3600
    assert client.get("/").status_code == 302


def test_per_username_lockout(client):
    client.get("/login")
    for _ in range(5):
        client.post("/login", data={"username": "analyst", "password": "x", "_csrf": _csrf(client)})
    r = client.post("/login", data={"username": "analyst", "password": "Analyst@2026", "_csrf": _csrf(client)})
    assert r.status_code == 429


def test_csv_export_neutralizes_formulas(client):
    login(client)
    rows = [{"timestamp": f"2026-01-01 10:00:{i:02d}", "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1", "dst_port": 53,
             "protocol": "UDP", "dns_query": f"=cmd{i}{'f' * 40}.a1b2c3d4e5.example"} for i in range(5)]
    data = pd.DataFrame(rows).to_csv(index=False).encode()
    r = client.post("/analyses", data={"_csrf": _csrf(client), "name": "=HYPERLINK(1)",
                                       "file": (io.BytesIO(data), "f.csv")}, content_type="multipart/form-data")
    aid = r.location.rsplit("/", 1)[-1]
    out = client.get(f"/analysis/{aid}/alerts.csv")
    assert out.status_code == 200
    assert ",=" not in out.get_data(as_text=True)


def test_ioc_validation_and_bulk_import(client):
    login(client)
    client.post("/iocs", data={"_csrf": _csrf(client), "type": "domain", "value": 'a.example"\nx'})
    client.post("/iocs", data={"_csrf": _csrf(client), "type": "ip", "value": "999.1.1.1"})
    feed = "# comment\n198.51.100.77\n203.0.113.5:443\n0.0.0.0 bad-host.example\nhttps://evil.example/x\n" \
           "e7d705a3286e19ea42f587b344ee6865\n<script>\n"
    r = client.post("/iocs", data={"_csrf": _csrf(client), "bulk": feed, "source": "test"}, follow_redirects=True)
    page = r.get_data(as_text=True)
    assert "5 ta yangi indikator" in page and "1 ta qator tanilmadi" in page
    assert "999.1.1.1" not in page and 'a.example"' not in page

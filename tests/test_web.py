"""Veb-ilova (Flask) integratsion testlari: autentifikatsiya, CSRF, rollar, tahlil oqimi."""
import io

import pytest

import app as app_pkg
from app.core import dataset


@pytest.fixture
def client(tmp_path, monkeypatch):
    from app import views
    views.LOGIN_ATTEMPTS.clear()
    monkeypatch.setattr(app_pkg, "BASE_DIR", str(tmp_path))
    application = app_pkg.create_app()
    application.config.update(TESTING=True, DATA_DIR=str(tmp_path))
    dataset.generate(n_benign=1500, seed=5, scenario=True).to_csv(tmp_path / "demo_test.csv", index=False)
    return application.test_client()


def _csrf(c):
    with c.session_transaction() as s:
        return s.get("_csrf")


def login(c, user="admin", pw="Admin@2026"):
    c.get("/login")
    r = c.post("/login", data={"username": user, "password": pw, "_csrf": _csrf(c)})
    c.get("/")
    return r


def test_requires_login(client):
    assert client.get("/").status_code == 302
    assert client.get("/healthz").status_code == 200


def test_bad_password_and_lockout(client):
    client.get("/login")
    for _ in range(5):
        r = client.post("/login", data={"username": "admin", "password": "wrong", "_csrf": _csrf(client)})
        assert r.status_code == 200
    r = client.post("/login", data={"username": "admin", "password": "Admin@2026", "_csrf": _csrf(client)})
    assert r.status_code == 429


def test_csrf_required(client):
    login(client)
    assert client.post("/iocs", data={"type": "ip", "value": "1.2.3.4"}).status_code == 400


def test_demo_analysis_flow(client):
    login(client)
    r = client.post("/analyses", data={"demo": "demo_test.csv", "name": "t", "_csrf": _csrf(client)})
    assert r.status_code == 302 and "/analysis/1" in r.location
    page = client.get("/analysis/1")
    assert page.status_code == 200 and "10.10.1.23" in page.get_data(as_text=True)
    pdf = client.get("/analysis/1/report.pdf")
    assert pdf.status_code == 200 and pdf.data[:4] == b"%PDF"
    assert client.get("/api/analysis/1").json["summary"]["flows"] > 0
    for url in ("/", "/alerts", "/incident/1", "/model", "/iocs", "/settings", "/audit", "/about", "/profile"):
        assert client.get(url).status_code == 200, url


def test_upload_csv_and_reject_bad_ext(client, tmp_path):
    login(client)
    data = dataset.generate(n_benign=500, seed=9, scenario=False).to_csv(index=False).encode()
    r = client.post("/analyses", data={"_csrf": _csrf(client), "name": "u", "file": (io.BytesIO(data), "flows.csv")},
                    content_type="multipart/form-data")
    assert r.status_code == 302 and "/analysis/" in r.location
    r = client.post("/analyses", data={"_csrf": _csrf(client), "file": (io.BytesIO(b"x"), "evil.exe")},
                    content_type="multipart/form-data")
    assert r.status_code == 302 and r.location.endswith("/analyses")


def test_analyst_cannot_access_admin(client):
    login(client, "analyst", "Analyst@2026")
    assert client.get("/settings").status_code == 403
    assert client.get("/audit").status_code == 403


def test_password_change(client):
    login(client)
    r = client.post("/profile", data={"_csrf": _csrf(client), "old": "Admin@2026", "new": "NewPass2026x", "repeat": "NewPass2026x"})
    assert r.status_code == 302
    client.get("/logout")
    assert login(client, pw="NewPass2026x").status_code == 302


def test_upload_pcap(client, tmp_path):
    from tests.test_pcap import sample_pcap  # noqa: F401  (fixture funksiyasi to'g'ridan-to'g'ri chaqirilmaydi)
    import dpkt, socket
    path = tmp_path / "cap.pcap"
    with open(path, "wb") as f:
        w = dpkt.pcap.Writer(f)
        for i in range(20):
            q = dpkt.dns.DNS(id=i, qd=[dpkt.dns.DNS.Q(name=f"host{i}.example.com")])
            udp = dpkt.udp.UDP(sport=40000 + i, dport=53, data=bytes(q))
            ip = dpkt.ip.IP(src=socket.inet_aton("192.168.1.10"), dst=socket.inet_aton("192.168.1.1"), p=17, data=udp)
            w.writepkt(bytes(dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_IP, data=ip)), 1_700_000_000 + i)
    login(client)
    r = client.post("/analyses", data={"_csrf": _csrf(client), "name": "pcap",
                                       "file": (open(path, "rb"), "cap.pcap")}, content_type="multipart/form-data")
    assert r.status_code == 302 and "/analysis/" in r.location
    page = client.get(r.location).get_data(as_text=True)
    assert "PCAP fayldan 20 paket" in page


def test_failed_upload_leaves_no_files(client, tmp_path):
    """Formati noto'g'ri fayl rad etilganda yuklangan nusxa diskda qolib ketmasligi kerak."""
    import os
    from flask import current_app
    login(client)
    bad = io.BytesIO(b"year,industry,value\n2025,retail,10\n2025,mining,20\n")
    r = client.post("/analyses", data={"file": (bad, "survey.csv"), "name": "x", "_csrf": _csrf(client)},
                    content_type="multipart/form-data")
    assert r.status_code == 302 and r.location.endswith("/analyses")
    with client.application.app_context():
        upload_dir = client.application.config["UPLOAD_DIR"]
    assert not [f for f in os.listdir(upload_dir) if "survey" in f]

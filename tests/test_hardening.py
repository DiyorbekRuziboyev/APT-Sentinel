"""Kirish ma'lumotlari va ruxsatlar bo'yicha regressiya testlari."""
import io

import pandas as pd
import pytest

from app.core import rules, zeek
from tests.test_web import _csrf, client, login  # noqa: F401


@pytest.mark.parametrize("mode", ["labeled", "baseline"])
def test_empty_pcap_is_rejected_cleanly(client, mode):
    login(client)
    r = client.post("/model", data={"_csrf": _csrf(client), "mode": mode, "file": (io.BytesIO(b""), "a.pcap")},
                    content_type="multipart/form-data")
    assert r.status_code == 302


def test_domain_match_respects_label_boundary():
    df = pd.DataFrame({"src_ip": ["10.0.0.1"] * 3, "dst_ip": ["1.1.1.1"] * 3, "tls_sni": [""] * 3, "http_host": [""] * 3,
                       "dns_query": ["bank.uz", "www.bank.uz", "evilbank.uz"]})
    kept, n = rules.apply_allowlist(df, [{"type": "allow_domain", "value": "bank.uz"}])
    assert n == 2 and list(kept["dns_query"]) == ["evilbank.uz"]


def test_zeek_rejects_long_separator(tmp_path):
    p = tmp_path / "conn.log"
    p.write_text("#separator (a+)+$\n#fields\tts\n")
    with pytest.raises(zeek.ZeekError):
        zeek.read_conn_log(p)


def test_analyst_cannot_delete_or_allowlist(client):
    login(client, "analyst", "Analyst@2026")
    for data in ({"delete": "1"}, {"type": "allow_ip", "value": "1.2.3.4"}):
        assert client.post("/iocs", data={"_csrf": _csrf(client), **data}).status_code == 403


def test_password_change_ends_other_sessions(client):
    other = client.application.test_client()
    login(client)
    login(other)
    client.post("/profile", data={"_csrf": _csrf(client), "old": "Admin@2026", "new": "NewPass2026x", "repeat": "NewPass2026x"})
    assert client.get("/").status_code == 200
    assert other.get("/").status_code == 302


def test_unknown_demo_is_404(client):
    login(client)
    assert client.post("/analyses", data={"_csrf": _csrf(client), "demo": "yoq.csv"}).status_code == 404

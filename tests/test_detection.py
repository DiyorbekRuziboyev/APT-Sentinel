"""Aniqlash qoidalari, korrelyatsiya va tahlil konveyeri testlari."""
import pandas as pd
import pytest

from app.core import analyzer, correlation, dataset, rules


@pytest.fixture(scope="module")
def scenario():
    return analyzer.normalize(dataset.generate(n_benign=3000, seed=2026, scenario=True))


@pytest.fixture(scope="module")
def clean():
    df = dataset.generate(n_benign=3000, seed=11, scenario=False)
    return analyzer.normalize(df[df["label"] == "BENIGN"])


def _cats(alerts, host):
    return {a["category"] for a in alerts if a["src_ip"] == host}


def test_victim_full_chain_detected(scenario):
    alerts = rules.run_all(scenario)
    assert _cats(alerts, "10.10.1.23") == {"RECON", "C2_BEACON", "DNS_TUNNEL", "LATERAL", "EXFIL"}


def test_no_false_positives_on_clean_traffic(clean):
    assert rules.run_all(clean) == []


def test_correlation_marks_apt_and_progression(scenario):
    inc = {i["host"]: i for i in correlation.correlate(rules.run_all(scenario))}
    victim = inc["10.10.1.23"]
    assert victim["is_apt"] and victim["progressive"] and victim["risk"] == 100
    assert victim["stages"] == [1, 3, 4, 5]


def test_ioc_and_allowlist():
    df = analyzer.normalize(pd.DataFrame([
        {"timestamp": "2026-01-01 10:00:00", "src_ip": "10.0.0.5", "dst_ip": "198.51.100.9", "dst_port": 443,
         "tls_sni": "bad.example"},
        {"timestamp": "2026-01-01 10:00:01", "src_ip": "10.0.0.6", "dst_ip": "192.0.2.1", "dst_port": 53,
         "dns_query": "x.cdn.good.example"},
    ]))
    iocs = [{"type": "ip", "value": "198.51.100.9", "description": "test"},
            {"type": "domain", "value": "bad.example", "description": "test"},
            {"type": "allow_domain", "value": "good.example"}]
    alerts = rules.detect_ioc(df, iocs)
    assert {a["rule"][:5] for a in alerts} == {"R-006", "R-007"}
    kept, removed = rules.apply_allowlist(df, iocs)
    assert removed == 1 and len(kept) == 1


def test_beacon_detected_with_jitter():
    rows = [{"timestamp": pd.Timestamp("2026-01-01") + pd.Timedelta(seconds=60 * i + (i % 3)),
             "src_ip": "10.0.0.7", "dst_ip": "203.0.113.5", "dst_port": 443, "fwd_packets": 5, "bwd_packets": 4,
             "fwd_bytes": 400, "bwd_bytes": 300, "duration": 0.3} for i in range(30)]
    alerts = rules.detect_beaconing(analyzer.normalize(pd.DataFrame(rows)), rules.DEFAULT_THRESHOLDS)
    assert len(alerts) == 1 and alerts[0]["category"] == "C2_BEACON"


def test_irregular_traffic_is_not_beacon():
    import numpy as np
    rng = np.random.default_rng(1)
    t = np.cumsum(rng.exponential(60, 40))
    rows = [{"timestamp": pd.Timestamp("2026-01-01") + pd.Timedelta(seconds=float(x)), "src_ip": "10.0.0.7",
             "dst_ip": "203.0.113.5", "dst_port": 443, "fwd_packets": 5, "bwd_packets": 4,
             "fwd_bytes": 400, "bwd_bytes": 300, "duration": 0.3} for x in t]
    assert rules.detect_beaconing(analyzer.normalize(pd.DataFrame(rows)), rules.DEFAULT_THRESHOLDS) == []


def test_dns_entropy():
    assert rules.shannon_entropy("aaaa") == 0
    assert rules.shannon_entropy("a1b2c3d4e5f60718") > 3.5


def test_normalize_errors():
    with pytest.raises(analyzer.FormatError):
        analyzer.normalize(pd.DataFrame({"a": [1]}))
    with pytest.raises(analyzer.FormatError):
        analyzer.normalize(pd.DataFrame({"timestamp": ["xx"], "src_ip": ["1"], "dst_ip": ["2"], "dst_port": [1]}))


def test_cic_ids_format_is_supported():
    cic = pd.DataFrame({
        " Timestamp": ["2017-07-07 03:30:00"], " Source IP": ["192.168.10.5"], " Destination IP": ["8.8.8.8"],
        " Source Port": [50000], " Destination Port": [53], " Protocol": [17], " Flow Duration": [1000000],
        " Total Fwd Packets": [1], " Total Backward Packets": [1], "Total Length of Fwd Packets": [60],
        " Total Length of Bwd Packets": [120], " Packet Length Mean": [90], " Packet Length Std": [30],
        " Flow IAT Mean": [1000], " Flow IAT Std": [0], " SYN Flag Count": [0], " RST Flag Count": [0],
        " Label": ["BENIGN"],
    })
    df = analyzer.normalize(cic)
    assert df.iloc[0]["protocol"] == "UDP" and df.iloc[0]["duration"] == 1.0 and df.iloc[0]["label"] == "BENIGN"

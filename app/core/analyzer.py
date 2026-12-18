"""Tahlil konveyeri (pipeline): yuklash -> normallashtirish -> qoidalar -> ML -> korrelyatsiya."""
import io
import time

import pandas as pd

from . import correlation, ml, response, rules
from .features import ID_COLUMNS, NUMERIC_FEATURES

# CIC-IDS2017 (CICFlowMeter) ustun nomlarini ichki formatga moslashtirish
CIC_MAP = {
    "Timestamp": "timestamp", "Source IP": "src_ip", "Destination IP": "dst_ip",
    "Source Port": "src_port", "Destination Port": "dst_port", "Protocol": "protocol",
    "Flow Duration": "duration", "Total Fwd Packets": "fwd_packets", "Total Backward Packets": "bwd_packets",
    "Total Length of Fwd Packets": "fwd_bytes", "Total Length of Bwd Packets": "bwd_bytes",
    "Packet Length Mean": "pkt_len_mean", "Packet Length Std": "pkt_len_std",
    "Flow IAT Mean": "iat_mean", "Flow IAT Std": "iat_std",
    "SYN Flag Count": "syn_count", "RST Flag Count": "rst_count", "Label": "label",
}


class FormatError(ValueError):
    pass


# O'quv datasetlarida sinf belgisi ustuni turlicha nomlanadi (CIC-IDS2017: " Label", UNSW-NB15: "attack_cat" ...)
LABEL_COLUMNS = ("label", "attack_cat", "class", "attack_type", "attack", "category", "target", "traffic_type")


def read_csv_any(source) -> pd.DataFrame:
    """CSV faylni turli manbalardan ishonchli o'qish.

    * Excel (o'zbek/rus Windows) ustunlarni ';' bilan ajratadi - ajratuvchi avtomatik aniqlanadi;
    * UTF-8 BOM va Windows-1251 kodlashlari qo'llab-quvvatlanadi.
    """
    raw = source.read() if hasattr(source, "read") else open(source, "rb").read()
    if not raw.strip():
        raise FormatError("Fayl bo'sh.")
    for enc in ("utf-8-sig", "cp1251", "latin-1"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    first = text.lstrip().split("\n", 1)[0]
    sep = max((",", ";", "\t", "|"), key=first.count)
    try:
        df = pd.read_csv(io.StringIO(text), sep=sep, low_memory=False)
    except pd.errors.ParserError as e:
        raise FormatError("CSV fayl tuzilishi buzilgan: qatorlardagi ustunlar soni bir xil emas.") from e
    df.columns = [str(c).strip() for c in df.columns]
    return df


def find_label_column(df: pd.DataFrame):
    """Sinf belgisi ustunini topib, 'label' nomiga keltirish. Topilmasa None qaytaradi."""
    lower = {c.lower(): c for c in df.columns}
    for name in LABEL_COLUMNS:
        if name in lower:
            col = lower[name]
            # UNSW-NB15'da 'label' (0/1) va 'attack_cat' (hujum turi) ikkalasi bor - hujum turi afzal
            if name == "label" and "attack_cat" in lower:
                continue
            out = df.drop(columns=[c for c in df.columns if c.lower() == "label" and c != col])
            return out.rename(columns={col: "label"})
    return None


def normalize(df: pd.DataFrame, training=False) -> pd.DataFrame:
    """Turli manbalardagi oqim jadvallarini yagona ichki formatga keltirish.

    training=True bo'lsa identifikatsiya ustunlari (vaqt, IP) majburiy emas -
    masalan, CIC-IDS2017 "MachineLearningCSV" versiyasida ular mavjud emas.
    """
    df = df.rename(columns=lambda c: c.strip())
    if "Flow Duration" in df.columns:
        df = df.rename(columns=CIC_MAP)
        df["duration"] = df["duration"].astype(float) / 1e6       # mikrosoniya -> soniya
        df["iat_mean"] = df["iat_mean"].astype(float) / 1e3       # mks -> ms
        df["iat_std"] = df["iat_std"].astype(float) / 1e3
        if "protocol" in df.columns:
            df["protocol"] = df["protocol"].map({6: "TCP", 17: "UDP", 1: "ICMP"}).fillna("OTHER")
    if training:
        df = df.replace([float("inf"), float("-inf")], 0)
        for c in ("timestamp", "src_ip", "dst_ip"):
            if c not in df.columns:
                df[c] = "1970-01-01 00:00:00" if c == "timestamp" else "0.0.0.0"
        if "dst_port" not in df.columns:
            df["dst_port"] = 0
    required = {"timestamp", "src_ip", "dst_ip", "dst_port"}
    missing = required - set(df.columns)
    if missing:
        raise FormatError("Faylda majburiy ustunlar yo'q: " + ", ".join(sorted(missing)))
    for c in ID_COLUMNS:
        if c not in df.columns:
            df[c] = "" if c not in ("src_port", "dst_port") else 0
    for c in NUMERIC_FEATURES:
        df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0) if c in df.columns else 0.0
    for c in ("dns_query", "tls_sni", "http_host", "ja3", "protocol"):
        df[c] = df[c].fillna("").astype(str)
    df["dst_port"] = pd.to_numeric(df["dst_port"], errors="coerce").fillna(0).astype(int)
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", dayfirst=False)
    df = df.dropna(subset=["timestamp"]).sort_values("timestamp", kind="stable").reset_index(drop=True)
    if df.empty:
        raise FormatError("Faylda to'g'ri vaqt belgisiga ega birorta ham oqim topilmadi.")
    df["timestamp"] = df["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S.%f").str[:-3]
    return df


def _bucket(ts: pd.Series):
    """Grafik uchun vaqt oralig'ini kuzatuv davriga mos tanlash (≈150 ustundan oshmasligi uchun)."""
    span = (ts.max() - ts.min()).total_seconds()
    for freq, sec in (("1min", 60), ("5min", 300), ("10min", 600), ("30min", 1800), ("1h", 3600), ("6h", 21600)):
        if span / sec <= 150:
            return freq
    return "1D"


def analyze(df: pd.DataFrame, iocs=None, thresholds=None, use_ml=True):
    t = time.time()
    df = normalize(df)
    total_flows = len(df)
    df, allowed = rules.apply_allowlist(df, iocs)
    if df.empty:
        raise FormatError("Ishonchli ro'yxat filtridan so'ng tahlil qilinadigan oqim qolmadi.")
    th = {**rules.DEFAULT_THRESHOLDS, **(thresholds or {})}
    alerts = rules.run_all(df, iocs=iocs, thresholds=th)
    t_rules = time.time() - t

    pred = ml.predict(df) if use_ml else None
    if pred is not None:
        alerts += ml.ml_alerts(df, pred, min_conf=th["ml_min_conf"])
    for a in alerts:
        a["first_seen"], a["last_seen"] = str(a["first_seen"])[:19], str(a["last_seen"])[:19]

    incidents = correlation.correlate(alerts)
    blocks = response.block_rules(alerts)

    proto = df["protocol"].value_counts().to_dict()
    ts = pd.to_datetime(df["timestamp"])
    freq = _bucket(ts)
    timeline = ts.dt.floor(freq).value_counts().sort_index()
    timeline = timeline.reindex(pd.date_range(timeline.index.min(), timeline.index.max(), freq=freq), fill_value=0)
    alert_ts = pd.to_datetime(pd.Series([a["first_seen"] for a in alerts], dtype="object"))
    alert_tl = alert_ts.dt.floor(freq).value_counts() if len(alerts) else pd.Series(dtype=int)
    multi_day = ts.dt.date.nunique() > 1
    fmt = "%d.%m %H:%M" if multi_day else "%H:%M"
    top_talkers = (df.assign(b=df["fwd_bytes"] + df["bwd_bytes"]).groupby("src_ip")["b"].sum()
                   .sort_values(ascending=False).head(8))

    summary = {
        "flows": int(total_flows),
        "allowlisted": allowed,
        "hosts": int(pd.concat([df["src_ip"], df["dst_ip"]]).nunique()),
        "internal_hosts": int(df["src_ip"].nunique()),
        "bytes": float((df["fwd_bytes"] + df["bwd_bytes"]).sum()),
        "period": [df["timestamp"].min()[:19], df["timestamp"].max()[:19]],
        "protocols": {str(k): int(v) for k, v in proto.items()},
        "top_ports": {str(k): int(v) for k, v in df["dst_port"].value_counts().head(8).items()},
        "top_talkers": {k: float(v) for k, v in top_talkers.items()},
        "timeline": {
            "labels": [x.strftime(fmt) for x in timeline.index],
            "bucket": freq,
            "flows": [int(v) for v in timeline.values],
            "alerts": [int(alert_tl.get(x, 0)) for x in timeline.index],
        },
        "ml_used": pred is not None,
        "anomalies": int(pred["anomaly"].sum()) if pred is not None else 0,
        "rule_alerts": sum(a["source"] == "rule" for a in alerts),
        "ml_alerts": sum(a["source"] == "ml" for a in alerts),
        "elapsed": round(time.time() - t, 2),
        "elapsed_rules": round(t_rules, 2),
    }
    if "label" in df.columns:
        summary["ground_truth"] = {str(k): int(v) for k, v in df["label"].value_counts().items()}
    return {"summary": summary, "alerts": alerts, "incidents": incidents, "blocks": blocks}

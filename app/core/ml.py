"""Sun'iy intellekt moduli.

Ikki modelli gibrid yondashuv:
  * RandomForestClassifier - ma'lum hujum toifalarini klassifikatsiya qiladi
    (supervised, belgilangan dataset asosida);
  * IsolationForest - faqat normal trafikda o'qitiladi va noma'lum (zero-day)
    anomaliyalarni aniqlaydi (unsupervised).
"""
import json
import os
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from .features import NUMERIC_FEATURES

MODEL_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "models")
MODEL_PATH = os.path.join(MODEL_DIR, "apt_models.joblib")
METRICS_PATH = os.path.join(MODEL_DIR, "metrics.json")


# CIC-IDS2017 / CSE-CIC-IDS2018 belgilarini tizim toifalariga moslashtirish.
# Mos kelmaydigan hujum turlari (DDoS, veb-hujumlar va h.k.) APT modeli doirasidan tashqarida.
EXTERNAL_LABELS = {
    # CIC-IDS2017 / CSE-CIC-IDS2018
    "BENIGN": "BENIGN", "PORTSCAN": "RECON", "BOT": "C2_BEACON", "INFILTRATION": "LATERAL",
    "INFILTERATION": "LATERAL", "SSH-PATATOR": "LATERAL", "FTP-PATATOR": "LATERAL",
    "SSH-BRUTEFORCE": "LATERAL", "FTP-BRUTEFORCE": "LATERAL",
    # UNSW-NB15 (attack_cat), NSL-KDD va umumiy nomlar
    "NORMAL": "BENIGN", "NORMAL TRAFFIC": "BENIGN", "CLEAN": "BENIGN", "LEGITIMATE": "BENIGN",
    "RECONNAISSANCE": "RECON", "PORT SCAN": "RECON", "SCAN": "RECON", "PROBE": "RECON", "PORTSWEEP": "RECON",
    "IPSWEEP": "RECON", "NMAP": "RECON", "SATAN": "RECON",
    "BACKDOOR": "C2_BEACON", "BACKDOORS": "C2_BEACON", "BOTNET": "C2_BEACON", "C2": "C2_BEACON", "C&C": "C2_BEACON",
    "DNS TUNNEL": "DNS_TUNNEL", "DNS-TUNNEL": "DNS_TUNNEL", "DNS_TUNNELING": "DNS_TUNNEL", "TUNNEL": "DNS_TUNNEL",
    "LATERAL MOVEMENT": "LATERAL", "LATERAL_MOVEMENT": "LATERAL",
    "EXFILTRATION": "EXFIL", "DATA EXFILTRATION": "EXFIL", "DATA_EXFILTRATION": "EXFIL",
}
VALID_LABELS = {"BENIGN", "RECON", "C2_BEACON", "DNS_TUNNEL", "LATERAL", "EXFIL"}


def map_labels(df):
    lab = df["label"].astype(str).str.strip().str.upper()
    lab = lab.map(lambda x: x if x in VALID_LABELS else EXTERNAL_LABELS.get(x))
    out = df.assign(label=lab).dropna(subset=["label"])
    return out


def train_baseline(df, seed=42):
    """Tarmoqqa moslashtirish: Isolation Forest'ni tashkilotning o'z normal trafigida qayta o'qitish.

    Har bir tarmoqning "normal" holati turlicha (portlar, hajmlar, xizmatlar). Belgisiz, toza deb
    hisoblangan trafik namunasi asosida anomaliya modeli shu tarmoqqa moslashtiriladi; Random Forest
    tasniflagichi o'zgarmaydi.
    """
    if not os.path.exists(MODEL_PATH):
        raise ValueError("Avval asosiy modelni o'qiting (standart dataset bilan).")
    if len(df) < 200:
        raise ValueError(f"Moslashtirish uchun kamida 200 ta oqim kerak, faylda {len(df)} ta.")
    t = time.time()
    m = joblib.load(MODEL_PATH)
    X = _prepare(df)[m["columns"]]
    scaler = StandardScaler().fit(X)
    iso = IsolationForest(n_estimators=200, contamination=0.01, random_state=seed).fit(scaler.transform(X))
    flagged = int((iso.predict(scaler.transform(X)) == -1).sum())
    m.update(iso=iso, scaler=scaler)
    joblib.dump(m, MODEL_PATH)
    metrics = load_metrics() or {}
    metrics["baseline"] = {"trained_at": time.strftime("%Y-%m-%d %H:%M:%S"), "flows": int(len(df)),
                           "hosts": int(df["src_ip"].nunique()), "flagged": flagged,
                           "seconds": round(time.time() - t, 2)}
    with open(METRICS_PATH, "w", encoding="utf-8") as f:
        json.dump(metrics, f, ensure_ascii=False, indent=2, default=float)
    return metrics["baseline"]


def _prepare(df):
    X = df[NUMERIC_FEATURES].astype(float).copy()
    # Og'ir taqsimotli hajm xususiyatlarini logarifmlash
    for c in ["fwd_bytes", "bwd_bytes", "fwd_packets", "bwd_packets", "duration", "iat_mean", "iat_std"]:
        X[c] = np.log1p(X[c].clip(lower=0))
    X["bytes_ratio"] = np.log1p(df["fwd_bytes"].astype(float)) - np.log1p(df["bwd_bytes"].astype(float))
    X["dns_label_len"] = df["dns_query"].astype(str).str.split(".").str[0].str.len()
    return X.fillna(0)


def train(df, test_size=0.3, seed=42):
    t = time.time()
    original = df["label"].astype(str).str.strip().value_counts()
    df = map_labels(df)
    counts = df["label"].value_counts()
    if counts.get("BENIGN", 0) < 50 or len(counts) < 2:
        found = ", ".join(f"{k} ({v})" for k, v in original.head(8).items())
        raise ValueError(
            "O'qitish uchun kamida 50 ta normal (BENIGN) oqim va yana bitta hujum toifasi kerak. "
            f"Fayldagi belgilar: {found}. Tizim toifalari: BENIGN, RECON, C2_BEACON, DNS_TUNNEL, LATERAL, EXFIL "
            "(CIC-IDS2017 va UNSW-NB15 nomlari avtomatik moslashtiriladi).")
    df = df[df["label"].isin(counts[counts >= 5].index)]  # stratifikatsiya uchun har toifada >= 5 namuna
    X, y = _prepare(df), df["label"]
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=test_size, random_state=seed, stratify=y)

    rf = RandomForestClassifier(n_estimators=200, max_depth=18, class_weight="balanced",
                                random_state=seed, n_jobs=-1)
    rf.fit(X_tr, y_tr)
    pred = rf.predict(X_te)

    scaler = StandardScaler().fit(X_tr[y_tr == "BENIGN"])
    iso = IsolationForest(n_estimators=200, contamination=0.01, random_state=seed)
    iso.fit(scaler.transform(X_tr[y_tr == "BENIGN"]))
    iso_pred = iso.predict(scaler.transform(X_te))  # -1 = anomaliya
    y_bin = (y_te != "BENIGN").astype(int)
    iso_bin = (iso_pred == -1).astype(int)

    labels = sorted(y.unique())
    metrics = {
        "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "train_seconds": round(time.time() - t, 2),
        "samples": {"train": int(len(X_tr)), "test": int(len(X_te)), "total": int(len(X))},
        "class_distribution": {k: int(v) for k, v in y.value_counts().items()},
        "rf": {
            "accuracy": accuracy_score(y_te, pred),
            "precision": precision_score(y_te, pred, average="macro", zero_division=0),
            "recall": recall_score(y_te, pred, average="macro", zero_division=0),
            "f1": f1_score(y_te, pred, average="macro", zero_division=0),
            "labels": labels,
            "confusion": confusion_matrix(y_te, pred, labels=labels).tolist(),
            "report": classification_report(y_te, pred, output_dict=True, zero_division=0),
        },
        "iso": {
            "accuracy": accuracy_score(y_bin, iso_bin),
            "precision": precision_score(y_bin, iso_bin, zero_division=0),
            "recall": recall_score(y_bin, iso_bin, zero_division=0),
            "f1": f1_score(y_bin, iso_bin, zero_division=0),
            "confusion": confusion_matrix(y_bin, iso_bin, labels=[0, 1]).tolist(),
        },
        "feature_importance": sorted(
            [{"feature": f, "importance": float(i)} for f, i in zip(X.columns, rf.feature_importances_)],
            key=lambda d: -d["importance"]),
    }
    os.makedirs(MODEL_DIR, exist_ok=True)
    joblib.dump({"rf": rf, "iso": iso, "scaler": scaler, "columns": list(X.columns)}, MODEL_PATH)
    with open(METRICS_PATH, "w", encoding="utf-8") as f:
        json.dump(metrics, f, ensure_ascii=False, indent=2, default=float)
    return metrics


def load_metrics():
    if not os.path.exists(METRICS_PATH):
        return None
    with open(METRICS_PATH, encoding="utf-8") as f:
        return json.load(f)


def predict(df):
    """Har bir oqim uchun bashorat: ml_label, ml_conf, anomaly."""
    if not os.path.exists(MODEL_PATH):
        return None
    m = joblib.load(MODEL_PATH)
    X = _prepare(df)[m["columns"]]
    proba = m["rf"].predict_proba(X)
    idx = proba.argmax(1)
    out = pd.DataFrame({
        "ml_label": m["rf"].classes_[idx],
        "ml_conf": proba.max(1),
        "anomaly": m["iso"].predict(m["scaler"].transform(X)) == -1,
        "anomaly_score": -m["iso"].score_samples(m["scaler"].transform(X)),
    }, index=df.index)
    return out


def ml_alerts(df, pred, min_conf=0.7, min_flows=3):
    """ML bashoratlarini (src, dst, toifa) bo'yicha guruhlab ogohlantirishga aylantirish."""
    from .features import KILL_CHAIN, SEVERITY
    alerts = []
    d = df.join(pred)
    hits = d[(d["ml_label"] != "BENIGN") & (d["ml_conf"] >= min_conf)]
    group_dst = lambda r: r["dst_ip"] if r["ml_label"] not in ("LATERAL", "RECON") else "*"
    if not hits.empty:
        hits = hits.assign(_dst=hits.apply(group_dst, axis=1))
        for (src, dst, lab), g in hits.groupby(["src_ip", "_dst", "ml_label"]):
            if len(g) < min_flows:
                continue
            kc = KILL_CHAIN[lab]
            dst_txt = dst if dst != "*" else f"{g['dst_ip'].nunique()} ta manzil"
            alerts.append({
                "rule": "ML-RF Random Forest", "category": lab, "severity": SEVERITY[lab],
                "src_ip": src, "dst_ip": dst_txt, "first_seen": g["timestamp"].min(), "last_seen": g["timestamp"].max(),
                "score": round(float(g["ml_conf"].mean()), 3), "stage": kc["stage"], "stage_name": kc["name"],
                "tactic": kc["tactic"], "technique": kc["technique"],
                "evidence": f"{len(g)} ta oqim '{lab}' deb tasniflandi, o'rtacha ishonch {g['ml_conf'].mean():.1%}",
                "flow_count": int(len(g)), "source": "ml",
            })
    return alerts

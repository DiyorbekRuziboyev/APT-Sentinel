"""Modelni o'qitish sahifasi: turli CSV formatlari, belgi ustunlari va tarmoqqa moslashtirish rejimi."""
import io
import shutil

import pandas as pd
import pytest

from app.core import analyzer, dataset, ml
from tests.test_web import _csrf, client, login  # noqa: F401  (pytest fixture)


@pytest.fixture
def model_copy(tmp_path, monkeypatch):
    """Haqiqiy model fayllarini o'zgartirmaslik uchun vaqtinchalik nusxa bilan ishlash."""
    mp, mt = tmp_path / "m.joblib", tmp_path / "metrics.json"
    shutil.copy(ml.MODEL_PATH, mp)
    shutil.copy(ml.METRICS_PATH, mt)
    monkeypatch.setattr(ml, "MODEL_PATH", str(mp))
    monkeypatch.setattr(ml, "METRICS_PATH", str(mt))
    return mp


def _labeled(n=600, seed=3):
    return dataset.generate(n_benign=n, seed=seed, scenario=True)


def test_read_csv_semicolon_and_bom():
    text = "﻿timestamp;src_ip;dst_ip;dst_port;Label\n2026-01-01 10:00:00;10.0.0.1;8.8.8.8;53;BENIGN\n"
    df = analyzer.read_csv_any(io.BytesIO(text.encode("utf-8")))
    assert list(df.columns) == ["timestamp", "src_ip", "dst_ip", "dst_port", "Label"]
    assert analyzer.find_label_column(df).columns[-1] == "label"


def test_cp1251_csv():
    text = "timestamp,src_ip,dst_ip,dst_port,izoh\n2026-01-01 10:00:00,10.0.0.1,8.8.8.8,53,Тест\n"
    assert analyzer.read_csv_any(io.BytesIO(text.encode("cp1251"))).iloc[0]["izoh"] == "Тест"


def test_unsw_attack_cat_preferred_over_binary_label():
    df = pd.DataFrame({"dur": [1], "label": [1], "attack_cat": ["Reconnaissance"]})
    out = analyzer.find_label_column(df)
    assert list(out.columns) == ["dur", "label"] and out.iloc[0]["label"] == "Reconnaissance"
    assert ml.map_labels(out).iloc[0]["label"] == "RECON"


def test_train_semicolon_excel_csv(client, model_copy):
    login(client)
    data = _labeled().rename(columns={"label": "Label"}).to_csv(index=False, sep=";").encode("utf-8-sig")
    r = client.post("/model", data={"_csrf": _csrf(client), "mode": "labeled", "file": (io.BytesIO(data), "excel.csv")},
                    content_type="multipart/form-data", follow_redirects=True)
    page = r.get_data(as_text=True)
    assert "Model qayta o&#39;qitildi (excel.csv)" in page or "Model qayta o'qitildi (excel.csv)" in page


def test_train_without_label_shows_columns_and_hint(client, model_copy):
    login(client)
    data = _labeled().drop(columns=["label"]).to_csv(index=False).encode()
    r = client.post("/model", data={"_csrf": _csrf(client), "mode": "labeled", "file": (io.BytesIO(data), "flows.csv")},
                    content_type="multipart/form-data", follow_redirects=True)
    page = r.get_data(as_text=True)
    assert "sinf belgisi ustuni topilmadi" in page and "src_ip" in page and "moslashtirish" in page


def test_unknown_labels_explained(client, model_copy):
    login(client)
    df = _labeled()
    df["label"] = "foo"
    r = client.post("/model", data={"_csrf": _csrf(client), "file": (io.BytesIO(df.to_csv(index=False).encode()), "x.csv")},
                    content_type="multipart/form-data", follow_redirects=True)
    assert "Fayldagi belgilar: foo" in r.get_data(as_text=True)


def test_baseline_mode_with_unlabeled_csv(client, model_copy):
    login(client)
    clean = dataset.generate(n_benign=800, seed=21, scenario=False)
    clean = clean[clean["label"] == "BENIGN"].drop(columns=["label"])
    r = client.post("/model", data={"_csrf": _csrf(client), "mode": "baseline",
                                    "file": (io.BytesIO(clean.to_csv(index=False, sep=";").encode()), "normal.csv")},
                    content_type="multipart/form-data", follow_redirects=True)
    page = r.get_data(as_text=True)
    assert "moslashtirildi" in page
    assert ml.load_metrics()["baseline"]["flows"] == len(clean)
    # moslashtirilgan model bilan tahlil ishlashda davom etadi
    assert ml.predict(analyzer.normalize(clean.head(50))) is not None


def test_baseline_rejects_tiny_sample(client, model_copy):
    login(client)
    tiny = dataset.generate(n_benign=50, seed=2, scenario=False).head(20).drop(columns=["label"])
    r = client.post("/model", data={"_csrf": _csrf(client), "mode": "baseline",
                                    "file": (io.BytesIO(tiny.to_csv(index=False).encode()), "t.csv")},
                    content_type="multipart/form-data", follow_redirects=True)
    assert "kamida 200 ta oqim" in r.get_data(as_text=True)


def test_template_download(client):
    login(client)
    r = client.get("/model/template.csv")
    assert r.status_code == 200
    df = pd.read_csv(io.BytesIO(r.data))
    assert "label" in df.columns and df["label"].nunique() >= 5


def test_analysis_accepts_semicolon_csv(client):
    login(client)
    data = dataset.generate(n_benign=400, seed=8, scenario=False).to_csv(index=False, sep=";").encode()
    r = client.post("/analyses", data={"_csrf": _csrf(client), "name": "excel",
                                       "file": (io.BytesIO(data), "excel.csv")}, content_type="multipart/form-data")
    assert r.status_code == 302 and "/analysis/" in r.location

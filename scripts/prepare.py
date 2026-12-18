"""Namunaviy datasetlarni yaratish va ML modelni o'qitish.

Ishga tushirish:  python scripts/prepare.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app.core import dataset, ml  # noqa: E402

DATA = os.path.join(ROOT, "data")


def main():
    os.makedirs(DATA, exist_ok=True)
    print("[1/3] O'quv dataseti yaratilmoqda...")
    import pandas as pd
    # Turli tasodifiy holatlardagi bir nechta tarmoq profillarini birlashtirish
    train_df = pd.concat([dataset.generate(n_benign=5000, seed=s, scenario=(s % 2 == 0)) for s in range(100, 106)],
                         ignore_index=True)
    train_df.to_csv(os.path.join(DATA, "train_flows.csv"), index=False)
    print(f"      {len(train_df)} ta oqim: {train_df['label'].value_counts().to_dict()}")

    print("[2/3] Namoyish (test) trafigi yaratilmoqda...")
    demo = dataset.generate(n_benign=6000, seed=2026, scenario=True)
    demo.to_csv(os.path.join(DATA, "demo_apt_scenario.csv"), index=False)
    clean = dataset.generate(n_benign=4000, seed=11, scenario=False)
    clean = clean[clean["label"] == "BENIGN"]
    clean.to_csv(os.path.join(DATA, "demo_clean_traffic.csv"), index=False)
    print(f"      demo_apt_scenario.csv: {len(demo)}; demo_clean_traffic.csv: {len(clean)}")

    print("[3/3] Modellar o'qitilmoqda (Random Forest + Isolation Forest)...")
    m = ml.train(train_df)
    print(f"      RF  accuracy={m['rf']['accuracy']:.4f} F1={m['rf']['f1']:.4f}")
    print(f"      ISO accuracy={m['iso']['accuracy']:.4f} F1={m['iso']['f1']:.4f}")
    print("Tayyor.")


if __name__ == "__main__":
    main()

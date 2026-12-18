"""Zeek (Bro) conn.log fayllarini import qilish.

Zeek - korporativ SOC'larda eng keng qo'llaniladigan tarmoq monitoring platformasi.
U trafikni o'zi oqimlarga ajratib, conn.log jurnaliga yozadi. Ushbu modul TSV
(standart) va JSON (json-logs rejimi) formatlarini qo'llab-quvvatlaydi, shu bilan
APT-Sentinel mavjud Zeek infratuzilmasi ustida ishlay oladi.
"""
import io
import json

import pandas as pd

ZEEK_MAP = {
    "ts": "timestamp", "id.orig_h": "src_ip", "id.orig_p": "src_port", "id.resp_h": "dst_ip",
    "id.resp_p": "dst_port", "proto": "protocol", "duration": "duration",
    "orig_pkts": "fwd_packets", "resp_pkts": "bwd_packets", "orig_ip_bytes": "fwd_bytes", "resp_ip_bytes": "bwd_bytes",
}


class ZeekError(ValueError):
    pass


def is_zeek(head: bytes) -> bool:
    return head.startswith(b"#separator") or (head.startswith(b"{") and b'"id.orig_h"' in head[:2048])


def read_conn_log(path) -> pd.DataFrame:
    with open(path, "rb") as f:
        raw = f.read()
    if raw.startswith(b"#separator"):
        lines = raw.decode("utf-8", "replace").splitlines()
        sep = lines[0].split(" ", 1)[1].encode().decode("unicode_escape")
        if len(sep) != 1:
            raise ZeekError("Zeek jurnalidagi ajratgich noto'g'ri.")
        fields = next((l.split(sep)[1:] for l in lines if l.startswith("#fields")), None)
        if not fields:
            raise ZeekError("Zeek jurnalida #fields sarlavhasi topilmadi.")
        body = "\n".join(l for l in lines if l and not l.startswith("#"))
        df = pd.read_csv(io.StringIO(body), sep=sep, names=fields, na_values=["-", "(empty)"], low_memory=False)
    else:
        rows = []
        for line in raw.decode("utf-8", "replace").splitlines():
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError as e:
                    raise ZeekError("Zeek JSON jurnalida buzilgan qator bor.") from e
        df = pd.DataFrame(rows)
    missing = {"ts", "id.orig_h", "id.resp_h", "id.resp_p"} - set(df.columns)
    if missing:
        raise ZeekError("Bu conn.log emas: ustunlar yo'q - " + ", ".join(sorted(missing)))
    df = df.rename(columns=ZEEK_MAP)
    df["timestamp"] = pd.to_datetime(pd.to_numeric(df["timestamp"], errors="coerce"), unit="s")
    df["protocol"] = df["protocol"].astype(str).str.upper()
    for c in ("duration", "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes"):
        df[c] = pd.to_numeric(df.get(c), errors="coerce").fillna(0)
    if "conn_state" in df.columns:          # javobsiz SYN (S0) yoki rad etilgan (REJ) ulanishlar
        st = df["conn_state"].astype(str)
        df["syn_count"] = 1
        df["rst_count"] = st.isin(["REJ", "RSTO", "RSTR", "RSTOS0", "RSTRH"]).astype(int)
    return df

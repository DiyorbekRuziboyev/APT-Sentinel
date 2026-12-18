"""Veb-interfeys marshrutlari (routes)."""
import functools
import math
import hmac
import io
import json
import os
import secrets
import time

import pandas as pd
from flask import (Blueprint, abort, current_app, flash, g, jsonify, redirect, render_template,
                   request, send_file, session, url_for)
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from .core import analyzer, dataset, ml, pcap, response, rules, zeek
from .core.features import KILL_CHAIN, LABELS
from .db import audit, get_db, save_analysis

bp = Blueprint("main", __name__)

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
STATUS = {"new": "Yangi", "investigating": "Tekshirilmoqda", "resolved": "Bartaraf etildi",
          "false_positive": "Yolg'on signal"}
LOGIN_ATTEMPTS = {}
DEFAULT_CREDENTIALS = (("admin", "Admin@2026"), ("analyst", "Analyst@2026"))
ALLOWED_EXT = {".csv", ".pcap", ".pcapng", ".cap", ".log", ".json"}
IOC_TYPES = {"ip": "Zararli IP", "domain": "Zararli domen", "ja3": "Zararli JA3",
             "allow_ip": "Ishonchli IP", "allow_domain": "Ishonchli domen"}
_JA3 = __import__("re").compile(r"^[0-9a-f]{32}$")


def _valid_ioc(t, v):
    if t in ("ip", "allow_ip"):
        return response.valid_ip(v)
    if t == "ja3":
        return bool(_JA3.match(v))
    return response.valid_domain(v)


def _guess_ioc_type(v):
    return "ip" if response.valid_ip(v) else "ja3" if _JA3.match(v) else "domain" if response.valid_domain(v) else None


def register_filters(app):
    @app.template_filter("bytes")
    def _bytes(n):
        n = float(n or 0)
        for u in ["B", "KB", "MB", "GB", "TB"]:
            if n < 1024:
                return f"{n:.1f} {u}"
            n /= 1024
        return f"{n:.1f} PB"

    @app.template_filter("num")
    def _num(n):
        return f"{int(n or 0):,}".replace(",", " ")

    @app.context_processor
    def _ctx():
        default_pw = bool(g.get("user")) and session.get("default_pw", False)
        extra = {}
        if g.get("user") is not None:
            extra = {"nav_new_alerts": get_db().execute("SELECT COUNT(*) FROM alerts WHERE status='new'").fetchone()[0],
                     "model_ready": os.path.exists(ml.MODEL_PATH)}
        return {**extra,"STATUS": STATUS, "LABELS": LABELS, "KILL_CHAIN": KILL_CHAIN, "csrf_token": _csrf_token,
                "default_password": default_pw, "csp_nonce": g.get("csp_nonce", "")}


# ---------------------------------------------------------------- xavfsizlik

SESSION_IDLE = 30 * 60            # faolsizlikdan so'ng sessiya tugashi, soniya
SESSION_ABSOLUTE = 12 * 3600      # sessiyaning maksimal davomiyligi, soniya
LOCK_WINDOW, LOCK_MAX_IP, LOCK_MAX_USER = 300, 10, 5
# Mavjud bo'lmagan foydalanuvchi uchun ham xesh tekshiriladi - javob vaqti orqali
# loginlarni aniqlab bo'lmasligi uchun (username enumeration himoyasi).
_DUMMY_HASH = generate_password_hash(secrets.token_hex(16))


def _csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


@bp.before_app_request
def _load_user_and_csrf():
    g.csp_nonce = secrets.token_urlsafe(16)
    g.user = None
    uid = session.get("uid")
    if uid:
        now = time.time()
        if now - session.get("seen", 0) > SESSION_IDLE or now - session.get("born", 0) > SESSION_ABSOLUTE:
            session.clear()
            flash("Sessiya muddati tugadi. Qayta kiring.", "warning")
        else:
            g.user = get_db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if g.user is None or session.get("pv") != g.user["password_hash"][-16:]:   # o'chirilgan yoki paroli o'zgargan
                g.user = None
                session.clear()
            else:
                session["seen"] = now
    if request.method == "GET":
        _csrf_token()
    elif request.method == "POST":
        token = request.form.get("_csrf") or request.headers.get("X-CSRF-Token") or ""
        if not hmac.compare_digest(token, session.get("_csrf", "")) or not token:
            abort(400, "CSRF token noto'g'ri")


@bp.after_app_request
def _security_headers(resp):
    h = resp.headers
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "same-origin"
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    h["Cross-Origin-Opener-Policy"] = "same-origin"
    h["Content-Security-Policy"] = (
        f"default-src 'self'; script-src 'self' 'nonce-{g.get('csp_nonce', '')}'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'")
    if request.is_secure:
        h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if g.get("user") is not None and not request.path.startswith("/static/"):
        h["Cache-Control"] = "no-store"
    return resp


def login_required(view):
    @functools.wraps(view)
    def wrapped(*a, **kw):
        if g.user is None:
            return redirect(url_for("main.login", next=request.path))
        return view(*a, **kw)
    return wrapped


def admin_required(view):
    @functools.wraps(view)
    @login_required
    def wrapped(*a, **kw):
        if g.user["role"] != "admin":
            abort(403)
        return view(*a, **kw)
    return wrapped


def _recent(key):
    now = time.time()
    tries = [t for t in LOGIN_ATTEMPTS.get(key, []) if now - t < LOCK_WINDOW]
    if tries:
        LOGIN_ATTEMPTS[key] = tries
    else:
        LOGIN_ATTEMPTS.pop(key, None)
    return tries


def _safe_next(nxt):
    """Faqat shu sayt ichidagi nisbiy manzillarga yo'naltirish (open redirect himoyasi)."""
    from urllib.parse import urlsplit
    if not nxt or not nxt.startswith("/") or nxt.startswith("//") or "\\" in nxt:
        return None
    parts = urlsplit(nxt)
    return nxt if not parts.scheme and not parts.netloc else None


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None and request.method == "GET":
        return redirect(url_for("main.dashboard"))
    if request.method == "POST":
        if len(LOGIN_ATTEMPTS) > 10000:     # xotirani to'ldirish hujumidan himoya
            for k in list(LOGIN_ATTEMPTS):
                _recent(k)
        ip = request.remote_addr or "?"
        username = request.form.get("username", "")[:64]
        password = request.form.get("password", "")[:256]
        if len(_recent(ip)) >= LOCK_MAX_IP or len(_recent("u:" + username.lower())) >= LOCK_MAX_USER:
            flash("Juda ko'p muvaffaqiyatsiz urinish. 5 daqiqadan so'ng qayta urinib ko'ring.", "danger")
            return render_template("login.html"), 429
        u = get_db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        ok = check_password_hash(u["password_hash"] if u else _DUMMY_HASH, password) and u is not None
        if ok:
            session.clear()
            now = time.time()
            session.update(uid=u["id"], born=now, seen=now, pv=u["password_hash"][-16:],
                           default_pw=(u["username"], password) in DEFAULT_CREDENTIALS)
            _csrf_token()
            LOGIN_ATTEMPTS.pop(ip, None)
            LOGIN_ATTEMPTS.pop("u:" + username.lower(), None)
            g.user = u
            audit(u["id"], "login", f"IP {ip}")
            return redirect(_safe_next(request.args.get("next", "")) or url_for("main.dashboard"))
        for key in (ip, "u:" + username.lower()):
            LOGIN_ATTEMPTS[key] = _recent(key) + [time.time()]
        get_db().execute("INSERT INTO audit_log(user_id,action,details) VALUES (?,?,?)",
                         (u["id"] if u else None, "login_failed", f"IP {ip}, login '{username}'"))
        get_db().commit()
        flash("Login yoki parol noto'g'ri.", "danger")
    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
def logout():
    if g.user:
        audit(g.user["id"], "logout")
    session.clear()
    return redirect(url_for("main.login"))


# ---------------------------------------------------------------- yordamchi

def _iocs():
    return [dict(r) for r in get_db().execute("SELECT type,value,description FROM iocs")]


def _thresholds():
    row = get_db().execute("SELECT value FROM settings WHERE key='thresholds'").fetchone()
    return {**rules.DEFAULT_THRESHOLDS, **(json.loads(row["value"]) if row else {})}


def _run_and_save(df, name, filename, stored_path=None):
    result = analyzer.analyze(df, iocs=_iocs(), thresholds=_thresholds())
    aid = save_analysis(name[:120], filename, g.user["id"], result, stored_path)
    audit(g.user["id"], "analysis", f"#{aid} {name}: {result['summary']['flows']} oqim, {len(result['alerts'])} ogohlantirish")
    return aid


def _load_uploaded_traffic(f, allowed=ALLOWED_EXT):
    """Yuklangan trafik faylini (PCAP, Zeek conn.log, CSV) oqimlar jadvaliga aylantirish.

    Qaytaradi: (DataFrame, saqlangan fayl yo'li, foydalanuvchiga xabar yoki None).
    """
    fn = secure_filename(f.filename) or "upload"
    ext = os.path.splitext(fn)[1].lower()
    if ext not in allowed:
        raise analyzer.FormatError("Qo'llab-quvvatlanadigan formatlar: " +
                                   ", ".join(sorted(e[1:].upper() for e in allowed)) + ".")
    # Bir soniyada bir xil nomli ikki fayl yuklansa, bir-birini almashtirmasligi uchun tasodifiy qo'shimcha
    path = os.path.join(current_app.config["UPLOAD_DIR"], f"{int(time.time())}_{secrets.token_hex(3)}_{fn}")
    f.save(path)
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
        if zeek.is_zeek(head):
            df = zeek.read_conn_log(path)
            return df, path, f"Zeek conn.log jurnalidan {len(df):,} ta oqim import qilindi.".replace(",", " ")
        if ext == ".csv":
            return analyzer.read_csv_any(path), path, None
        if ext in (".log", ".json"):
            raise zeek.ZeekError("Fayl Zeek conn.log formatida emas.")
        df, n_packets = pcap.extract_flows(path)
        df.to_csv(path + ".flows.csv", index=False)
        return df, path, f"PCAP fayldan {n_packets:,} paket o'qildi va {len(df):,} ta oqim ajratildi.".replace(",", " ")
    except Exception:
        _discard_upload(path)
        raise


def _discard_upload(path):
    """Muvaffaqiyatsiz yakunlangan tahlilning yuklangan faylini (va undan olingan oqimlar jadvalini) o'chirish."""
    for p in (path, path + ".flows.csv") if path else ():
        try:
            if os.path.isfile(p):
                os.remove(p)
        except OSError:
            current_app.logger.warning("Faylni o'chirib bo'lmadi: %s", p)


def _analysis_or_404(aid):
    a = get_db().execute("SELECT * FROM analyses WHERE id=?", (aid,)).fetchone()
    if not a:
        abort(404)
    return a


# ---------------------------------------------------------------- sahifalar

@bp.route("/")
@login_required
def dashboard():
    db = get_db()
    last = db.execute("SELECT * FROM analyses ORDER BY id DESC LIMIT 1").fetchone()
    stats = db.execute("""SELECT COUNT(*) total,
            SUM(severity='critical') critical, SUM(severity='high') high,
            SUM(severity='medium') medium, SUM(status='new') new_cnt,
            SUM(status='resolved') resolved FROM alerts""").fetchone()
    totals = db.execute("SELECT COUNT(*) n, COALESCE(SUM(flows),0) flows FROM analyses").fetchone()
    apt = db.execute("SELECT COUNT(*) FROM incidents WHERE is_apt=1").fetchone()[0]
    by_cat = db.execute("SELECT category, COUNT(*) c FROM alerts GROUP BY category").fetchall()
    summary = json.loads(last["summary_json"]) if last else None
    incidents = [json.loads(r["data_json"]) | {"id": r["id"]} for r in
                 db.execute("SELECT * FROM incidents ORDER BY risk DESC, id DESC LIMIT 6")]
    recent = db.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 8").fetchall()
    return render_template("dashboard.html", last=last, stats=stats, totals=totals, apt=apt,
                           by_cat={r["category"]: r["c"] for r in by_cat}, incidents=incidents,
                           summary=summary, recent=recent, model=ml.load_metrics())


@bp.route("/analyses", methods=["GET", "POST"])
@login_required
def analyses():
    data_dir = current_app.config["DATA_DIR"]
    if request.method == "POST":
        name = request.form.get("name", "").strip() or "Nomsiz tahlil"
        path = None
        try:
            if request.form.get("demo"):
                fn = os.path.basename(request.form["demo"])
                path = os.path.join(data_dir, fn)
                if not os.path.exists(path):
                    abort(404)
                df = pd.read_csv(path)
                path = None
            else:
                f = request.files.get("file")
                if not f or not f.filename:
                    flash("Fayl tanlanmadi.", "warning")
                    return redirect(url_for("main.analyses"))
                fn = secure_filename(f.filename) or "upload"
                df, path, msg = _load_uploaded_traffic(f)
                if msg:
                    flash(msg, "success")
            aid = _run_and_save(df, name, fn, path)
        except (analyzer.FormatError, pcap.PcapError, zeek.ZeekError) as e:
            _discard_upload(path)
            flash(str(e), "danger")
            return redirect(url_for("main.analyses"))
        except (pd.errors.ParserError, pd.errors.EmptyDataError, UnicodeDecodeError):
            _discard_upload(path)
            flash("Faylni o'qib bo'lmadi: CSV formati buzilgan yoki bo'sh.", "danger")
            return redirect(url_for("main.analyses"))
        except HTTPException:
            raise
        except Exception:
            _discard_upload(path)
            current_app.logger.exception("Tahlil xatosi")
            flash("Faylni qayta ishlashda kutilmagan xatolik yuz berdi. Fayl formati to'g'riligini tekshiring.", "danger")
            return redirect(url_for("main.analyses"))
        flash("Tahlil muvaffaqiyatli yakunlandi.", "success")
        return redirect(url_for("main.analysis", aid=aid))
    rows = get_db().execute("""SELECT a.*, u.full_name FROM analyses a LEFT JOIN users u ON u.id=a.user_id
                               ORDER BY a.id DESC""").fetchall()
    demos = sorted(f for f in os.listdir(data_dir) if f.startswith("demo_") and f.endswith(".csv"))
    return render_template("analyses.html", rows=rows, demos=demos)


@bp.route("/analysis/<int:aid>")
@login_required
def analysis(aid):
    a = _analysis_or_404(aid)
    db = get_db()
    alerts = db.execute("SELECT * FROM alerts WHERE analysis_id=?", (aid,)).fetchall()
    alerts = sorted(alerts, key=lambda r: (SEV_ORDER[r["severity"]], -r["score"]))
    incidents = [json.loads(r["data_json"]) | {"id": r["id"]} for r in
                 db.execute("SELECT * FROM incidents WHERE analysis_id=? ORDER BY risk DESC", (aid,))]
    cats = sorted({r["category"] for r in alerts})
    return render_template("analysis.html", a=a, s=json.loads(a["summary_json"]), alerts=alerts,
                           incidents=incidents, blocks=json.loads(a["blocks_json"]),
                           recs=response.recommendations(cats))


@bp.route("/analysis/<int:aid>/delete", methods=["POST"])
@admin_required
def analysis_delete(aid):
    a = _analysis_or_404(aid)
    upload_dir = os.path.abspath(current_app.config["UPLOAD_DIR"])
    if a["stored_path"]:
        for path in (a["stored_path"], a["stored_path"] + ".flows.csv"):
            if os.path.isfile(path) and os.path.dirname(os.path.abspath(path)) == upload_dir:
                os.remove(path)
    db = get_db()
    db.execute("DELETE FROM analyses WHERE id=?", (aid,))
    db.commit()
    audit(g.user["id"], "delete_analysis", f"#{aid}")
    flash(f"Tahlil #{aid} o'chirildi.", "success")
    return redirect(url_for("main.analyses"))


@bp.route("/incident/<int:iid>")
@login_required
def incident(iid):
    r = get_db().execute("SELECT * FROM incidents WHERE id=?", (iid,)).fetchone()
    if not r:
        abort(404)
    inc = json.loads(r["data_json"])
    alerts = get_db().execute("SELECT * FROM alerts WHERE analysis_id=? AND src_ip=? ORDER BY first_seen",
                              (r["analysis_id"], inc["host"])).fetchall()
    blocks = response.block_rules([dict(x) for x in alerts])
    return render_template("incident.html", r=r, inc=inc, alerts=alerts, blocks=blocks,
                           recs=response.recommendations(inc["categories"]))


@bp.route("/alerts")
@login_required
def alerts():
    q = "SELECT al.*, an.name an_name FROM alerts al JOIN analyses an ON an.id=al.analysis_id WHERE 1=1"
    args = []
    for field in ("severity", "category", "status", "source"):
        v = request.args.get(field)
        if v:
            q += f" AND al.{field}=?"
            args.append(v)
    ip = request.args.get("ip", "").strip()
    if ip:
        q += " AND (al.src_ip LIKE ? OR al.dst_ip LIKE ?)"
        args += [f"%{ip}%", f"%{ip}%"]
    rows = get_db().execute(q + " ORDER BY al.id DESC LIMIT 500", args).fetchall()
    return render_template("alerts.html", rows=rows, f=request.args)


@bp.route("/alert/<int:alid>/status", methods=["POST"])
@login_required
def alert_status(alid):
    st = request.form.get("status")
    if st not in STATUS:
        abort(400)
    db = get_db()
    db.execute("UPDATE alerts SET status=? WHERE id=?", (st, alid))
    db.commit()
    audit(g.user["id"], "alert_status", f"#{alid} -> {st}")
    return redirect(request.referrer or url_for("main.alerts"))


@bp.route("/model", methods=["GET", "POST"])
@login_required
def model():
    if request.method == "POST":
        if g.user["role"] != "admin":
            abort(403)
        mode = request.form.get("mode", "labeled")
        f = request.files.get("file")
        has_file = bool(f and f.filename)
        try:
            if mode == "baseline":
                if not has_file:
                    raise ValueError("tarmog'ingizning normal trafigi yozilgan faylni tanlang (PCAP, Zeek yoki CSV).")
                df, path, _ = _load_uploaded_traffic(f)
                try:
                    info = ml.train_baseline(analyzer.normalize(df))
                finally:
                    _discard_upload(path)   # namuna faqat o'qitish uchun kerak, saqlanmaydi
                audit(g.user["id"], "retrain", f"baseline {secure_filename(f.filename)}: {info['flows']} oqim")
                flash(f"Anomaliya modeli tarmog'ingizga moslashtirildi: {info['flows']:,} ta oqim, {info['hosts']} ta xost. "
                      f"Namunaning o'zida {info['flagged']} ta g'ayrioddiy oqim bor - ularni alohida tahlil qilib "
                      "ko'rish tavsiya etiladi.".replace(",", " "), "success")
                return redirect(url_for("main.model"))
            if has_file:
                if not f.filename.lower().endswith(".csv"):
                    raise ValueError("belgilangan o'quv dataseti CSV formatida bo'lishi kerak. Belgisiz trafik (PCAP, Zeek) "
                                     "uchun \"Tarmog'ingizga moslashtirish\" rejimini tanlang.")
                raw = analyzer.read_csv_any(f)
                labeled = analyzer.find_label_column(raw)
                if labeled is None:
                    cols = ", ".join(raw.columns[:12]) + (" ..." if len(raw.columns) > 12 else "")
                    raise ValueError(
                        "faylda sinf belgisi ustuni topilmadi (label, Label, class, attack_cat ...). "
                        f"Fayldagi ustunlar: {cols}. Agar bu oddiy (belgisiz) normal trafik bo'lsa, "
                        "\"Tarmog'ingizga moslashtirish\" rejimini tanlang. To'g'ri format uchun namunaviy shablonni yuklab oling.")
                df = analyzer.normalize(labeled, training=True)
                source = secure_filename(f.filename)
            else:
                path = os.path.join(current_app.config["DATA_DIR"], "train_flows.csv")
                df = pd.read_csv(path) if os.path.exists(path) else dataset.generate(20000, seed=7, scenario=False)
                source = "train_flows.csv"
            m = ml.train(df)
        except (ValueError, analyzer.FormatError, pcap.PcapError, zeek.ZeekError, pd.errors.ParserError,
                pd.errors.EmptyDataError) as e:
            flash(f"O'qitish amalga oshmadi: {e}", "danger")
            return redirect(url_for("main.model"))
        audit(g.user["id"], "retrain", f"{source}: RF F1={m['rf']['f1']:.4f}")
        flash(f"Model qayta o'qitildi ({source}): Random Forest F1 = {m['rf']['f1']:.4f}", "success")
        return redirect(url_for("main.model"))
    return render_template("model.html", m=ml.load_metrics())


@bp.route("/model/template.csv")
@login_required
def model_template():
    """Belgilangan o'quv dataseti uchun namunaviy shablon (har toifadan bir nechta qator)."""
    path = os.path.join(current_app.config["DATA_DIR"], "train_flows.csv")
    df = pd.read_csv(path) if os.path.exists(path) else dataset.generate(3000, seed=7, scenario=False)
    sample = pd.concat([g.head(300 if lab == "BENIGN" else 40) for lab, g in df.groupby("label")])
    return send_file(io.BytesIO(sample.to_csv(index=False).encode("utf-8")), mimetype="text/csv",
                     download_name="apt_sentinel_oquv_shablon.csv", as_attachment=True)


@bp.route("/iocs", methods=["GET", "POST"])
@login_required
def iocs():
    db = get_db()
    if request.method == "POST":
        # o'chirish va allowlist aniqlashni zaiflashtiradi - faqat administrator
        if g.user["role"] != "admin" and (request.form.get("delete") or request.form.get("type", "").startswith("allow_")):
            abort(403)
        if request.form.get("delete"):
            db.execute("DELETE FROM iocs WHERE id=?", (request.form["delete"],))
            audit(g.user["id"], "ioc_delete", request.form["delete"])
        else:
            t, v = request.form.get("type"), request.form.get("value", "").strip().lower()
            if request.form.get("bulk") is not None:
                return _bulk_import_iocs(request.form.get("bulk", ""), request.form.get("source", "Import")[:60])
            if t not in IOC_TYPES or not _valid_ioc(t, v):
                flash("Indikator noto'g'ri: tanlangan turga mos IP manzil, domen yoki 32 belgili JA3 xeshini kiriting.",
                      "warning")
            else:
                try:
                    db.execute("INSERT INTO iocs(type,value,description,source) VALUES (?,?,?,?)",
                               (t, v, request.form.get("description", "")[:200], request.form.get("source", "Qo'lda")[:60]))
                    audit(g.user["id"], "ioc_add", v)
                    flash("Indikator qo'shildi.", "success")
                except Exception:
                    flash("Bu indikator allaqachon mavjud.", "warning")
        db.commit()
        return redirect(url_for("main.iocs"))
    return render_template("iocs.html", rows=db.execute("SELECT * FROM iocs ORDER BY id DESC").fetchall(), types=IOC_TYPES)


def _bulk_import_iocs(text, source):
    """Matnli tahdid razvedkasi ro'yxatini import qilish (har qatorda bitta indikator).

    abuse.ch Feodo Tracker / SSLBL, URLhaus hostfile, MISP eksportlari kabi keng tarqalgan
    formatlar qo'llab-quvvatlanadi: '#' izohlar, 'IP,port', '127.0.0.1 domen' (hosts) va URL'lar.
    """
    from urllib.parse import urlsplit
    db, added, skipped = get_db(), 0, 0
    for line in text.splitlines()[:50000]:
        line = line.split("#", 1)[0].strip().strip('"')
        if not line:
            continue
        tok = line.replace("\t", " ").replace(";", ",").split(",")[0].split()
        tok = tok[-1] if tok else ""
        if "://" in tok:
            tok = urlsplit(tok).hostname or ""
        tok = tok.lower().rstrip(".")
        if ":" in tok and tok.count(":") == 1:          # ip:port
            tok = tok.split(":")[0]
        t = _guess_ioc_type(tok)
        if not t:
            skipped += 1
            continue
        cur = db.execute("INSERT OR IGNORE INTO iocs(type,value,description,source) VALUES (?,?,?,?)",
                         (t, tok, "Import qilingan indikator", source))
        added += cur.rowcount
    db.commit()
    audit(g.user["id"], "ioc_bulk_import", f"{added} ta qo'shildi, {skipped} ta qator o'tkazib yuborildi")
    flash(f"Import yakunlandi: {added} ta yangi indikator qo'shildi, {skipped} ta qator tanilmadi.", "success")
    return redirect(url_for("main.iocs"))


@bp.route("/analysis/<int:aid>/alerts.<fmt>")
@login_required
def export_alerts(aid, fmt):
    """Ogohlantirishlarni SIEM tizimlariga (Splunk, ELK, Wazuh) uzatish uchun eksport."""
    a = _analysis_or_404(aid)
    rows = [dict(r) for r in get_db().execute("SELECT * FROM alerts WHERE analysis_id=? ORDER BY first_seen", (aid,))]
    audit(g.user["id"], "export", f"#{aid} {fmt}")
    if fmt == "json":
        body = "\n".join(json.dumps({**r, "analysis": a["name"], "product": "APT-Sentinel"}, ensure_ascii=False)
                         for r in rows)
        return send_file(io.BytesIO(body.encode("utf-8")), mimetype="application/x-ndjson",
                         download_name=f"apt_sentinel_alerts_{aid}.jsonl", as_attachment=True)
    if fmt == "csv":
        df = pd.DataFrame(rows)
        # CSV injection (formula) himoyasi: Excel'da =, +, -, @ bilan boshlangan qiymatlar formulaga aylanmasligi uchun
        for c in df.columns:
            df[c] = df[c].map(lambda x: "'" + x if isinstance(x, str) and x[:1] in ("=", "+", "-", "@", "\t", "\r") else x)
        return send_file(io.BytesIO(df.to_csv(index=False).encode("utf-8-sig")), mimetype="text/csv",
                         download_name=f"apt_sentinel_alerts_{aid}.csv", as_attachment=True)
    abort(404)


@bp.route("/settings", methods=["GET", "POST"])
@admin_required
def settings():
    db = get_db()
    if request.method == "POST":
        if request.form.get("reset"):
            db.execute("DELETE FROM settings WHERE key='thresholds'")
            flash("Standart qiymatlar tiklandi.", "success")
        else:
            th, bad, current = {}, [], _thresholds()
            for k, v in rules.DEFAULT_THRESHOLDS.items():
                lo, hi = rules.THRESHOLD_LIMITS[k]
                try:
                    x = float(request.form.get(k, current[k]))
                    if not math.isfinite(x) or not lo <= x <= hi:
                        raise ValueError
                    th[k] = type(v)(x)
                except (ValueError, OverflowError):
                    th[k] = current[k]
                    bad.append(f"{k} ({lo}..{hi})")
            if bad:
                flash("Ruxsat etilgan oraliqdan tashqaridagi qiymatlar o'zgartirilmadi: " + ", ".join(bad), "warning")
            db.execute("INSERT OR REPLACE INTO settings(key,value) VALUES ('thresholds',?)", (json.dumps(th),))
            flash("Sozlamalar saqlandi.", "success")
        audit(g.user["id"], "settings")
        db.commit()
        return redirect(url_for("main.settings"))
    users = db.execute("SELECT id,username,full_name,role,created_at FROM users").fetchall()
    return render_template("settings.html", th=_thresholds(), default=rules.DEFAULT_THRESHOLDS, users=users)


@bp.route("/settings/user", methods=["POST"])
@admin_required
def add_user():
    u, p = request.form.get("username", "").strip(), request.form.get("password", "")
    if len(u) < 3 or len(p) < 8:
        flash("Login kamida 3, parol kamida 8 belgidan iborat bo'lishi kerak.", "warning")
    else:
        try:
            db = get_db()
            db.execute("INSERT INTO users(username,password_hash,full_name,role) VALUES (?,?,?,?)",
                       (u, generate_password_hash(p), request.form.get("full_name", ""),
                        "admin" if request.form.get("role") == "admin" else "analyst"))
            db.commit()
            audit(g.user["id"], "user_add", u)
            flash("Foydalanuvchi qo'shildi.", "success")
        except Exception:
            flash("Bunday login mavjud.", "warning")
    return redirect(url_for("main.settings"))


@bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        old, new, rep = (request.form.get(k, "") for k in ("old", "new", "repeat"))
        if not check_password_hash(g.user["password_hash"], old):
            flash("Joriy parol noto'g'ri.", "danger")
        elif new != rep:
            flash("Yangi parollar mos kelmadi.", "danger")
        elif len(new) < 8 or new.isalpha() or new.isdigit():
            flash("Parol kamida 8 belgidan iborat bo'lib, harf va raqamlarni o'z ichiga olishi kerak.", "warning")
        else:
            db = get_db()
            new_hash = generate_password_hash(new)
            db.execute("UPDATE users SET password_hash=? WHERE id=?", (new_hash, g.user["id"]))
            db.commit()
            session["pv"] = new_hash[-16:]
            session["default_pw"] = False
            audit(g.user["id"], "password_change")
            flash("Parol muvaffaqiyatli o'zgartirildi.", "success")
            return redirect(url_for("main.dashboard"))
    return render_template("profile.html")


@bp.route("/audit")
@admin_required
def audit_log():
    rows = get_db().execute("""SELECT l.*, u.username FROM audit_log l LEFT JOIN users u ON u.id=l.user_id
                               ORDER BY l.id DESC LIMIT 300""").fetchall()
    return render_template("audit.html", rows=rows)


@bp.route("/about")
@login_required
def about():
    return render_template("about.html")


@bp.route("/analysis/<int:aid>/report.pdf")
@login_required
def report(aid):
    from .report import build_pdf
    a = _analysis_or_404(aid)
    db = get_db()
    alerts = sorted(db.execute("SELECT * FROM alerts WHERE analysis_id=?", (aid,)).fetchall(),
                    key=lambda r: (SEV_ORDER[r["severity"]], -r["score"]))
    incidents = [json.loads(r["data_json"]) for r in
                 db.execute("SELECT * FROM incidents WHERE analysis_id=? ORDER BY risk DESC", (aid,))]
    pdf = build_pdf(a, json.loads(a["summary_json"]), alerts, incidents, json.loads(a["blocks_json"]),
                    response.recommendations(sorted({r["category"] for r in alerts})), g.user)
    audit(g.user["id"], "report", f"#{aid}")
    return send_file(io.BytesIO(pdf), mimetype="application/pdf", download_name=f"APT-Sentinel_report_{aid}.pdf")


@bp.route("/analysis/<int:aid>/blocklist.txt")
@login_required
def blocklist(aid):
    b = json.loads(_analysis_or_404(aid)["blocks_json"])
    txt = ("# APT-Sentinel bloklash ro'yxati, tahlil #%d\n\n# Linux iptables\n%s\n\n# Windows Firewall (PowerShell)\n%s\n\n"
           "# DNS sinkhole (Unbound)\n%s\n" % (aid, b["iptables"], b["windows"], b["dns_sinkhole"]))
    return send_file(io.BytesIO(txt.encode("utf-8")), mimetype="text/plain", download_name=f"blocklist_{aid}.txt")


@bp.route("/favicon.ico")
def favicon():
    return redirect(url_for("static", filename="favicon.svg"), code=301)


@bp.route("/healthz")
def healthz():
    return {"status": "ok", "model": os.path.exists(ml.MODEL_PATH)}


@bp.route("/api/analysis/<int:aid>")
@login_required
def api_analysis(aid):
    a = _analysis_or_404(aid)
    alerts = [dict(r) for r in get_db().execute("SELECT * FROM alerts WHERE analysis_id=?", (aid,))]
    return jsonify({"id": aid, "name": a["name"], "summary": json.loads(a["summary_json"]), "alerts": alerts})


@bp.app_errorhandler(400)
@bp.app_errorhandler(403)
@bp.app_errorhandler(404)
@bp.app_errorhandler(405)
@bp.app_errorhandler(413)
def _err(e):
    return render_template("error.html", e=e), e.code


@bp.app_errorhandler(500)
def _err500(e):
    from werkzeug.exceptions import InternalServerError
    return render_template("error.html", e=InternalServerError()), 500

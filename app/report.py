"""Tahlil natijalari bo'yicha PDF hisobot (reportlab)."""
import io
import os
import time
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

FONT, FONT_B = "Helvetica", "Helvetica-Bold"
for reg, bold in [("C:/Windows/Fonts/arial.ttf", "C:/Windows/Fonts/arialbd.ttf"),
                  ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf")]:
    if os.path.exists(reg) and os.path.exists(bold):
        pdfmetrics.registerFont(TTFont("Body", reg))
        pdfmetrics.registerFont(TTFont("Body-Bold", bold))
        FONT, FONT_B = "Body", "Body-Bold"
        break

NAVY = colors.HexColor("#0f2a4a")
SEV_COLOR = {"critical": "#b42318", "high": "#c4320a", "medium": "#b54708", "low": "#475467"}
SEV_UZ = {"critical": "Kritik", "high": "Yuqori", "medium": "O'rta", "low": "Past"}



def _stage_names(timeline):
    """Kill Chain bosqichlari nomlari bosqich tartibida; bitta bosqichdagi turli kanallar (C2, DNS) ham saqlanadi."""
    seen = {}
    for t in sorted(timeline, key=lambda t: t["stage"]):
        seen.setdefault(t["stage_name"], None)
    return ", ".join(seen)

def _styles():
    ss = getSampleStyleSheet()
    base = ParagraphStyle("b", parent=ss["Normal"], fontName=FONT, fontSize=9.5, leading=13)
    return {
        "title": ParagraphStyle("t", parent=base, fontName=FONT_B, fontSize=18, leading=22, textColor=NAVY, alignment=TA_CENTER),
        "sub": ParagraphStyle("s", parent=base, alignment=TA_CENTER, textColor=colors.HexColor("#475467")),
        "h": ParagraphStyle("h", parent=base, fontName=FONT_B, fontSize=12.5, leading=16, textColor=NAVY, spaceBefore=10, spaceAfter=6),
        "b": base,
        "small": ParagraphStyle("sm", parent=base, fontSize=8, leading=10),
        "code": ParagraphStyle("c", parent=base, fontName="Courier", fontSize=7.5, leading=9.5),
    }


def _table(data, widths, header_bg=NAVY):
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, 0), FONT_B), ("FONTNAME", (0, 1), (-1, -1), FONT),
        ("FONTSIZE", (0, 0), (-1, -1), 8), ("BACKGROUND", (0, 0), (-1, 0), header_bg),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d0d5dd")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f7fa")]),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return t


def build_pdf(a, s, alerts, incidents, blocks, recs, user):
    buf = io.BytesIO()
    st = _styles()
    def P(t, k="b", markup=False):
        """Paragraf. Trafikdan kelgan matn (hujumchi nazoratida) har doim ekranlanadi."""
        return Paragraph(str(t) if markup else escape(str(t)), st[k])

    def footer(c, d):
        c.saveState()
        c.setFont(FONT, 7.5)
        c.setFillColor(colors.HexColor("#667085"))
        c.drawString(2 * cm, 1.2 * cm, f"APT-Sentinel | Tahlil #{a['id']} | Maxfiy: faqat xizmat uchun")
        c.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"{d.page}-bet")
        c.restoreState()

    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=1.8 * cm, bottomMargin=2 * cm,
                            title=f"APT-Sentinel hisobot #{a['id']}", author="APT-Sentinel")
    el = [P("APT-SENTINEL", "title"), P("Tarmoq trafigini chuqur tahlil qilish bo'yicha hodisa hisoboti", "sub"),
          Spacer(1, 14)]

    crit = sum(r["severity"] == "critical" for r in alerts)
    apt = sum(i["is_apt"] for i in incidents)
    max_risk = max([i["risk"] for i in incidents], default=0)
    el += [_table([
        ["Parametr", "Qiymat"],
        ["Tahlil nomi", a["name"]], ["Manba fayl", a["filename"] or "-"],
        ["Tahlil sanasi", a["created_at"]], ["Kuzatuv davri", f"{s['period'][0]} - {s['period'][1]}"],
        ["Tahlil qilingan oqimlar", f"{s['flows']:,}".replace(",", " ")], ["Noyob xostlar", s["hosts"]],
        ["Ogohlantirishlar (jami / kritik)", f"{len(alerts)} / {crit}"],
        ["Insidentlar (jami / APT zanjiri)", f"{len(incidents)} / {apt}"],
        ["Maksimal xavf darajasi", f"{max_risk} / 100"], ["Tahlil vaqti", f"{s['elapsed']} soniya"],
        ["Hisobotni tayyorladi", f"{user['full_name']} ({user['username']}), {time.strftime('%Y-%m-%d %H:%M')}"],
    ], [6 * cm, 11 * cm])]

    el.append(P("1. Umumiy xulosa", "h"))
    if apt:
        hosts = ", ".join(i["host"] for i in incidents if i["is_apt"])
        el.append(P(f"Tahlil natijasida <b>{apt}</b> ta xostda ({escape(hosts)}) APT hujumiga xos ko'p bosqichli faollik "
                    f"aniqlandi. Ushbu xostlar zudlik bilan izolyatsiya qilinishi va hodisaga javob berish "
                    f"rejasi ishga tushirilishi tavsiya etiladi.", markup=True))
    elif alerts:
        el.append(P("Alohida shubhali faollik belgilari aniqlandi, biroq to'liq APT zanjiri kuzatilmadi. "
                    "Ogohlantirishlarni tekshirib chiqish tavsiya etiladi."))
    else:
        el.append(P("Tahlil qilingan trafikda tahdid belgilari aniqlanmadi."))

    if incidents:
        el.append(P("2. Insidentlar (xostlar bo'yicha korrelyatsiya)", "h"))
        rows = [["Xost", "Xavf", "Daraja", "Kill Chain bosqichlari", "APT", "Ogoh."]]
        for i in incidents:
            rows.append([i["host"], str(i["risk"]), SEV_UZ.get(i["level"], i["level"]),
                         P(_stage_names(i["timeline"]), "small"),
                         "Ha" if i["is_apt"] else "Yo'q", str(i["alert_count"])])
        el.append(_table(rows, [2.6 * cm, 1.3 * cm, 1.8 * cm, 8 * cm, 1.3 * cm, 1.4 * cm]))

    if alerts:
        el.append(P("3. Ogohlantirishlar", "h"))
        rows = [["#", "Daraja", "Qoida / Manba", "Manzil", "MITRE ATT&CK", "Dalillar"]]
        for n, r in enumerate(alerts, 1):
            rows.append([str(n), Paragraph(f"<font color='{SEV_COLOR[r['severity']]}'>{SEV_UZ[r['severity']]}</font>", st["small"]),
                         P(r["rule"], "small"), P(f"{escape(str(r['src_ip']))} &rarr; {escape(str(r['dst_ip']))}", "small", markup=True),
                         P(r["technique"], "small"), P(r["evidence"], "small")])
        el.append(_table(rows, [0.7 * cm, 1.4 * cm, 2.8 * cm, 3.2 * cm, 3 * cm, 5.9 * cm]))

    el.append(PageBreak())
    el.append(P("4. Oldini olish va javob choralari", "h"))
    for cat, r in recs:
        el.append(P(f"&bull; <b>[{escape(cat)}]</b> {escape(r)}", markup=True))
    if blocks["ips"] or blocks["domains"]:
        el.append(P("5. Bloklash uchun tayyorlangan qoidalar", "h"))
        if blocks["isolate"]:
            el.append(P("<b>Izolyatsiya qilinadigan ichki xostlar:</b> " + escape(", ".join(blocks["isolate"])), markup=True))
        for title, key in [("Linux iptables", "iptables"), ("Windows Firewall", "windows"), ("DNS sinkhole", "dns_sinkhole")]:
            if blocks[key]:
                el.append(P(f"<b>{title}:</b>"))
                el.append(P(blocks[key].replace("\n", "<br/>").replace('"', "&quot;"), "code"))
                el.append(Spacer(1, 4))
    doc.build(el, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()

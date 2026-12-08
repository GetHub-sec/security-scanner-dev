# report/pdf.py   (pip install fpdf2)  - professional report with cover page
import json
from collections import Counter
from fpdf import FPDF
from report.fixes import get_fix

SEV_ORDER = ["Critical", "High", "Medium", "Low"]
SEV_W = {"Critical": 25, "High": 10, "Medium": 4, "Low": 1}
SEV_RGB = {"Critical": (220, 38, 80), "High": (240, 120, 40),
           "Medium": (230, 180, 40), "Low": (60, 170, 130)}
NAVY = (10, 22, 40)
ACCENT = (30, 190, 150)
GREY = (90, 100, 115)

OWASP = {
    "API1:2023": "Broken Object Level Authorization",
    "API2:2023": "Broken Authentication",
    "API3:2023": "Broken Object Property Level Authorization",
    "API4:2023": "Unrestricted Resource Consumption",
    "API5:2023": "Broken Function Level Authorization",
    "API8:2023": "Security Misconfiguration",
}


def _t(text) -> str:
    return str(text if text is not None else "").encode("latin-1", "replace").decode("latin-1")


def _risk(counts):
    score = min(100, sum(SEV_W[s] * counts.get(s, 0) for s in SEV_W))
    if score >= 70: return score, "CRITICAL", SEV_RGB["Critical"]
    if score >= 40: return score, "HIGH RISK", SEV_RGB["High"]
    if score >= 20: return score, "MODERATE", SEV_RGB["Medium"]
    return score, "LOW RISK", SEV_RGB["Low"]


class _Report(FPDF):
    def __init__(self, scan_id):
        super().__init__()
        self.scan_id = scan_id
        self.cover = True
        self.set_auto_page_break(True, 18)

    def header(self):
        if self.cover:
            return
        self.set_fill_color(*NAVY)
        self.rect(0, 0, 210, 12, "F")
        self.set_xy(10, 3)
        self.set_font("Helvetica", "B", 8)
        self.set_text_color(255, 255, 255)
        self.cell(120, 6, "API Security Scanner  |  OWASP API Top 10 (2023)")
        self.cell(0, 6, _t(f"Scan #{self.scan_id}"), align="R")
        self.set_y(18)
        self.set_text_color(30, 30, 40)

    def footer(self):
        if self.page_no() == 1:
            return
        self.set_y(-12)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(*GREY)
        self.cell(0, 6, f"Page {self.page_no() - 1}", align="C")

    def h1(self, text):
        self.set_font("Helvetica", "B", 15)
        self.set_text_color(*NAVY)
        self.cell(0, 9, _t(text), new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(*ACCENT)
        self.set_line_width(0.8)
        self.line(self.l_margin, self.get_y(), self.l_margin + 30, self.get_y())
        self.ln(4)
        self.set_text_color(30, 30, 40)


def make_pdf(scan, rows) -> bytes:
    rows = list(rows)
    counts = Counter(r["severity"] for r in rows)
    score, label, color = _risk(counts)
    total = len(rows)
    pdf = _Report(scan["id"])

    # ---------------- cover ----------------
    pdf.set_auto_page_break(False)
    pdf.add_page()
    pdf.set_fill_color(*NAVY)
    pdf.rect(0, 0, 210, 297, "F")
    pdf.set_fill_color(*ACCENT)
    pdf.rect(0, 0, 8, 297, "F")
    pdf.set_text_color(*ACCENT)
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_xy(25, 40)
    pdf.cell(0, 8, "SECURITY ASSESSMENT REPORT")
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 34)
    pdf.set_xy(25, 58)
    pdf.multi_cell(160, 15, "API Security\nScan Report")
    pdf.set_font("Helvetica", "", 12)
    pdf.set_text_color(170, 185, 205)
    pdf.set_xy(25, 100)
    pdf.multi_cell(160, 7, "Automated testing against the OWASP API Security\nTop 10 (2023)")
    # risk card
    pdf.set_fill_color(20, 38, 64)
    pdf.rect(25, 135, 160, 62, "F")
    pdf.set_fill_color(*color)
    pdf.rect(25, 135, 3, 62, "F")
    pdf.set_xy(35, 142)
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(170, 185, 205)
    pdf.cell(60, 6, "OVERALL RISK SCORE")
    pdf.set_xy(35, 150)
    pdf.set_font("Helvetica", "B", 44)
    pdf.set_text_color(*color)
    pdf.cell(len(str(score)) * 15 + 4, 22, f"{score}", new_x="RIGHT")
    pdf.set_font("Helvetica", "", 16)
    pdf.set_text_color(170, 185, 205)
    pdf.cell(20, 22, "/ 100")
    pdf.set_xy(35, 176)
    pdf.set_font("Helvetica", "B", 13)
    pdf.set_text_color(*color)
    pdf.cell(60, 8, label)
    # counts on right of card
    x = 105
    for i, s in enumerate(SEV_ORDER):
        y = 143 + i * 12
        pdf.set_fill_color(*SEV_RGB[s])
        pdf.rect(x, y + 1.5, 4, 4, "F")
        pdf.set_xy(x + 8, y)
        pdf.set_font("Helvetica", "", 11)
        pdf.set_text_color(230, 238, 248)
        pdf.cell(35, 7, s)
        pdf.set_font("Helvetica", "B", 11)
        pdf.cell(15, 7, str(counts.get(s, 0)), align="R")
    # meta
    pdf.set_text_color(170, 185, 205)
    meta = [("Target", scan["target"]), ("Scan ID", f"#{scan['id']}"),
            ("Date", scan["created_at"]), ("Total findings", str(total))]
    for i, (k, v) in enumerate(meta):
        pdf.set_xy(25, 215 + i * 9)
        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(120, 140, 165)
        pdf.cell(38, 7, k.upper())
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(235, 242, 250)
        pdf.cell(0, 7, _t(v))
    pdf.set_xy(25, 275)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(120, 140, 165)
    pdf.cell(0, 6, "Generated by API Security Scanner  |  Confidential - lab build")

    # ---------------- summary ----------------
    pdf.cover = False
    pdf.set_auto_page_break(True, 18)
    pdf.add_page()
    pdf.h1("1. Executive summary")
    pdf.set_font("Helvetica", "", 10.5)
    if total:
        top = [s for s in SEV_ORDER if counts.get(s)][0]
        txt = (f"The scan of {scan['target']} found {total} issue(s) with a risk score of "
               f"{score}/100 ({label}). The highest severity found is {top}. "
               "Each finding below lists the affected endpoint, the evidence the scanner "
               "collected.")
    else:
        txt = (f"The scan of {scan['target']} found no issues. Every module responded "
               "cleanly, so the risk score is 0/100.")
    pdf.multi_cell(0, 6, _t(txt), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(5)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 7, "Severity breakdown", new_x="LMARGIN", new_y="NEXT")
    for s in SEV_ORDER:
        n = counts.get(s, 0)
        y = pdf.get_y()
        pdf.set_font("Helvetica", "", 10)
        pdf.set_xy(pdf.l_margin, y)
        pdf.cell(25, 7, s)
        pdf.set_fill_color(232, 236, 241)
        pdf.rect(40, y + 1.5, 110, 4, "F")
        if n:
            pdf.set_fill_color(*SEV_RGB[s])
            pdf.rect(40, y + 1.5, 110 * n / max(total, 1), 4, "F")
        pdf.set_xy(155, y)
        pdf.cell(15, 7, str(n))
        pdf.ln(7)
    pdf.ln(6)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 7, "OWASP API Top 10 coverage", new_x="LMARGIN", new_y="NEXT")
    by = Counter(r["owasp_id"] for r in rows)
    ids = sorted(set(OWASP) | set(by))
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_fill_color(*NAVY)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(28, 7, " ID", fill=True)
    pdf.cell(110, 7, " Category", fill=True)
    pdf.cell(0, 7, " Result", fill=True, new_x="LMARGIN", new_y="NEXT")
    pdf.set_text_color(30, 30, 40)
    pdf.set_font("Helvetica", "", 9)
    for i, oid in enumerate(ids):
        pdf.set_fill_color(*((245, 247, 250) if i % 2 == 0 else (255, 255, 255)))
        pdf.cell(28, 7, _t(" " + oid), fill=True)
        pdf.cell(110, 7, _t(" " + OWASP.get(oid, "")), fill=True)
        n = by.get(oid, 0)
        if n:
            pdf.set_text_color(200, 40, 70)
            pdf.cell(0, 7, f" {n} finding(s)", fill=True, new_x="LMARGIN", new_y="NEXT")
        else:
            pdf.set_text_color(30, 150, 110)
            pdf.cell(0, 7, " Clean", fill=True, new_x="LMARGIN", new_y="NEXT")
        pdf.set_text_color(30, 30, 40)

    # ---------------- findings ----------------
    if rows:
        pdf.add_page()
        pdf.h1("2. Findings")
        ordered = sorted(rows, key=lambda r: (SEV_ORDER.index(r["severity"]) if r["severity"] in SEV_ORDER else 9, r["owasp_id"]))
        for i, r in enumerate(ordered, 1):
            if pdf.get_y() > 235:
                pdf.add_page()
            col = SEV_RGB.get(r["severity"], GREY)
            y = pdf.get_y()
            pdf.set_fill_color(*col)
            pdf.rect(pdf.l_margin, y, 24, 6.5, "F")
            pdf.set_xy(pdf.l_margin, y)
            pdf.set_font("Helvetica", "B", 8.5)
            pdf.set_text_color(255, 255, 255)
            pdf.cell(24, 6.5, _t(r["severity"].upper()), align="C")
            pdf.set_text_color(*NAVY)
            pdf.set_font("Helvetica", "B", 11)
            pdf.cell(0, 6.5, _t(f"  #{i}  {r['owasp_id']}  {r['title']}"), new_x="LMARGIN", new_y="NEXT")
            pdf.ln(1)
            pdf.set_text_color(30, 30, 40)
            pdf.set_font("Helvetica", "B", 9)
            pdf.cell(22, 5, "Endpoint:")
            pdf.set_font("Courier", "", 9)
            pdf.multi_cell(0, 5, _t(r["endpoint"]), new_x="LMARGIN", new_y="NEXT")
            desc = r.get("description") or ""
            if not desc or _t(desc).count("?") > 2:
                desc = get_fix(r["title"])["summary"]   # Arabic text can't be drawn by the PDF font
            pdf.set_font("Helvetica", "", 9.5)
            pdf.multi_cell(0, 5, _t(desc), align="L", new_x="LMARGIN", new_y="NEXT")
            ev = r.get("evidence")
            if ev:
                try:
                    ev = json.dumps(json.loads(ev), ensure_ascii=True)
                except Exception:
                    pass
                pdf.set_font("Courier", "", 8)
                pdf.set_text_color(*GREY)
                pdf.multi_cell(0, 4, _t("Evidence: " + str(ev)[:300]), align="L", new_x="LMARGIN", new_y="NEXT")
                pdf.set_text_color(30, 30, 40)
            fx = get_fix(r["title"])
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(30, 150, 110)
            pdf.cell(0, 5, "How to fix", new_x="LMARGIN", new_y="NEXT")
            pdf.set_text_color(30, 30, 40)
            pdf.set_font("Helvetica", "", 9)
            for n, step in enumerate(fx["steps"], 1):
                pdf.set_x(pdf.l_margin + 3)
                pdf.multi_cell(0, 4.6, _t(f"{n}. {step}"), new_x="LMARGIN", new_y="NEXT")
            if fx["code"]:
                pdf.set_font("Courier", "", 8)
                pdf.set_fill_color(240, 243, 247)
                pdf.multi_cell(0, 4.2, _t(fx["code"]), fill=True, new_x="LMARGIN", new_y="NEXT")
                pdf.set_fill_color(255, 255, 255)
            ai = r.get("ai_explanation") or ""
            if ai and _t(ai).count("?") <= 2:
                pdf.set_font("Helvetica", "I", 9)
                pdf.multi_cell(0, 5, _t("AI notes: " + ai), new_x="LMARGIN", new_y="NEXT")
            pdf.ln(2)
            pdf.set_draw_color(220, 225, 232)
            pdf.set_line_width(0.2)
            pdf.line(pdf.l_margin, pdf.get_y(), 200, pdf.get_y())
            pdf.ln(4)
    return bytes(pdf.output())

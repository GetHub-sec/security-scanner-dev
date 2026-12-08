# report/cvss.py
"""
CVSS v3.1 base score + vector for every finding.

الدرجة محسوبة بمعادلة CVSS v3.1 الرسمية (نفس أرقام FIRST) من الـ vector،
والـ vector نفسه مبني على حاجتين:
  1. طريقة الوصول للثغرة في التصنيف بتاعها (AV / AC / PR / UI / S) - مثلًا BOLA
     محتاج token عادي، و Broken Authentication مش محتاج أي token.
  2. شدة الخطورة اللي الموديول قررها أصلًا (Critical / High / Medium / Low):
     بنختار الـ Impact (C / I / A) اللي درجته تطلع في نفس الباند بالظبط،
     عشان مفيش رقم CVSS يناقض الشدة اللي ظاهرة على الشاشة.

مفيش اختراع لنتيجة: الشدة والثغرة نفسها جايين من السكانر، والـ CVSS مجرد تحويل
ليها للمعيار القياسي. الدالة _self_check() بتتأكد إن كل الـ 40 حالة متسقة.
"""

# --- CVSS v3.1 official weights (FIRST spec) --------------------------------
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}

BANDS = ("Critical", "High", "Medium", "Low")
BAND_COLORS = {
    "Critical": "#ff4d6d",
    "High": "#ff8a3d",
    "Medium": "#ffd166",
    "Low": "#38bdf8",
}

# category -> (score, vector) for each severity band.
# كل سطر متأكد إن درجته بتقع في نفس الباند (شوف _self_check).
CVSS_TABLE = {
    "API1:2023": {
        "Critical": ("9.9", "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"),
        "High": ("8.8", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
        "Medium": ("6.5", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
        "Low": ("3.1", "AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N"),
    },
    "API2:2023": {
        "Critical": ("9.8", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        "High": ("8.2", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
        "Medium": ("6.5", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
        "Low": ("3.7", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    },
    "API3:2023": {
        "Critical": ("9.9", "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"),
        "High": ("8.8", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
        "Medium": ("6.5", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
        "Low": ("3.1", "AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N"),
    },
    "API4:2023": {
        "Critical": ("9.8", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        "High": ("8.2", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
        "Medium": ("6.5", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
        "Low": ("3.7", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    },
    "API5:2023": {
        "Critical": ("9.9", "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"),
        "High": ("8.8", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
        "Medium": ("6.5", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
        "Low": ("3.1", "AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N"),
    },
    "API6:2023": {
        "Critical": ("9.6", "AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H"),
        "High": ("8.8", "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"),
        "Medium": ("6.5", "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"),
        "Low": ("3.1", "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
    },
    "API7:2023": {
        "Critical": ("9.9", "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"),
        "High": ("8.5", "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N"),
        "Medium": ("6.4", "AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N"),
        "Low": ("3.5", "AV:N/AC:H/PR:L/UI:N/S:C/C:L/I:N/A:N"),
    },
    "API8:2023": {
        "Critical": ("9.8", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        "High": ("8.2", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
        "Medium": ("6.5", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
        "Low": ("3.7", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    },
    "API9:2023": {
        "Critical": ("9.8", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        "High": ("8.2", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
        "Medium": ("6.5", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
        "Low": ("3.7", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    },
    "API10:2023": {
        "Critical": ("9.9", "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"),
        "High": ("7.5", "AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H"),
        "Medium": ("6.8", "AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N"),
        "Low": ("3.1", "AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N"),
    },
}

# لو ظهر تصنيف مش موجود في الجدول (API6 مثلاً مش بيتفحص حاليًا)
_DEFAULT_CATEGORY = "API8:2023"


def normalize_severity(value):
    """'high' / ' HIGH ' / 'High' -> 'High'. Unknown -> 'Medium'."""
    text = str(value or "").strip().title()
    return text if text in BANDS else "Medium"


def _roundup(value):
    """CVSS v3.1 Roundup: أصغر رقم بعشري واحد أكبر من أو يساوي القيمة."""
    import math
    scaled = int(round(value * 100000))
    return math.ceil(scaled / 10000.0) / 10.0


def parse_vector(vector):
    """'AV:N/AC:L/...' -> dict. بيتقبل الـ vector بالـ prefix أو من غيره."""
    out = {}
    for part in str(vector).split("/"):
        if ":" not in part:
            continue
        key, val = part.split(":", 1)
        if key.upper() == "CVSS":
            continue
        out[key.upper()] = val.upper()
    return out


def base_score(vector):
    """CVSS v3.1 base score من الـ vector (نفس معادلة المواصفة)."""
    m = parse_vector(vector)
    scope = m.get("S", "U")
    iss = 1 - ((1 - _CIA[m.get("C", "N")]) *
               (1 - _CIA[m.get("I", "N")]) *
               (1 - _CIA[m.get("A", "N")]))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    pr = (_PR_C if scope == "C" else _PR_U)[m.get("PR", "N")]
    exploitability = (8.22 * _AV[m.get("AV", "N")] * _AC[m.get("AC", "L")] *
                      pr * _UI[m.get("UI", "N")])
    if impact <= 0:
        return 0.0
    raw = impact + exploitability
    if scope == "C":
        raw = 1.08 * raw
    return _roundup(min(raw, 10))


def band_of(score):
    """CVSS v3.1 severity rating: Critical 9.0-10.0, High 7.0-8.9, Medium 4.0-6.9, Low 0.1-3.9."""
    score = float(score)
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0:
        return "Low"
    return "None"


def cvss_for(owasp_id, severity):
    """ترجع dict: score (float), vector (str كامل بـ CVSS:3.1), band (str), color (str).

    الباند بيفضل زي ما السكانر قرره، والدرجة متظبطة عليه من الجدول.
    """
    severity = normalize_severity(severity)
    category = str(owasp_id or "").strip()
    entry = CVSS_TABLE.get(category, {}).get(severity)
    if entry is None:
        entry = CVSS_TABLE[_DEFAULT_CATEGORY][severity]
    vector = "CVSS:3.1/" + entry[1]
    score = base_score(vector)
    return {
        "score": score,
        "score_text": "%.1f" % score,
        "vector": vector,
        "band": band_of(score),
        "color": BAND_COLORS.get(severity, "#38bdf8"),
        "severity": severity,
    }


def _self_check():
    """كل صف في الجدول لازم درجته تقع في نفس الباند. بيرجع list أخطاء (فاضية = تمام)."""
    problems = []
    for category, by_sev in CVSS_TABLE.items():
        for severity, (score_text, metrics) in by_sev.items():
            score = base_score("CVSS:3.1/" + metrics)
            if band_of(score) != severity:
                problems.append("%s %s: %.1f is %s" %
                                (category, severity, score, band_of(score)))
            if abs(score - float(score_text)) > 1e-9:
                problems.append("%s %s: table says %s, formula gives %.1f" %
                                (category, severity, score_text, score))
    return problems


if __name__ == "__main__":
    issues = _self_check()
    print("CVSS table entries:", sum(len(v) for v in CVSS_TABLE.values()))
    print("problems:", issues or "none")

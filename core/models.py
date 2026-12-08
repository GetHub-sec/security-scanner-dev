# core/models.py  (الشكل المشترك اللي كل الأجزاء بتتكلم بيه)
from dataclasses import dataclass, field, asdict


@dataclass
class Endpoint:
    method: str            # GET / POST / PUT ...
    path: str              # /users/{id}
    requires_auth: bool    # الـ spec بيقول محتاج token؟


def evidence(resp: dict) -> dict:
    """ملخص صغير للرد يتخزن كدليل"""
    return {
        "request": resp.get("request"),
        "status": resp.get("status"),
        "body": (resp.get("body") or "")[:300],
    }


@dataclass
class Finding:
    owasp_id: str          # مثال: API1:2023
    title: str             # BOLA
    severity: str          # Low / Medium / High / Critical
    endpoint: str          # GET /users/{id}
    description: str       # شرح بالدليل الحقيقي
    evidence: dict = field(default_factory=dict)
    ai_explanation: str = ""   # بيتملى بعدين، منفصل عن الأدلة الأصلية

    def to_dict(self):
        return asdict(self)

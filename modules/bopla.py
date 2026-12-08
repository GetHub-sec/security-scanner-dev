# modules/bopla.py   (API3:2023)
import json
from core.engine import fill
from core.models import Finding, evidence

SENSITIVE = ("password", "passwd", "secret", "token", "api_key", "ssn", "card")


def _json(resp):
    try:
        return json.loads(resp["body"])
    except Exception:
        return None


def run(client, endpoints, cfg):
    findings = []
    for ep in endpoints:
        if "{" not in ep.path:
            continue
        path = fill(ep.path, cfg["own_id"])
        # 1) الـ API بيرجع حقول حساسة؟ (Excessive Data Exposure)
        if ep.method == "GET":
            r = client.send("GET", path, token=cfg["token_a"])
            data = _json(r)
            if isinstance(data, dict):
                leaked = [k for k in data if any(s in k.lower() for s in SENSITIVE)]
                if leaked:
                    findings.append(Finding(
                        "API3:2023", "Sensitive property exposed", "Medium",
                        f"GET {ep.path}", f"الرد فيه حقول حساسة: {', '.join(leaked)}",
                        {"response": evidence(r)}))
        # 2) Mass Assignment: نبعت role=admin ونشوف هتتقبل ولا لا
        if ep.method in ("PUT", "PATCH"):
            r = client.send(ep.method, path, token=cfg["token_a"],
                            json_body={"role": "admin", "is_admin": True})
            data = _json(r)
            if isinstance(data, dict) and (data.get("role") == "admin" or data.get("is_admin") is True):
                findings.append(Finding(
                    "API3:2023", "Mass Assignment (property-level authz)", "High",
                    f"{ep.method} {ep.path}",
                    "الـ API قبل تعديل حقل ممنوع (role) من مستخدم عادي.",
                    {"response": evidence(r)}))
    return findings

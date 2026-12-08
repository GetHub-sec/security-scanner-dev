# modules/auth.py   (API2:2023)
from core.engine import fill
from core.models import Finding, evidence


def run(client, endpoints, cfg):
    findings = []
    for ep in endpoints:
        # GET بس عشان منغيرش داتا في الـ API
        if not ep.requires_auth or ep.method != "GET":
            continue
        path = fill(ep.path, cfg["own_id"])
        for label, token in (("من غير token", None), ("بـ token مزور", "invalid.fake.token")):
            r = client.send("GET", path, token=token)
            if 200 <= r["status"] < 300:
                findings.append(Finding(
                    "API2:2023", "Broken Authentication", "High",
                    f"GET {ep.path}",
                    f"الـ endpoint معلن إنه محتاج مصادقة لكنه رد {r['status']} {label}.",
                    {"attempt": label, "response": evidence(r)}))
                break
    return findings

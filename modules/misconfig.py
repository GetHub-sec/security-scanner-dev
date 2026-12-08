# modules/misconfig.py   (API8:2023)
import re
from core.engine import fill
from core.models import Finding, evidence

REQUIRED_HEADERS = ["Strict-Transport-Security", "X-Content-Type-Options", "Cache-Control"]
EXPOSED_PATHS = ["/debug", "/swagger.json", "/actuator/health", "/.env", "/admin"]


def run(client, endpoints, cfg):
    findings = []
    gets = [e for e in endpoints if e.method == "GET"]
    if gets:
        r = client.send("GET", fill(gets[0].path, cfg["own_id"]), token=cfg["token_a"])
        headers = {k.lower(): v for k, v in r["headers"].items()}
        missing = [h for h in REQUIRED_HEADERS if h.lower() not in headers]
        if missing:
            findings.append(Finding(
                "API8:2023", "Missing security headers", "Low", f"GET {gets[0].path}",
                f"Headers ناقصة: {', '.join(missing)}", {"response": evidence(r)}))
        server = headers.get("server", "")
        if re.search(r"\d", server):
            findings.append(Finding(
                "API8:2023", "Server version disclosure", "Low", f"GET {gets[0].path}",
                f"الـ Server header بيكشف الإصدار: {server}", {"server": server}))
    for p in EXPOSED_PATHS:
        r = client.send("GET", p, token=None)
        if r["status"] == 200:
            findings.append(Finding(
                "API8:2023", "Exposed debug/config path", "Medium", f"GET {p}",
                f"المسار {p} متاح من غير مصادقة.", {"response": evidence(r)}))
    return findings

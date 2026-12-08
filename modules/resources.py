# modules/resources.py   (API4:2023)
from core.engine import fill
from core.models import Finding, evidence


def run(client, endpoints, cfg):
    findings = []
    # نختار أول GET (يفضل من غير ID)
    gets = [e for e in endpoints if e.method == "GET"]
    gets.sort(key=lambda e: "{" in e.path)
    if not gets:
        return findings
    ep = gets[0]
    path = fill(ep.path, cfg["own_id"])
    statuses = [client.send("GET", path, token=cfg["token_a"])["status"] for _ in range(30)]
    if 429 not in statuses:
        findings.append(Finding(
            "API4:2023", "No rate limiting", "Medium", f"GET {ep.path}",
            "بعتنا 30 طلب ورا بعض ومفيش ولا 429 (مفيش Rate Limit).",
            {"statuses": statuses}))
    big = client.send("GET", path, token=cfg["token_a"])
    if big["size"] > 100_000:
        findings.append(Finding(
            "API4:2023", "Very large response", "Low", f"GET {ep.path}",
            f"حجم الرد {big['size']} bytes من غير pagination.", {"response": evidence(big)}))
    return findings

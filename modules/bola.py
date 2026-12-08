# modules/bola.py   (API1:2023)
from core.engine import fill
from core.models import Finding, evidence


def run(client, endpoints, cfg):
    findings = []
    for ep in endpoints:
        if ep.method != "GET" or "{" not in ep.path:
            continue
        # لو الـ ID مش رقم (زي UUID في crAPI) حدده في cfg["bola_pairs"]
        own_id, other_id = cfg.get("bola_pairs", {}).get(ep.path, (cfg["own_id"], cfg["other_id"]))
        own = client.send("GET", fill(ep.path, own_id), token=cfg["token_a"])
        other = client.send("GET", fill(ep.path, other_id), token=cfg["token_a"])
        # User A فتح بيانات User B بمجرد تغيير الـ ID
        if own["status"] == 200 and other["status"] == 200 and other["body"] != own["body"]:
            findings.append(Finding(
                "API1:2023", "Broken Object Level Authorization", "High",
                f"GET {ep.path}",
                f"Token المستخدم A قدر يقرا object بتاع مستخدم تاني (ID: {other_id}).",
                {"own": evidence(own), "other": evidence(other)}))
    return findings

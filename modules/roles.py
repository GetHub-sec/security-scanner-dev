 # modules/roles.py   (API5:2023 - Broken Function Level Authorization)
# الفكرة: أي مسار بيبدأ بـ /admin المفروض ميتكلمش غير مع الأدمن.
# بنجربه بتوكن guest حقيقي (مش تخمين): لو رد 200 يبقى مفيش تحقق من الدور أصلاً.
# وفي الأول بنتأكد إن الأدمن نفسه بيوصل (control)، عشان الـ endpoint ميبقاش "نظيف"
# لمجرد إن كل حاجة مرفوضة على الكل.
import json

from core.engine import fill
from core.models import Finding, evidence


def _json(resp):
    try:
        return json.loads(resp["body"])
    except Exception:
        return None


def _role_of(data):
    return data.get("role") if isinstance(data, dict) else None


def run(client, endpoints, cfg):
    findings = []
    guest_token = cfg.get("token_guest", "token-sara")    # توكن حساب guest
    guest_id = int(cfg.get("guest_id", 2))
    admin_token = cfg.get("token_admin", "token-omar")    # توكن حساب admin

    admin_eps = [e for e in endpoints if e.path.startswith("/admin")]
    if not admin_eps:
        return findings

    # control: الأدمن الحقيقي لازم يقدر ينادي أول مسار إداري
    first = admin_eps[0]
    ctrl = client.send(first.method, fill(first.path, cfg["own_id"]), token=admin_token,
                       json_body={} if first.method != "GET" else None)
    if ctrl["status"] in (0, 401, 403):
        return findings          # مفيش دليل: حتى الأدمن مرفوض، فمش هنقدر نحكم على حاجة

    # مسار قراءة مستخدم واحد - بنستخدمه نشوف الدور قبل وبعد
    get_one = next((e for e in endpoints if e.method == "GET" and "{" in e.path), None)

    # نرجّع حساب الـ guest لدوره الأصلي بتوكن الأدمن قبل الاختبار،
    # عشان كل سكان يبدأ من نفس الحالة (ده إجراء مسموح للأدمن في النسختين).
    for ep in admin_eps:
        if ep.method in ("POST", "PUT", "PATCH"):
            client.send(ep.method, fill(ep.path, cfg["own_id"]), token=admin_token,
                        json_body={"user_id": guest_id, "role": "guest"})

    for ep in admin_eps:
        path = fill(ep.path, cfg["own_id"])

        # 1) دالة إدارية بتقرا: نجربها بتوكن guest
        if ep.method == "GET":
            r = client.send("GET", path, token=guest_token)
            if 200 <= r["status"] < 300:
                findings.append(Finding(
                    "API5:2023", "Broken Function Level Authorization", "High",
                    f"GET {ep.path}",
                    "توكن مستخدم guest قدر ينادي دالة إدارية (admin only) والرد كان 200.",
                    {"as": "guest", "response": evidence(r)}))
            continue

        # 2) دالة إدارية بتعدل (زي ترقية مستخدم): نجربها بتوكن guest
        if ep.method not in ("POST", "PUT", "PATCH", "DELETE"):
            continue
        before = _json(client.send("GET", fill(get_one.path, guest_id), token=guest_token)) \
            if get_one else None
        r = client.send(ep.method, path, token=guest_token,
                        json_body={"user_id": guest_id, "role": "admin"})
        after = _json(client.send("GET", fill(get_one.path, guest_id), token=guest_token)) \
            if get_one else None
        if 200 <= r["status"] < 300 and _role_of(after) == "admin":
            findings.append(Finding(
                "API5:2023", "Privilege escalation (function level)", "Critical",
                f"{ep.method} {ep.path}",
                "توكن guest قدر ينادي دالة إدارية ورقّى نفسه من دور "
                f"'{_role_of(before)}' لدور 'admin'.",
                {"as": "guest", "role_before": _role_of(before),
                 "response": evidence(r), "role_after": _role_of(after)}))
    return findings

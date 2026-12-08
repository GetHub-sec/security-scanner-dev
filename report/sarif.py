# report/sarif.py
"""
SARIF 2.1.0 export.

بيحوّل نفس الـ findings اللي في قاعدة البيانات لملف SARIF، وهو الفورمات اللي
GitHub Code Scanning بيفهمه (Security tab). مفيش أي حاجة بتتغير في النتايج:
نفس العنوان، نفس الشدة، نفس الـ evidence، ونفس الـ CVSS المحسوب في report/cvss.py.
"""

import hashlib
import json

from report.cvss import cvss_for, normalize_severity

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "API Security Scanner"
TOOL_VERSION = "2.0.0"
TOOL_URI = "https://owasp.org/API-Security/editions/2023/en/0x11-t10/"

OWASP_NAMES = {
    "API1:2023": "Broken Object Level Authorization",
    "API2:2023": "Broken Authentication",
    "API3:2023": "Broken Object Property Level Authorization",
    "API4:2023": "Unrestricted Resource Consumption",
    "API5:2023": "Broken Function Level Authorization",
    "API6:2023": "Unrestricted Access to Sensitive Business Flows",
    "API7:2023": "Server Side Request Forgery",
    "API8:2023": "Security Misconfiguration",
    "API9:2023": "Improper Inventory Management",
    "API10:2023": "Unsafe Consumption of APIs",
}

# SARIF level: الحاجات الخطيرة error، المتوسطة warning، البسيطة note
LEVELS = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}
RANKS = {"Critical": 100.0, "High": 75.0, "Medium": 50.0, "Low": 25.0}


def _rule_id(row):
    oid = str(row.get("owasp_id") or "").strip()
    return oid if oid else "API-SCANNER"


def _fingerprint(row):
    """بصمة ثابتة لنفس المشكلة، عشان GitHub ميعملش finding جديد كل تشغيل."""
    raw = "|".join([_rule_id(row),
                    str(row.get("title") or ""),
                    str(row.get("endpoint") or "")])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _text(value, limit):
    text = str(value or "").strip()
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _rules(rows):
    """rule واحدة لكل تصنيف OWASP ظهر في السكان، والترتيب ثابت."""
    seen = []
    for row in rows:
        rid = _rule_id(row)
        if rid not in seen:
            seen.append(rid)
    rules, index = [], {}
    for rid in seen:
        name = OWASP_NAMES.get(rid, rid)
        worst = "Low"
        for row in rows:
            if _rule_id(row) == rid:
                sev = normalize_severity(row.get("severity"))
                if RANKS[sev] > RANKS[worst]:
                    worst = sev
        rules.append({
            "id": rid,
            "name": name.replace(" ", ""),
            "shortDescription": {"text": name},
            "fullDescription": {"text": "OWASP API Security Top 10 (2023) - " + name},
            "helpUri": TOOL_URI,
            "defaultConfiguration": {"level": LEVELS[worst]},
            "properties": {
                "tags": ["security", "api", "owasp-api-top-10"],
                "owasp": rid,
            },
        })
        index[rid] = len(rules) - 1
    return rules, index


def make_sarif_dict(scan, rows, spec_uri="openapi.json"):
    """يرجع SARIF كـ dict. spec_uri هو ملف الـ OpenAPI اللي السكان اشتغل عليه."""
    scan = scan or {}
    rows = list(rows or [])
    rules, index = _rules(rows)
    results = []
    for row in rows:
        sev = normalize_severity(row.get("severity"))
        cv = cvss_for(row.get("owasp_id"), sev)
        endpoint = str(row.get("endpoint") or "").strip()
        message = _text(row.get("title"), 200)
        description = _text(row.get("description"), 900)
        if description:
            message = message + ". " + description if message else description
        location = {"physicalLocation": {"artifactLocation": {"uri": spec_uri}}}
        if endpoint:
            location["logicalLocations"] = [{"fullyQualifiedName": endpoint,
                                             "kind": "member"}]
        results.append({
            "ruleId": _rule_id(row),
            "ruleIndex": index[_rule_id(row)],
            "kind": "fail",
            "level": LEVELS[sev],
            "message": {"text": message or "Finding"},
            "locations": [location],
            "partialFingerprints": {"apiFindingHash/v1": _fingerprint(row)},
            "properties": {
                "severity": sev,
                "owasp": _rule_id(row),
                "endpoint": endpoint,
                "cvss": {"version": "3.1", "baseScore": cv["score"],
                         "vector": cv["vector"], "rating": cv["band"]},
                "evidence": _text(row.get("evidence"), 2000),
            },
        })
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": {
                "name": TOOL_NAME,
                "version": TOOL_VERSION,
                "informationUri": TOOL_URI,
                "rules": rules,
            }},
            "automationDetails": {"id": "api-security-scanner/scan-%s" % scan.get("id", "?")},
            "results": results,
            "properties": {
                "scanId": scan.get("id"),
                "target": scan.get("target"),
                "createdAt": scan.get("created_at"),
                "findings": len(results),
                "spec": spec_uri,
            },
        }],
    }


def make_sarif(scan, rows, spec_uri="openapi.json"):
    """نفس الحاجة بس كنص JSON جاهز للتحميل (streamlit download_button)."""
    return json.dumps(make_sarif_dict(scan, rows, spec_uri),
                      indent=2, ensure_ascii=False)

# ai/explain.py
import json
import os
import requests
from .masking import mask_obj

SYSTEM = (
    "You are a security analyst. Use ONLY the facts inside the finding JSON. "
    "Never invent endpoints, payloads, responses or evidence. If something is not in the data, write 'unknown'. "
    "Answer in 3 parts: Explanation (2 sentences), Risk (Low/Medium/High/Critical + one-line reason), "
    "Remediation (3 short bullets)."
)

FALLBACK = {
    "API1:2023": "تأكد في السيرفر إن المستخدم صاحب الـ object قبل ما ترجعه (ownership check).",
    "API2:2023": "اجبر مصادقة صحيحة على كل endpoint محمي وارفض أي token غير صالح بـ 401.",
    "API3:2023": "استخدم allow-list للحقول المسموح تعديلها وارجع الحقول الضرورية بس.",
    "API4:2023": "فعّل Rate Limiting وحد أقصى لحجم الرد والـ pagination.",
    "API5:2023": "اتأكد إن كل دالة إدارية بتتحقق من دور المستخدم على السيرفر، ومتسمحش للدور يتغير من الطلب نفسه.",
    "API8:2023": "ضيف security headers واقفل مسارات الـ debug وخبي إصدار السيرفر.",
}


def explain(finding) -> str:
    safe = mask_obj({k: v for k, v in finding.to_dict().items() if k != "ai_explanation"})
    key = os.getenv("LLM_API_KEY")
    if not key:
        return "[AI-generated - offline fallback] " + FALLBACK.get(finding.owasp_id, "راجع الدليل.")
    url = os.getenv("LLM_URL", "https://api.openai.com/v1/chat/completions")
    try:
        r = requests.post(
            url, timeout=60, headers={"Authorization": f"Bearer {key}"},
            json={"model": os.getenv("LLM_MODEL", "gpt-4o-mini"), "temperature": 0.2,
                  "messages": [{"role": "system", "content": SYSTEM},
                               {"role": "user", "content": json.dumps(safe, ensure_ascii=False)}]})
        return "[AI-generated] " + r.json()["choices"][0]["message"]["content"]
    except Exception as e:
        return f"[AI unavailable: {e}] " + FALLBACK.get(finding.owasp_id, "")

# ai/masking.py
import re

PATTERNS = [
    (re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]+"), "[JWT_MASKED]"),
    (re.compile(r"(?i)bearer\s+[\w\-.=]+"), "Bearer [TOKEN_MASKED]"),
    (re.compile(r'(?i)("?(?:password|passwd|secret|api_?key|token|authorization)"?\s*[:=]\s*)"?[^",\s}]+"?'),
     r'\1"[MASKED]"'),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"), "[EMAIL_MASKED]"),
    (re.compile(r"\b\d{13,16}\b"), "[CARD_MASKED]"),
]


def mask(text: str) -> str:
    for pattern, repl in PATTERNS:
        text = pattern.sub(repl, text)
    return text


def mask_obj(obj):
    """بيعدي على أي dict/list ويخفي كل النصوص"""
    if isinstance(obj, str):
        return mask(obj)
    if isinstance(obj, dict):
        return {k: mask_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask_obj(v) for v in obj]
    return obj

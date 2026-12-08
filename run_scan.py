# run_scan.py  (تجربة من الـ terminal قبل الـ Streamlit)
from core.pipeline import scan

CFG = {"token_a": "token-ali", "token_b": "token-sara", "own_id": 1, "other_id": 2}

if __name__ == "__main__":
    for f in scan("openapi.json", CFG, use_ai=False):
        print(f.severity, f.owasp_id, f.endpoint, "-", f.title)

# python tests_smoke.py  (شغل vuln_app الأول)
from core.pipeline import scan
from ai.masking import mask_obj
from db import database as db

CFG = {"token_a": "token-ali", "own_id": 1, "other_id": 2}
fs = scan("openapi.json", CFG, use_ai=True)
ids = {f.owasp_id for f in fs}
assert {"API1:2023", "API2:2023", "API3:2023", "API8:2023"} <= ids, ids
m = mask_obj({"b": '{"password": "1234"} Bearer abc.def'})
assert "1234" not in str(m) and "abc.def" not in str(m)
db.init(); sid = db.save_scan("smoke", fs)
assert len(db.get_findings(sid)) == len(fs)
print("OK:", len(fs), "findings")

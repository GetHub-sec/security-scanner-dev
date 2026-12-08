# core/pipeline.py  (بيربط كل حاجة)
from core.engine import ApiClient, load_spec, base_url, parse_endpoints
from modules import bola, auth, bopla, roles, resources, misconfig
from ai.explain import explain

MODULES = [bola, auth, bopla, roles, resources, misconfig]


def _emit(progress, *args):
    """ينده على الـ callback لو موجود - لو مفيش، السكان يشتغل عادي زي الأول"""
    if progress is not None:
        progress(*args)


def scan(spec_path, cfg, use_ai=True, progress=None):
    # progress: callback اختياري بيتنده أثناء السكان (للعرض اللحظي في الداشبورد).
    # بينده بالشكل ده:
    #   ("start",  module_name, index, total)          قبل كل موديول
    #   ("done",   module_name, index, total, count)   بعد كل موديول مع عدد الثغرات اللي طلعت منه
    #   ("ai",     findings_count)                     قبل مرحلة شرح الـ AI
    #   ("finished", findings_count)                   في الآخر خالص
    # القديم شغال زي ما هو: scan(spec, cfg, use_ai) من غير progress يشتغل عادي.
    spec = load_spec(spec_path)
    client = ApiClient(base_url(spec), token=cfg.get("token_a"))
    endpoints = parse_endpoints(spec)
    findings = []
    total = len(MODULES)
    for i, module in enumerate(MODULES):
        _emit(progress, "start", module.__name__, i, total)
        before = len(findings)
        try:
            findings += module.run(client, endpoints, cfg)
        except Exception as e:            # موديول يقع ميوقفش الباقي
            print(f"[!] {module.__name__} failed: {e}")
        _emit(progress, "done", module.__name__, i, total, len(findings) - before)
    if use_ai:
        _emit(progress, "ai", len(findings))
        for f in findings:
            f.ai_explanation = explain(f)
    _emit(progress, "finished", len(findings))
    return findings

# core/engine.py
import re
import time
import requests
import yaml
from .models import Endpoint

_DEFAULT = object()


def load_spec(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)      # YAML بيقرأ JSON برضه


def base_url(spec: dict) -> str:
    return spec["servers"][0]["url"].rstrip("/")


def parse_endpoints(spec: dict) -> list:
    global_security = bool(spec.get("security"))
    endpoints = []
    for path, item in spec.get("paths", {}).items():
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete"):
                continue
            requires = bool(op.get("security", global_security))
            endpoints.append(Endpoint(method.upper(), path, requires))
    return endpoints


def fill(path: str, value) -> str:
    """/users/{id} + 5  ->  /users/5"""
    return re.sub(r"\{[^}]+\}", str(value), path)


class ApiClient:
    def __init__(self, base: str, token: str = None, timeout: int = 10):
        self.base = base
        self.token = token
        self.timeout = timeout

    def send(self, method, path, token=_DEFAULT, json_body=None, params=None):
        """token=None معناها: ابعت من غير token. سيبها فاضية = استخدم الـ token الافتراضي"""
        tok = self.token if token is _DEFAULT else token
        headers = {"Authorization": f"Bearer {tok}"} if tok else {}
        start = time.time()
        try:
            r = requests.request(method, self.base + path, headers=headers,
                                 json=json_body, params=params, timeout=self.timeout)
        except requests.RequestException as e:
            return {"status": 0, "body": str(e), "headers": {}, "size": 0,
                    "ms": 0, "request": f"{method} {path}"}
        return {
            "status": r.status_code,
            "headers": dict(r.headers),
            "body": r.text[:2000],
            "size": len(r.content),
            "ms": round((time.time() - start) * 1000),
            "request": f"{method} {path}",
        }

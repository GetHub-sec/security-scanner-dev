# crapi_token.py  (بيعمل login على crAPI ويطبعلك الـ token)
import sys
import requests

BASE = "http://localhost:8888"


def login(email, password):
    r = requests.post(f"{BASE}/identity/api/auth/login",
                      json={"email": email, "password": password}, timeout=10)
    r.raise_for_status()
    return r.json()["token"]


if __name__ == "__main__":
    # python crapi_token.py a@test.com Pass@123
    print(login(sys.argv[1], sys.argv[2]))

# run_crapi.py  (فحص crAPI. محتاج مستخدمين اتسجلوا في crAPI)
import json
from crapi_token import login
from core.pipeline import scan

token_a = login("usera@test.com", "Pass@12345")   # غير الإيميلات والباسورد بتوعك
# vehicle UUID بتاعك وبتاع المستخدم B (اطلعهم من /identity/api/v2/vehicle/vehicles بـ Postman)
OWN_VEHICLE = "ضع-UUID-عربيتك"
OTHER_VEHICLE = "ضع-UUID-عربية-المستخدم-B"

CFG = {
    "token_a": token_a, "own_id": 1, "other_id": 2,
    "bola_pairs": {"/identity/api/v2/vehicle/{vehicleId}/location": (OWN_VEHICLE, OTHER_VEHICLE)},
}

if __name__ == "__main__":
    # حمل الـ spec الأول: crapi-openapi-spec.json من فولدر openapi-spec في repo الـ crAPI
    for f in scan("crapi-openapi-spec.json", CFG, use_ai=False):
        print(f.severity, f.owasp_id, f.endpoint, "-", f.title)

# vuln_app_fixed.py  (النسخة الآمنة من الـ API التجريبي - نفس الـ endpoints بس متأمنة)
# كل ثغرة في vuln_app.py اتصلحت هنا:
#   BOLA (API1)  -> كل مستخدم يشوف بياناته بس (الأدمن بس هو اللي يشوف غيره)
#   Auth (API2)  -> مفيش endpoint محمي يرد من غير token صحيح
#   BOPLA (API3) -> مفيش حقول حساسة في الرد + Mass Assignment بـ whitelist
#   API4         -> Rate limiting + pagination
#   BFLA (API5)  -> كل دالة إدارية بتتحقق من الدور (admin بس) + الأدوار محدودة بقايمة
#   API8         -> Security headers + مفيش debug paths + إخفاء إصدار السيرفر
import time
from collections import deque
from flask import Flask, request, jsonify
from werkzeug.serving import WSGIRequestHandler

# إخفاء إصدار السيرفر من الـ Server header (API8)
WSGIRequestHandler.server_version = "SecureLab"
WSGIRequestHandler.sys_version = ""

app = Flask(__name__)

USERS = {
    1: {"id": 1, "name": "Ali", "email": "ali@test.com", "role": "user", "password": "1234"},
    2: {"id": 2, "name": "Sara", "email": "sara@test.com", "role": "guest", "password": "abcd"},
    3: {"id": 3, "name": "Shadow", "email": "shadow@test.com", "role": "admin", "password": "om123"},
}
TOKENS = {"token-ali": 1, "token-sara": 2, "token-omar": 3}

# الأدوار المسموحة بس (أي دور تاني يترفض)
ROLES = ("admin", "user", "guest")

# Rate limiting بسيط: 20 طلب في الدقيقة لكل IP
RATE_LIMIT = 20
RATE_WINDOW = 60
_hits = {}

# الحقول الوحيدة اللي مسموح تتعدل من PUT (Whitelist ضد Mass Assignment)
EDITABLE = ("name", "email")


def current_user():
    return TOKENS.get(request.headers.get("Authorization", "").replace("Bearer ", ""))


def is_admin(uid):
    return USERS[uid]["role"] == "admin"


def public_user(u):
    """نرجع بيانات المستخدم من غير الحقول الحساسة (password)"""
    return {"id": u["id"], "name": u["name"], "email": u["email"], "role": u["role"]}


@app.before_request
def rate_limit():
    now = time.time()
    q = _hits.setdefault(request.remote_addr, deque())
    while q and now - q[0] > RATE_WINDOW:
        q.popleft()
    if len(q) >= RATE_LIMIT:
        return jsonify(error="too many requests"), 429
    q.append(now)


@app.after_request
def security_headers(resp):
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/users/<int:uid>")
def get_user(uid):
    me = current_user()
    if not me:
        return jsonify(error="unauthorized"), 401
    if uid not in USERS:
        return jsonify(error="not found"), 404
    if uid != me and not is_admin(me):       # إصلاح BOLA: تغيير الـ ID ميجيبش بيانات حد تاني
        return jsonify(error="forbidden"), 403
    return jsonify(public_user(USERS[uid]))


@app.put("/users/<int:uid>")
def update_user(uid):
    me = current_user()
    if not me:
        return jsonify(error="unauthorized"), 401
    if uid not in USERS:
        return jsonify(error="not found"), 404
    if uid != me and not is_admin(me):
        return jsonify(error="forbidden"), 403
    data = request.get_json(silent=True) or {}
    for key in EDITABLE:                     # إصلاح Mass Assignment: role/is_admin يتجاهلوا
        if key in data:
            USERS[uid][key] = data[key]
    return jsonify(public_user(USERS[uid]))


@app.get("/admin/users")
def admin_users():
    me = current_user()
    if not me:
        return jsonify(error="unauthorized"), 401
    if not is_admin(me):                     # إصلاح BFLA: التحقق من الدور فعلاً
        return jsonify(error="forbidden"), 403
    return jsonify([public_user(u) for u in USERS.values()])


@app.post("/admin/promote")
def promote():
    me = current_user()
    if not me:
        return jsonify(error="unauthorized"), 401
    if not is_admin(me):                     # إصلاح BFLA: الأدمن بس هو اللي يرقّي حد
        return jsonify(error="forbidden"), 403
    body = request.get_json(silent=True) or {}
    uid = body.get("user_id")
    role = body.get("role")
    if uid not in USERS:
        return jsonify(error="not found"), 404
    if role not in ROLES:                    # مفيش أدوار من برة القايمة
        return jsonify(error="invalid role"), 400
    USERS[uid]["role"] = role
    return jsonify(public_user(USERS[uid]))


@app.get("/public/items")
def items():
    try:
        limit = min(int(request.args.get("limit", 20)), 50)   # pagination بدل 1000 سجل
    except ValueError:
        limit = 20
    return jsonify([{"id": i} for i in range(limit)])


# مفيش /debug خالص في النسخة الآمنة

if __name__ == "__main__":
    app.run(port=5001)

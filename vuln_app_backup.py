# vuln_app.py  (API ضعيف عمداً للتدريب - يشتغل على جهازك بس)
# 3 حسابات = 3 أدوار: Ali (user) / Sara (guest) / Shadow (admin)
from flask import Flask, request, jsonify

app = Flask(__name__)
USERS = {
    1: {"id": 1, "name": "Ali", "email": "ali@test.com", "role": "user", "password": "1234"},
    2: {"id": 2, "name": "Sara", "email": "sara@test.com", "role": "guest", "password": "abcd"},
    3: {"id": 3, "name": "Shadow", "email": "shadow@test.com", "role": "admin", "password": "om123"},
}
TOKENS = {"token-ali": 1, "token-sara": 2, "token-omar": 3}


def current_user():
    return TOKENS.get(request.headers.get("Authorization", "").replace("Bearer ", ""))


@app.get("/users/<int:uid>")
def get_user(uid):                       # BOLA + بيرجع password
    if not current_user():
        return jsonify(error="unauthorized"), 401
    return (jsonify(USERS[uid]), 200) if uid in USERS else (jsonify(error="not found"), 404)


@app.put("/users/<int:uid>")
def update_user(uid):                    # Mass Assignment
    if not current_user():
        return jsonify(error="unauthorized"), 401
    USERS[uid].update(request.get_json() or {})
    return jsonify(USERS[uid])


@app.get("/admin/users")
def admin_users():                       # المفروض admin بس - مفيش أي تحقق من الدور
    return jsonify(list(USERS.values()))


@app.post("/admin/promote")
def promote():                           # المفروض admin بس - أي token يقدر يرقّي نفسه
    body = request.get_json(silent=True) or {}
    uid = body.get("user_id")
    if uid not in USERS:
        return jsonify(error="not found"), 404
    USERS[uid]["role"] = body.get("role", "admin")
    return jsonify(USERS[uid])


@app.get("/public/items")
def items():                             # مفيش rate limit ولا pagination
    return jsonify([{"id": i} for i in range(1000)])


@app.get("/debug")
def debug():                             # مسار debug مكشوف
    return jsonify(debug=True, env="dev")


if __name__ == "__main__":
    app.run(port=5000)

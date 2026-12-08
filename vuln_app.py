# vuln_app.py  (API ضعيف عمداً للتدريب - يشتغل على جهازك بس)
# 12 حساب ديمو ببيانات واقعية = 3 أدوار: user / guest / admin (Shadow)
# الثغرات المتعمدة زي ما هي: BOLA / Mass Assignment / admin بدون تحقق من الدور /
# مفيش rate limit ولا pagination / /debug مكشوف
from flask import Flask, request, jsonify

app = Flask(__name__)
USERS = {
    1: {
        "id": 1, "name": "Ahmed Mostafa Kamel", "email": "ahmed.mostafa94@gmail.com",
        "phone": "+201012345678", "role": "user", "password": "1234",
        "wallet_balance": 1840.75, "joined": "2023-03-14", "orders": 27, "city": "Tanta",
    },
    2: {
        "id": 2, "name": "Sara Adel Ibrahim", "email": "sara.adel.ibrahim@gmail.com",
        "phone": "+201128840513", "role": "guest", "password": "abcd",
        "wallet_balance": 320.00, "joined": "2024-07-02", "orders": 4, "city": "Cairo",
    },
    3: {
        "id": 3, "name": "Shadow", "email": "shadow.admin@outlook.com",
        "phone": "+201557703921", "role": "admin", "password": "om123",
        "wallet_balance": 9150.40, "joined": "2021-11-09", "orders": 143, "city": "Giza",
    },
    4: {
        "id": 4, "name": "Mohamed Hassan El-Sayed", "email": "m.hassan.elsayed@gmail.com",
        "phone": "+201093372641", "role": "user", "password": "mohamed.h.2019",
        "wallet_balance": 2765.20, "joined": "2022-05-23", "orders": 61, "city": "Alexandria",
    },
    5: {
        "id": 5, "name": "Nourhan Samir Fahmy", "email": "nourhan.samir.fahmy@yahoo.com",
        "phone": "+201210458796", "role": "user", "password": "nourhan_2018",
        "wallet_balance": 96.50, "joined": "2025-01-19", "orders": 2, "city": "Mansoura",
    },
    6: {
        "id": 6, "name": "Youssef Emad Lotfy", "email": "youssef.emad.lotfy@gmail.com",
        "phone": "+201067729184", "role": "user", "password": "youssef1234",
        "wallet_balance": 4310.00, "joined": "2022-09-30", "orders": 88, "city": "Cairo",
    },
    7: {
        "id": 7, "name": "Menna Tarek Abdelaziz", "email": "menna.tarek92@gmail.com",
        "phone": "+201144520687", "role": "guest", "password": "menna.tarek92",
        "wallet_balance": 0.00, "joined": "2025-04-11", "orders": 0, "city": "Zagazig",
    },
    8: {
        "id": 8, "name": "Karim Ashraf Nabil", "email": "karim.ashraf.nabil@gmail.com",
        "phone": "+201288194035", "role": "user", "password": "karim_ashraf",
        "wallet_balance": 742.35, "joined": "2023-12-06", "orders": 19, "city": "Tanta",
    },
    9: {
        "id": 9, "name": "Salma Hesham Zaki", "email": "salma.hesham.zaki@hotmail.com",
        "phone": "+201552218940", "role": "user", "password": "salma2015",
        "wallet_balance": 1204.90, "joined": "2021-06-17", "orders": 52, "city": "Giza",
    },
    10: {
        "id": 10, "name": "Omar Fathy Ramadan", "email": "omar.fathy.ramadan@gmail.com",
        "phone": "+201029736415", "role": "user", "password": "omar.fathy.omar",
        "wallet_balance": 3580.10, "joined": "2023-08-21", "orders": 74, "city": "Port Said",
    },
    11: {
        "id": 11, "name": "Dina Mahmoud Saleh", "email": "dina.mahmoud.saleh@yahoo.com",
        "phone": "+201117603528", "role": "guest", "password": "dina_2020",
        "wallet_balance": 45.00, "joined": "2024-11-28", "orders": 3, "city": "Assiut",
    },
    12: {
        "id": 12, "name": "Mostafa Sherif Abdallah", "email": "mostafa.sherif.abdallah@gmail.com",
        "phone": "+201093184762", "role": "user", "password": "mostafa_sherif",
        "wallet_balance": 613.65, "joined": "2024-02-08", "orders": 11, "city": "Tanta",
    },
}
# نفس التوكنات القديمة عشان الداشبورد والسكانر يفضلوا شغالين زي ما هما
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

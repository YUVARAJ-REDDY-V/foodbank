"""
FoodBridge — Flask + SQLite Backend
Full authentication, role-based access, and REST API
Production-ready: works with gunicorn on Render
"""

import sqlite3
import hashlib
import hmac
import secrets
import json
import os
import functools
from datetime import datetime, timedelta, date
from flask import Flask, request, jsonify, g, send_from_directory

# ─────────────────────────────────────────────
# APP SETUP
# ─────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Use /tmp on Render (ephemeral but works without a paid disk)
# Or set FOODBRIDGE_DB env var to a persistent path
DB_DIR  = os.environ.get("DB_DIR", os.path.join(BASE_DIR, "instance"))
os.makedirs(DB_DIR, exist_ok=True)
DB_PATH = os.path.join(DB_DIR, "foodbridge.db")

app = Flask(__name__, static_folder=None)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "foodbridge-super-secret-key-2024-bengaluru")

# ─────────────────────────────────────────────
# CORS — allow browser requests in dev
# ─────────────────────────────────────────────
@app.after_request
def add_cors(resp):
    resp.headers["Access-Control-Allow-Origin"]  = "*"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
    return resp

@app.route("/api/<path:p>", methods=["OPTIONS"])
def options_handler(p):
    return "", 204

# ─────────────────────────────────────────────
# DATABASE HELPERS
# ─────────────────────────────────────────────
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close_db(e=None):
    db = g.pop("db", None)
    if db:
        db.close()

def query(sql, args=(), one=False):
    cur = get_db().execute(sql, args)
    rv  = cur.fetchall()
    return (rv[0] if rv else None) if one else rv

def mutate(sql, args=()):
    db  = get_db()
    cur = db.execute(sql, args)
    db.commit()
    return cur.lastrowid

def row_to_dict(row):
    if row is None:
        return None
    return dict(row)

def rows_to_list(rows):
    return [dict(r) for r in rows]

# ─────────────────────────────────────────────
# PASSWORD HELPERS
# ─────────────────────────────────────────────
def hash_password(plain: str) -> str:
    salt = secrets.token_hex(16)
    dk   = hashlib.pbkdf2_hmac("sha256", plain.encode(), salt.encode(), 260000)
    return f"pbkdf2:sha256:{salt}:{dk.hex()}"

def check_password(plain: str, stored: str) -> bool:
    try:
        _, _, salt, dk_hex = stored.split(":")
        dk = hashlib.pbkdf2_hmac("sha256", plain.encode(), salt.encode(), 260000)
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False

# ─────────────────────────────────────────────
# SESSION-TOKEN AUTH (in-memory, single-process)
# ─────────────────────────────────────────────
SESSIONS: dict = {}

def create_token(user_id: int, role: str) -> str:
    token   = secrets.token_urlsafe(32)
    expires = datetime.utcnow() + timedelta(hours=24)
    SESSIONS[token] = {"user_id": user_id, "role": role, "expires": expires}
    return token

def get_session(token: str):
    s = SESSIONS.get(token)
    if not s:
        return None
    if datetime.utcnow() > s["expires"]:
        SESSIONS.pop(token, None)
        return None
    return s

def revoke_token(token: str):
    SESSIONS.pop(token, None)

# ─────────────────────────────────────────────
# AUTH DECORATOR
# ─────────────────────────────────────────────
def login_required(roles=None):
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            auth  = request.headers.get("Authorization", "")
            token = auth.replace("Bearer ", "").strip()
            session = get_session(token)
            if not session:
                return jsonify({"error": "Unauthorised — please log in"}), 401
            if roles and session["role"] not in roles:
                return jsonify({"error": f"Forbidden — requires role: {roles}"}), 403
            g.session = session
            g.user_id = session["user_id"]
            g.role    = session["role"]
            return fn(*args, **kwargs)
        return wrapper
    return decorator

# ─────────────────────────────────────────────
# DATABASE SCHEMA
# ─────────────────────────────────────────────
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL,
    email       TEXT    NOT NULL UNIQUE,
    password    TEXT    NOT NULL,
    role        TEXT    NOT NULL CHECK(role IN ('admin','staff','donor','receiver')),
    org         TEXT,
    phone       TEXT,
    area        TEXT,
    verified    INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS food_banks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL,
    location    TEXT    NOT NULL,
    manager     TEXT,
    contact     TEXT,
    email       TEXT,
    capacity    INTEGER NOT NULL DEFAULT 500,
    current     INTEGER NOT NULL DEFAULT 0,
    open_hours  TEXT,
    lat         REAL,
    lng         REAL
);

CREATE TABLE IF NOT EXISTS donations (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    donor_id     INTEGER NOT NULL REFERENCES users(id),
    donor_name   TEXT    NOT NULL,
    org          TEXT,
    item         TEXT    NOT NULL,
    type         TEXT    NOT NULL,
    qty          REAL    NOT NULL,
    unit         TEXT    NOT NULL DEFAULT 'kg',
    expiry       TEXT    NOT NULL,
    bank_id      INTEGER NOT NULL REFERENCES food_banks(id),
    location     TEXT,
    status       TEXT    NOT NULL DEFAULT 'available'
                         CHECK(status IN ('available','reserved','picked_up','expired')),
    storage_req  TEXT,
    notes        TEXT,
    emoji        TEXT    DEFAULT '🍱',
    contact      TEXT,
    donated_on   TEXT    NOT NULL DEFAULT (date('now')),
    reserved_by  TEXT,
    picked_by    TEXT,
    pickup_date  TEXT,
    pickup_time  TEXT,
    vehicle      TEXT
);

CREATE TABLE IF NOT EXISTS ngos (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER REFERENCES users(id),
    name        TEXT    NOT NULL,
    area        TEXT,
    contact     TEXT,
    email       TEXT,
    phone       TEXT,
    verified    INTEGER NOT NULL DEFAULT 0,
    pickups     INTEGER NOT NULL DEFAULT 0,
    icon        TEXT    DEFAULT '🤝'
);

CREATE TABLE IF NOT EXISTS staff_members (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER REFERENCES users(id),
    name        TEXT    NOT NULL,
    role        TEXT,
    bank_id     INTEGER REFERENCES food_banks(id),
    bank_name   TEXT,
    shifts      TEXT,
    email       TEXT,
    status      TEXT    NOT NULL DEFAULT 'active',
    joined      TEXT    NOT NULL DEFAULT (date('now'))
);

CREATE TABLE IF NOT EXISTS pickup_logs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    donation_id  INTEGER REFERENCES donations(id),
    ngo_id       INTEGER REFERENCES ngos(id),
    ngo_name     TEXT,
    contact      TEXT,
    pickup_date  TEXT,
    pickup_time  TEXT,
    vehicle      TEXT,
    notes        TEXT,
    status       TEXT    DEFAULT 'scheduled',
    created_at   TEXT    DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_donations_status  ON donations(status);
CREATE INDEX IF NOT EXISTS idx_donations_expiry  ON donations(expiry);
CREATE INDEX IF NOT EXISTS idx_donations_bank    ON donations(bank_id);
CREATE INDEX IF NOT EXISTS idx_users_email       ON users(email);
"""

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.executescript(SCHEMA)
    db.commit()
    db.close()

def seed_database():
    db = get_db()
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0:
        return

    today = date.today()
    def d(n): return str(today + timedelta(days=n))

    users = [
        ("Admin User",            "admin@foodbridge.org",       "Admin@123",    "admin",    "FoodBridge HQ",              "+91 80 1234 5678",  "Bengaluru",   1),
        ("Divya Krishnan",        "divya@foodbridge.org",       "Staff@123",    "staff",    "FoodBridge Staff",           "+91 98765 00001",   "Koramangala", 1),
        ("Mohan Rao",             "mohan@foodbridge.org",       "Staff@123",    "staff",    "FoodBridge Staff",           "+91 98765 00002",   "Whitefield",  1),
        ("FreshMart Store",       "freshmart@store.com",        "Donor@123",    "donor",    "FreshMart Pvt Ltd",          "+91 96432 10987",   "Indiranagar", 1),
        ("Ramesh Joshi",          "ramesh@bigbasket.com",       "Donor@123",    "donor",    "Big Basket Surplus",         "+91 98765 43210",   "Koramangala", 1),
        ("Hotel Leela Kitchen",   "donate@hotelleela.com",      "Donor@123",    "donor",    "Hotel Leela Bengaluru",      "+91 80 2521 1234",  "Hebbal",      1),
        ("Manyata Canteen",       "canteen@manyata.com",        "Donor@123",    "donor",    "Manyata Tech Park",          "+91 97543 21099",   "Whitefield",  1),
        ("Nilgiris 1905",         "surplus@nilgiris.com",       "Donor@123",    "donor",    "Nilgiris Supermarket",       "+91 90876 54321",   "Koramangala", 1),
        ("Metro Cash & Carry",    "donate@metro.in",            "Donor@123",    "donor",    "Metro India",                "+91 92098 76543",   "Indiranagar", 1),
        ("Robin Hood Army BLR",   "nisha@robinhoodarmy.com",    "Ngo@123",      "receiver", "Robin Hood Army",            "+91 99001 99001",   "Koramangala", 1),
        ("Akshaya Patra Blr",     "pickup@akshayapatra.org",    "Ngo@123",      "receiver", "Akshaya Patra Foundation",   "+91 80 3014 7777",  "Whitefield",  1),
        ("Feeding India BLR",     "blr@feedingindia.org",       "Ngo@123",      "receiver", "Feeding India (Zomato)",     "+91 124 621 1007",  "JP Nagar",    1),
        ("Bangalore Zakat Fdn",   "bzf@charity.org",            "Ngo@123",      "receiver", "Bangalore Zakat Foundation", "+91 80 4567 8901",  "Hebbal",      0),
        ("Swabhiman Foundation",  "sw@swabhiman.org",           "Ngo@123",      "receiver", "Swabhiman Foundation",       "+91 80 2341 5678",  "Indiranagar", 1),
    ]
    for u in users:
        db.execute(
            "INSERT INTO users (name,email,password,role,org,phone,area,verified) VALUES (?,?,?,?,?,?,?,?)",
            (u[0], u[1], hash_password(u[2]), u[3], u[4], u[5], u[6], u[7])
        )

    banks = [
        ("Asha Food Bank",   "Koramangala, Bengaluru", "Priya Sharma",  "+91 98765 43210", "asha@foodbridge.org",     500, 380, "Mon–Sat 9am–6pm",  12.9352, 77.6245),
        ("Anna Daan Centre", "Whitefield, Bengaluru",  "Rajan Pillai",  "+91 98654 32109", "annadaan@foodbridge.org", 800, 520, "Daily 8am–8pm",    12.9698, 77.7500),
        ("Nourish Hub",      "Hebbal, Bengaluru",      "Meera Nair",    "+91 97543 21098", "nourish@foodbridge.org",  350, 290, "Tue–Sun 10am–5pm", 13.0358, 77.5970),
        ("Seva Food Store",  "JP Nagar, Bengaluru",    "Suresh Kumar",  "+91 96432 10987", "seva@foodbridge.org",     600, 180, "Mon–Fri 9am–7pm",  12.9063, 77.5857),
        ("Hope Harvest",     "Indiranagar, Bengaluru", "Kavitha Reddy", "+91 95321 09876", "hope@foodbridge.org",     450, 410, "Daily 7am–9pm",    12.9784, 77.6408),
    ]
    for b in banks:
        db.execute(
            "INSERT INTO food_banks (name,location,manager,contact,email,capacity,current,open_hours,lat,lng) VALUES (?,?,?,?,?,?,?,?,?,?)",
            b
        )

    donations = [
        (5, "Ramesh Joshi",        "Big Basket Surplus",    "Mixed Vegetables (Spinach, Carrots, Beans)", "Vegetables",  25,  "kg",       d(2),   1, "Koramangala, Bengaluru", "available",  "🥦", "+91 98765 43210"),
        (6, "Hotel Leela Kitchen", "Hotel Leela Bengaluru", "Biryani & Dal (packed portions)",            "Cooked Food", 40,  "servings", d(1),   3, "Hebbal, Bengaluru",      "available",  "🍛", "+91 80 2521 1234"),
        (7, "Manyata Canteen",     "Manyata Tech Park",     "Whole Wheat Bread Loaves",                   "Packaged",    60,  "units",    d(3),   2, "Whitefield, Bengaluru",  "available",  "🍞", "+91 97543 21099"),
        (4, "FreshMart Store",     "FreshMart Pvt Ltd",     "Bananas & Fresh Apples",                     "Fruits",      18,  "kg",       d(6),   5, "Indiranagar, Bengaluru", "reserved",   "🍌", "+91 96432 10987"),
        (5, "Ramesh Joshi",        "Big Basket Surplus",    "Basmati Rice (premium grade)",               "Dry Goods",   50,  "kg",       d(180), 1, "Koramangala, Bengaluru", "available",  "🌾", "+91 98765 43210"),
        (8, "Nilgiris 1905",       "Nilgiris Supermarket",  "Biscuits & Snack Assorted Packs",            "Packaged",    120, "packs",    d(95),  4, "JP Nagar, Bengaluru",    "available",  "🍪", "+91 90876 54321"),
        (8, "Nilgiris 1905",       "Nilgiris Supermarket",  "Fortified Atta (wheat flour)",               "Dry Goods",   30,  "kg",       d(145), 2, "Whitefield, Bengaluru",  "picked_up",  "🌾", "+91 90876 54321"),
        (9, "Metro Cash & Carry",  "Metro India",           "Canned Tomatoes & Kidney Beans",             "Canned",      200, "cans",     d(300), 5, "Indiranagar, Bengaluru", "available",  "🥫", "+91 92098 76543"),
        (6, "Hotel Leela Kitchen", "Hotel Leela Bengaluru", "Packaged Mango Juice Boxes",                 "Beverages",   80,  "units",    d(75),  3, "Hebbal, Bengaluru",      "available",  "🧃", "+91 80 2521 1234"),
        (4, "FreshMart Store",     "FreshMart Pvt Ltd",     "Pasteurized Full Cream Milk (1L packs)",     "Dairy",       100, "litres",   d(1),   1, "Koramangala, Bengaluru", "available",  "🥛", "+91 96432 10987"),
        (7, "Manyata Canteen",     "Manyata Tech Park",     "Aashirvaad Atta (5kg packs)",                "Dry Goods",   40,  "packs",    d(120), 4, "JP Nagar, Bengaluru",    "available",  "🌾", "+91 97543 21099"),
        (6, "Hotel Leela Kitchen", "Hotel Leela Bengaluru", "Sambar & Rice Portions (sealed)",            "Cooked Food", 55,  "servings", d(0),   2, "Whitefield, Bengaluru",  "available",  "🍲", "+91 80 2521 1234"),
    ]
    for don in donations:
        db.execute(
            "INSERT INTO donations (donor_id,donor_name,org,item,type,qty,unit,expiry,bank_id,location,status,emoji,contact) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            don
        )

    ngos = [
        (10, "Robin Hood Army BLR",  "Koramangala", "Nisha Patel",   "blr@robinhoodarmy.com",   "+91 99001 99001", 1, 28, "🦺"),
        (11, "Akshaya Patra Blr",    "Whitefield",  "Vijay Mohan",   "pickup@akshayapatra.org", "+91 80 3014 7777",1, 34, "🏫"),
        (12, "Feeding India BLR",    "JP Nagar",    "Arjun Seth",    "blr@feedingindia.org",    "+91 124 621 1007",1, 19, "🍽️"),
        (13, "Bangalore Zakat Fdn",  "Hebbal",      "Imran Qureshi", "bzf@charity.org",         "+91 80 4567 8901",0, 7,  "🌙"),
        (14, "Swabhiman Foundation", "Indiranagar", "Deepa Rao",     "sw@swabhiman.org",        "+91 80 2341 5678",1, 22, "🤝"),
    ]
    for n in ngos:
        db.execute(
            "INSERT INTO ngos (user_id,name,area,contact,email,phone,verified,pickups,icon) VALUES (?,?,?,?,?,?,?,?,?)",
            n
        )

    staff = [
        (2, "Divya Krishnan", "Inventory Manager",  1, "Asha Food Bank",   "Mon–Sat",  "divya@foodbridge.org",  "active",   "2023-04-15"),
        (3, "Mohan Rao",      "Pickup Coordinator", 2, "Anna Daan Centre", "Tue–Sun",  "mohan@foodbridge.org",  "active",   "2022-11-01"),
        (1, "Fatima Shaikh",  "Distribution Head",  3, "Nourish Hub",      "Daily",    "fatima@foodbridge.org", "on-leave", "2023-07-20"),
        (1, "Sandeep Nair",   "Volunteer Lead",     5, "Hope Harvest",     "Weekends", "sandeep@foodbridge.org","active",   "2024-01-10"),
        (1, "Lakshmi Prasad", "Logistics Officer",  4, "Seva Food Store",  "Mon–Fri",  "lakshmi@foodbridge.org","active",   "2023-09-05"),
    ]
    for s in staff:
        db.execute(
            "INSERT INTO staff_members (user_id,name,role,bank_id,bank_name,shifts,email,status,joined) VALUES (?,?,?,?,?,?,?,?,?)",
            s
        )

    db.execute("UPDATE donations SET reserved_by='Robin Hood Army BLR', pickup_date=? WHERE id=4", (d(2),))
    db.execute("UPDATE donations SET picked_by='Akshaya Patra Blr', pickup_date=? WHERE id=7", (d(-5),))
    db.commit()
    print("✅ Database seeded!")

# ─────────────────────────────────────────────
# API ROUTES — AUTH
# ─────────────────────────────────────────────
@app.route("/api/auth/register", methods=["POST"])
def register():
    data  = request.get_json() or {}
    name  = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    pwd   = data.get("password") or ""
    role  = data.get("role") or "donor"
    org   = data.get("org") or ""
    phone = data.get("phone") or ""
    area  = data.get("area") or ""

    if not name or not email or not pwd:
        return jsonify({"error": "Name, email and password are required"}), 400
    if role not in ("admin", "staff", "donor", "receiver"):
        return jsonify({"error": "Invalid role"}), 400
    if len(pwd) < 6:
        return jsonify({"error": "Password must be at least 6 characters"}), 400
    if query("SELECT id FROM users WHERE email=?", (email,), one=True):
        return jsonify({"error": "Email already registered"}), 409

    uid = mutate(
        "INSERT INTO users (name,email,password,role,org,phone,area,verified) VALUES (?,?,?,?,?,?,?,?)",
        (name, email, hash_password(pwd), role, org, phone, area, 0)
    )

    if role == "receiver":
        mutate("INSERT INTO ngos (user_id,name,area,contact,email,phone,verified) VALUES (?,?,?,?,?,?,0)",
               (uid, org or name, area, name, email, phone))

    token = create_token(uid, role)
    user  = row_to_dict(query("SELECT id,name,email,role,org,phone,area,verified FROM users WHERE id=?", (uid,), one=True))
    return jsonify({"token": token, "user": user}), 201


@app.route("/api/auth/login", methods=["POST"])
def login():
    data  = request.get_json() or {}
    email = (data.get("email") or "").strip().lower()
    pwd   = data.get("password") or ""

    user = query("SELECT * FROM users WHERE email=?", (email,), one=True)
    if not user or not check_password(pwd, user["password"]):
        return jsonify({"error": "Invalid email or password"}), 401

    token = create_token(user["id"], user["role"])
    safe  = {k: user[k] for k in ("id","name","email","role","org","phone","area","verified")}
    return jsonify({"token": token, "user": safe}), 200


@app.route("/api/auth/logout", methods=["POST"])
def logout():
    auth  = request.headers.get("Authorization", "")
    token = auth.replace("Bearer ", "").strip()
    revoke_token(token)
    return jsonify({"message": "Logged out"}), 200


@app.route("/api/auth/me", methods=["GET"])
@login_required()
def me():
    user = row_to_dict(query("SELECT id,name,email,role,org,phone,area,verified FROM users WHERE id=?", (g.user_id,), one=True))
    return jsonify(user)

# ─────────────────────────────────────────────
# API ROUTES — USERS
# ─────────────────────────────────────────────
@app.route("/api/users", methods=["GET"])
@login_required(["admin"])
def list_users():
    return jsonify(rows_to_list(query("SELECT id,name,email,role,org,phone,area,verified,created_at FROM users ORDER BY id")))

@app.route("/api/users/<int:uid>", methods=["PUT"])
@login_required(["admin"])
def update_user(uid):
    data = request.get_json() or {}
    mutate("UPDATE users SET name=COALESCE(?,name), org=COALESCE(?,org), phone=COALESCE(?,phone), verified=COALESCE(?,verified) WHERE id=?",
           (data.get("name"), data.get("org"), data.get("phone"), data.get("verified"), uid))
    return jsonify({"message": "Updated"})

# ─────────────────────────────────────────────
# API ROUTES — FOOD BANKS
# ─────────────────────────────────────────────
@app.route("/api/banks", methods=["GET"])
@login_required()
def list_banks():
    banks = rows_to_list(query("SELECT * FROM food_banks ORDER BY id"))
    for b in banks:
        b["items_available"] = query(
            "SELECT COUNT(*) as c FROM donations WHERE bank_id=? AND status='available'",
            (b["id"],), one=True
        )["c"]
    return jsonify(banks)

@app.route("/api/banks", methods=["POST"])
@login_required(["admin"])
def add_bank():
    d   = request.get_json() or {}
    bid = mutate("INSERT INTO food_banks (name,location,manager,contact,email,capacity,current,open_hours) VALUES (?,?,?,?,?,?,?,?)",
                 (d["name"], d["location"], d.get("manager"), d.get("contact"), d.get("email"),
                  d.get("capacity", 500), 0, d.get("open_hours", "")))
    return jsonify({"id": bid, "message": "Food bank created"}), 201

# ─────────────────────────────────────────────
# API ROUTES — DONATIONS
# ─────────────────────────────────────────────
@app.route("/api/donations", methods=["GET"])
@login_required()
def list_donations():
    role   = g.role
    uid    = g.user_id
    status = request.args.get("status")
    bank   = request.args.get("bank_id")

    sql  = "SELECT d.*, fb.name as bank_name FROM donations d JOIN food_banks fb ON d.bank_id=fb.id WHERE 1=1"
    args = []

    if role == "donor":
        sql += " AND d.donor_id=?"
        args.append(uid)

    if status:
        sql += " AND d.status=?"
        args.append(status)
    if bank:
        sql += " AND d.bank_id=?"
        args.append(int(bank))

    sql += " ORDER BY d.id DESC"
    return jsonify(rows_to_list(query(sql, args)))


@app.route("/api/donations", methods=["POST"])
@login_required(["admin","staff","donor"])
def add_donation():
    d    = request.get_json() or {}
    user = row_to_dict(query("SELECT * FROM users WHERE id=?", (g.user_id,), one=True))

    emojis = {"Vegetables":"🥦","Fruits":"🍎","Dry Goods":"🌾","Cooked Food":"🍲",
               "Packaged":"📦","Dairy":"🥛","Beverages":"🧃","Canned":"🥫"}
    emoji = emojis.get(d.get("type", ""), "🍱")

    bank = row_to_dict(query("SELECT location FROM food_banks WHERE id=?", (d.get("bank_id"),), one=True))
    loc  = bank["location"] if bank else "Bengaluru"

    did = mutate(
        "INSERT INTO donations (donor_id,donor_name,org,item,type,qty,unit,expiry,bank_id,location,status,emoji,contact,storage_req,notes) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (g.user_id, user["name"], user["org"] or d.get("org", ""),
         d["item"], d["type"], d["qty"], d.get("unit", "kg"),
         d["expiry"], d["bank_id"], loc, "available",
         emoji, user["phone"] or d.get("contact", ""),
         d.get("storage_req", ""), d.get("notes", ""))
    )
    return jsonify({"id": did, "message": "Donation registered successfully"}), 201


@app.route("/api/donations/<int:did>", methods=["GET"])
@login_required()
def get_donation(did):
    row = row_to_dict(query(
        "SELECT d.*, fb.name as bank_name, fb.open_hours, fb.contact as bank_contact FROM donations d JOIN food_banks fb ON d.bank_id=fb.id WHERE d.id=?",
        (did,), one=True))
    if not row:
        return jsonify({"error": "Not found"}), 404
    return jsonify(row)


@app.route("/api/donations/<int:did>", methods=["PUT"])
@login_required(["admin","staff"])
def update_donation(did):
    d = request.get_json() or {}
    mutate("UPDATE donations SET status=COALESCE(?,status), reserved_by=COALESCE(?,reserved_by), picked_by=COALESCE(?,picked_by), notes=COALESCE(?,notes) WHERE id=?",
           (d.get("status"), d.get("reserved_by"), d.get("picked_by"), d.get("notes"), did))
    return jsonify({"message": "Updated"})


@app.route("/api/donations/<int:did>", methods=["DELETE"])
@login_required(["admin"])
def delete_donation(did):
    mutate("DELETE FROM donations WHERE id=?", (did,))
    return jsonify({"message": "Deleted"})

# ─────────────────────────────────────────────
# API ROUTES — PICKUP
# ─────────────────────────────────────────────
@app.route("/api/pickups/schedule", methods=["POST"])
@login_required(["admin","staff","receiver"])
def schedule_pickup():
    d   = request.get_json() or {}
    did = d.get("donation_id")
    if not did:
        return jsonify({"error": "donation_id required"}), 400

    donation = query("SELECT * FROM donations WHERE id=? AND status='available'", (did,), one=True)
    if not donation:
        return jsonify({"error": "Item not available"}), 404

    user     = row_to_dict(query("SELECT * FROM users WHERE id=?", (g.user_id,), one=True))
    ngo      = row_to_dict(query("SELECT * FROM ngos WHERE user_id=?", (g.user_id,), one=True))
    ngo_name = ngo["name"] if ngo else user["name"]

    mutate("UPDATE donations SET status='reserved', reserved_by=?, pickup_date=?, pickup_time=?, vehicle=? WHERE id=?",
           (ngo_name, d.get("pickup_date"), d.get("pickup_time"), d.get("vehicle"), did))

    log_id = mutate(
        "INSERT INTO pickup_logs (donation_id,ngo_id,ngo_name,contact,pickup_date,pickup_time,vehicle,notes,status) VALUES (?,?,?,?,?,?,?,?,?)",
        (did, ngo["id"] if ngo else None, ngo_name, d.get("contact", ""),
         d.get("pickup_date"), d.get("pickup_time", ""), d.get("vehicle", ""), d.get("notes", ""), "scheduled")
    )
    return jsonify({"log_id": log_id, "message": "Pickup scheduled successfully"}), 201


@app.route("/api/pickups/confirm/<int:did>", methods=["POST"])
@login_required(["admin","staff","receiver"])
def confirm_pickup(did):
    user     = row_to_dict(query("SELECT * FROM users WHERE id=?", (g.user_id,), one=True))
    ngo      = row_to_dict(query("SELECT * FROM ngos WHERE user_id=?", (g.user_id,), one=True))
    ngo_name = ngo["name"] if ngo else user["name"]

    mutate("UPDATE donations SET status='picked_up', picked_by=? WHERE id=?", (ngo_name, did))
    mutate("UPDATE pickup_logs SET status='completed' WHERE donation_id=? AND status='scheduled'", (did,))
    if ngo:
        mutate("UPDATE ngos SET pickups=pickups+1 WHERE id=?", (ngo["id"],))
    return jsonify({"message": "Pickup confirmed"})


@app.route("/api/pickups", methods=["GET"])
@login_required()
def my_pickups():
    user     = row_to_dict(query("SELECT * FROM users WHERE id=?", (g.user_id,), one=True))
    ngo      = row_to_dict(query("SELECT * FROM ngos WHERE user_id=?", (g.user_id,), one=True))
    ngo_name = ngo["name"] if ngo else user["name"]

    rows = rows_to_list(query(
        "SELECT d.*, fb.name as bank_name FROM donations d JOIN food_banks fb ON d.bank_id=fb.id WHERE d.reserved_by=? OR d.picked_by=? ORDER BY d.id DESC",
        (ngo_name, ngo_name)
    ))
    return jsonify(rows)

# ─────────────────────────────────────────────
# API ROUTES — NGOs
# ─────────────────────────────────────────────
@app.route("/api/ngos", methods=["GET"])
@login_required()
def list_ngos():
    return jsonify(rows_to_list(query("SELECT * FROM ngos ORDER BY pickups DESC")))

@app.route("/api/ngos/<int:nid>/verify", methods=["POST"])
@login_required(["admin"])
def verify_ngo(nid):
    mutate("UPDATE ngos SET verified=1 WHERE id=?", (nid,))
    mutate("UPDATE users SET verified=1 WHERE id=(SELECT user_id FROM ngos WHERE id=?)", (nid,))
    return jsonify({"message": "NGO verified"})

# ─────────────────────────────────────────────
# API ROUTES — STAFF
# ─────────────────────────────────────────────
@app.route("/api/staff", methods=["GET"])
@login_required(["admin","staff"])
def list_staff():
    return jsonify(rows_to_list(query("SELECT * FROM staff_members ORDER BY id")))

@app.route("/api/staff", methods=["POST"])
@login_required(["admin"])
def add_staff():
    d    = request.get_json() or {}
    bank = row_to_dict(query("SELECT name FROM food_banks WHERE id=?", (d.get("bank_id"),), one=True))
    sid  = mutate("INSERT INTO staff_members (name,role,bank_id,bank_name,shifts,email,status) VALUES (?,?,?,?,?,?,?)",
                  (d["name"], d.get("role","Volunteer"), d.get("bank_id"), bank["name"] if bank else "",
                   d.get("shifts",""), d.get("email",""), "active"))
    return jsonify({"id": sid, "message": "Staff added"}), 201

# ─────────────────────────────────────────────
# API ROUTES — ALERTS & ANALYTICS
# ─────────────────────────────────────────────
@app.route("/api/alerts", methods=["GET"])
@login_required()
def expiry_alerts():
    week_str = str(date.today() + timedelta(days=7))
    rows = rows_to_list(query(
        "SELECT d.*, fb.name as bank_name FROM donations d JOIN food_banks fb ON d.bank_id=fb.id WHERE d.expiry <= ? AND d.status NOT IN ('picked_up','expired') ORDER BY d.expiry ASC",
        (week_str,)
    ))
    return jsonify(rows)

@app.route("/api/analytics", methods=["GET"])
@login_required(["admin","staff"])
def analytics():
    total    = query("SELECT COUNT(*) as c FROM donations", one=True)["c"]
    avail    = query("SELECT COUNT(*) as c FROM donations WHERE status='available'", one=True)["c"]
    reserved = query("SELECT COUNT(*) as c FROM donations WHERE status='reserved'", one=True)["c"]
    picked   = query("SELECT COUNT(*) as c FROM donations WHERE status='picked_up'", one=True)["c"]
    by_type  = rows_to_list(query("SELECT type, COUNT(*) as count, SUM(qty) as total_qty FROM donations GROUP BY type ORDER BY count DESC"))
    by_bank  = rows_to_list(query("SELECT fb.name, COUNT(d.id) as donations, SUM(CASE WHEN d.status='available' THEN 1 ELSE 0 END) as available FROM food_banks fb LEFT JOIN donations d ON d.bank_id=fb.id GROUP BY fb.id"))
    return jsonify({
        "totals":        {"total": total, "available": avail, "reserved": reserved, "picked_up": picked},
        "by_type":       by_type,
        "by_bank":       by_bank,
        "recovery_rate": round((picked / total * 100) if total else 0, 1)
    })

@app.route("/api/dashboard", methods=["GET"])
@login_required()
def dashboard_stats():
    role      = g.role
    uid       = g.user_id
    today_str = str(date.today())
    in3_str   = str(date.today() + timedelta(days=3))

    stats = {}
    if role in ("admin", "staff"):
        stats["available"]     = query("SELECT COUNT(*) as c FROM donations WHERE status='available'", one=True)["c"]
        stats["expiring_soon"] = query("SELECT COUNT(*) as c FROM donations WHERE expiry<=? AND expiry>=? AND status!='picked_up'", (in3_str, today_str), one=True)["c"]
        stats["expired"]       = query("SELECT COUNT(*) as c FROM donations WHERE expiry<? AND status='available'", (today_str,), one=True)["c"]
        stats["total"]         = query("SELECT COUNT(*) as c FROM donations", one=True)["c"]
        stats["picked_up"]     = query("SELECT COUNT(*) as c FROM donations WHERE status='picked_up'", one=True)["c"]
        stats["ngos"]          = query("SELECT COUNT(*) as c FROM ngos", one=True)["c"]
    elif role == "donor":
        stats["my_donations"]  = query("SELECT COUNT(*) as c FROM donations WHERE donor_id=?", (uid,), one=True)["c"]
        stats["picked_up"]     = query("SELECT COUNT(*) as c FROM donations WHERE donor_id=? AND status='picked_up'", (uid,), one=True)["c"]
        stats["total_qty"]     = query("SELECT COALESCE(SUM(qty),0) as c FROM donations WHERE donor_id=?", (uid,), one=True)["c"]
    elif role == "receiver":
        user  = row_to_dict(query("SELECT name FROM users WHERE id=?", (uid,), one=True))
        ngo   = row_to_dict(query("SELECT name FROM ngos WHERE user_id=?", (uid,), one=True))
        nname = ngo["name"] if ngo else user["name"]
        stats["available"]     = query("SELECT COUNT(*) as c FROM donations WHERE status='available'", one=True)["c"]
        stats["expiring_soon"] = query("SELECT COUNT(*) as c FROM donations WHERE expiry<=? AND status='available'", (in3_str,), one=True)["c"]
        stats["my_pickups"]    = query("SELECT COUNT(*) as c FROM donations WHERE (reserved_by=? OR picked_by=?)", (nname, nname), one=True)["c"]

    return jsonify(stats)

# ─────────────────────────────────────────────
# HEALTH CHECK (Render uses this)
# ─────────────────────────────────────────────
@app.route("/health")
def health():
    return jsonify({"status": "ok"}), 200

# ─────────────────────────────────────────────
# SERVE FRONTEND (must be last)
# ─────────────────────────────────────────────
@app.route("/")
@app.route("/<path:p>")
def index(p=None):
    return send_from_directory(BASE_DIR, "index.html")

# ─────────────────────────────────────────────
# INIT ON IMPORT — called by gunicorn too
# ─────────────────────────────────────────────
init_db()
with app.app_context():
    seed_database()

# ─────────────────────────────────────────────
# LOCAL DEV
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print("\n" + "="*54)
    print("  🌱  FoodBridge Server Running")
    print("  ➜   http://localhost:5000")
    print("="*54)
    print("\n  Demo Credentials:")
    print("  Admin  : admin@foodbridge.org  / Admin@123")
    print("  Staff  : divya@foodbridge.org  / Staff@123")
    print("  Donor  : freshmart@store.com   / Donor@123")
    print("  NGO    : nisha@robinhoodarmy.com / Ngo@123")
    print("="*54 + "\n")
    app.run(debug=False, port=5000, host="0.0.0.0")

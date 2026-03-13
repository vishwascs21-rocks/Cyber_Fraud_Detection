from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
from datetime import datetime
import numpy as np  # Fixed: Added missing numpy import

# ---------------- APP CONFIG ----------------

app = Flask(
    __name__,
    template_folder="../frontend/templates",
    static_folder="../frontend/static"
)

app.secret_key = "cyber_fraud_secret_key"


# ---------------- DATABASE INIT ----------------

def init_db():
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()

    # users table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password_hash TEXT
    )
    """)

    # logs table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS logs(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        type TEXT,
        input_data TEXT,
        result TEXT,
        timestamp TEXT
    )
    """)

    conn.commit()
    conn.close()


init_db()


# ---------------- SAVE LOG FUNCTION ----------------

def save_log(type_name, input_data, result):
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()

    cursor.execute(
        "INSERT INTO logs(type,input_data,result,timestamp) VALUES(?,?,?,?)",
        (type_name, input_data, result,
         datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    )

    conn.commit()
    conn.close()


# ---------------- ROOT ----------------

@app.route("/")
def root():
    return redirect(url_for("login"))


# ---------------- REGISTER ----------------

@app.route("/register", methods=["POST"])
def register():
    username = request.form["username"]
    password = request.form["password"]
    confirm = request.form["confirm_password"]

    if password != confirm:
        return render_template("login.html",
                               error="Passwords do not match",
                               form_type="register")

    hashed = generate_password_hash(password)

    try:
        conn = sqlite3.connect("database.db")
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO users(username,password_hash) VALUES(?,?)",
            (username, hashed)
        )
        conn.commit()
        conn.close()

        return render_template("login.html",
                               success_msg="Registration Successful. Please Login.",
                               form_type="login")

    except sqlite3.IntegrityError:
        return render_template("login.html",
                               error="Username already exists",
                               form_type="register")


# ---------------- LOGIN ----------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        conn = sqlite3.connect("database.db")
        cursor = conn.cursor()
        cursor.execute(
            "SELECT password_hash FROM users WHERE username=?",
            (username,)
        )
        user = cursor.fetchone()
        conn.close()

        if user and check_password_hash(user[0], password):
            session["logged_in"] = True
            session["username"] = username
            return redirect(url_for("home"))
        else:
            return render_template("login.html",
                                   error="Invalid Username or Password",
                                   form_type="login")

    return render_template("login.html", form_type="login")
# ----------- DASHBOARD PAGE ------------

@app.route("/dashboard")
def dashboard():
    if not session.get("logged_in"):
        return redirect(url_for("login"))
    return render_template("dashboard.html") 
    return redirect(url_for("home"))
    return redirect(url_for("dashboard"))

# ---------------- HOME ----------------

@app.route("/home")
def home():
    if not session.get("logged_in"):
        return redirect(url_for("login"))
    return render_template("index.html")


# ---------------- PHISHING PAGE ----------------

@app.route("/phishing")
def phishing():
    if not session.get("logged_in"):
        return redirect(url_for("login"))
    return render_template("phishing.html")


@app.route("/check_phishing", methods=["POST"])
def check_phishing():
    data = request.get_json()
    url = data.get("url", "")

    phishing_keywords = [
        "login", "verify", "update", "bank", "secure", "account", "password",
        "confirm", "alert", "suspicious", "click", "urgent", "free", "win",
        "prize", "offer", "claim", "money", "transfer", "payment"
    ]
    
    known_phishing_urls = [
        "fakebank-login.com", "secure-paypal-update.net", "amazon-verify-account.org"
    ]

    if any(word in url.lower() for word in phishing_keywords) or url.lower() in known_phishing_urls:
        result = "⚠️ Phishing Website Detected"
    else:
        result = "✅ Verified Website"

    save_log("Phishing", url, result)
    return jsonify({"result": result})


# ---------------- UPI PAGE ----------------

HIGH_RISK_CITIES = ["unknown", "international"]
BLACKLIST_NUMBERS = ["9999999999", "8888888888"]

@app.route("/upi")
def upi():
    if not session.get("logged_in"):
        return redirect(url_for("login"))
    return render_template("upi.html")

def extract_transaction_features(sender_number, receiver_number, sender_age, receiver_age, 
                                 sender_account_age_days, receiver_account_age_days, 
                                 sender_city, receiver_city, amount, transaction_time, 
                                 sender_transaction_count_day, receiver_transaction_count_day, 
                                 device_change, ip_change):
    features = []
    features.append(float(amount))
    features.append(1 if sender_number == receiver_number else 0)
    features.append(1 if receiver_number in BLACKLIST_NUMBERS else 0)
    features.append(1 if sender_account_age_days < 30 else 0)
    features.append(1 if receiver_account_age_days < 30 else 0)
    features.append(1 if sender_transaction_count_day > 20 else 0)
    features.append(1 if receiver_transaction_count_day > 20 else 0)
    features.append(int(device_change))
    features.append(int(ip_change))
    features.append(1 if sender_city.lower() in HIGH_RISK_CITIES else 0)
    features.append(1 if receiver_city.lower() in HIGH_RISK_CITIES else 0)
    age_gap = abs(sender_age - receiver_age)
    features.append(age_gap)
    hour = datetime.fromtimestamp(transaction_time).hour
    features.append(1 if hour < 5 or hour > 23 else 0)

    return np.array(features)

@app.route("/check_upi", methods=["POST"])
def check_upi():
    data = request.get_json()
    
    # Process features
    features = extract_transaction_features(
        data.get("sender_number"), data.get("receiver_number"),
        int(data.get("sender_age", 0)), int(data.get("receiver_age", 0)),
        int(data.get("sender_account_age", 0)), int(data.get("receiver_account_age", 0)),
        data.get("sender_city", ""), data.get("receiver_city", ""),
        data.get("amount", 0), datetime.now().timestamp(),
        int(data.get("sender_count", 0)), int(data.get("receiver_count", 0)),
        data.get("device_change", 0), data.get("ip_change", 0)
    )

    # Simple heuristic logic (can be replaced by model.predict)
    if features[2] == 1 or features[4] == 1 or features[0] > 50000:
        result = "🚨 High Risk UPI Transaction"
    else:
        result = "✅ Transaction Safe"

    save_log("UPI", f"To: {data.get('receiver_number')}, Amt: {data.get('amount')}", result)
    return jsonify({"result": result})


# ---------------- DARKWEB PAGE ----------------

@app.route("/darkweb")
def darkweb():
    if not session.get("logged_in"):
        return redirect(url_for("login"))
    return render_template("darkweb.html")


@app.route("/check_darkweb", methods=["POST"])
def check_darkweb():
    data = request.get_json()
    email = data.get("email", "")
    leaked_emails = ["test@gmail.com", "admin@yahoo.com", "breach1@gmail.com"] # Add your list here

    if email.lower() in leaked_emails:
        result = "⚠️ Email Found in Dark Web Breach"
    else:
        result = "✅ Email Not Found in Dark Web"

    save_log("DarkWeb", email, result)
    return jsonify({"result": result})


# ---------------- SMS PAGE ----------------

@app.route("/sms")
def sms():
    if not session.get("logged_in"):
        return redirect(url_for("login"))
    return render_template("sms.html")


@app.route("/check_sms", methods=["POST"])
def check_sms():
    data = request.get_json()
    message = data.get("message", "")
    spam_keywords = ["win", "prize", "lottery", "free", "urgent", "claim"]

    if any(word in message.lower() for word in spam_keywords):
        result = "⚠️ Spam SMS Detected"
    else:
        result = "✅ Legitimate SMS"

    save_log("SMS", message, result)
    return jsonify({"result": result})


# ---------------- CALL PAGE ----------------

BLACK_LISTED_NUMBERS = ["9876543210", "1400123456", "1800999000", "9008732840"]

@app.route("/call")
def call():
    if not session.get("logged_in"):
        return redirect(url_for("login"))
    return render_template("call.html")

@app.route("/check_call", methods=["POST"])
def check_call():
    data = request.get_json()
    phone_number = data.get("phone_number", " ")
    duration = float(data.get("duration", 0))
    is_unknown = int(data.get("unknown_number", 0))
    
    if phone_number in BLACK_LISTED_NUMBERS:
        result = "🚨 CRITICAL: Number Reported as Scammer"
    elif is_unknown == 1 and duration < 30:
        result = "⚠️ SUSPICIOUS: Possible Vishing attempt"
    elif len(phone_number) < 10 or len(phone_number) > 15:
        result = "❌ INVALID: Check Number Format"
    else:
        result = "✅ Verified Call"

    save_log("Call", f"Num: {phone_number}, Duration: {duration}", result)
    return jsonify({"result": result})

# ---------------- ADMIN DASHBOARD ----------------

@app.route("/admin")
def admin():
    if not session.get("logged_in"):
        return redirect(url_for("login"))

    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM logs ORDER BY id DESC")
    logs = cursor.fetchall()
    conn.close()

    return render_template("admin.html", logs=logs)


# ---------------- LOGOUT ----------------

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------------- RUN SERVER ----------------

if __name__ == "__main__":
    app.run(debug=True)
     
     
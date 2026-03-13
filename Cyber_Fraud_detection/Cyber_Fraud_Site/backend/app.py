from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
from datetime import datetime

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

    except:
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
    url = data.get("url")

    # Expanded phishing detection logic with more keywords and known URLs
    phishing_keywords = [
        "login", "verify", "update", "bank", "secure", "account", "password",
        "confirm", "alert", "suspicious", "click", "urgent", "free", "win",
        "prize", "offer", "claim", "money", "transfer", "payment"
    ]
    
    known_phishing_urls = [
        "fakebank-login.com", "secure-paypal-update.net", "amazon-verify-account.org",
        "netflix-account-fix.com", "google-drive-share.ru", "microsoft-support-help.xyz",
        "apple-id-verify.co", "facebook-security-alert.com", "bankofamerica-secure.com",
        "chase-login-update.net", "wellsfargo-verify.org", "citi-bank-alert.com",
        "paypal-security-check.ru", "ebay-account-fix.xyz", "linkedin-update.co",
        "twitter-security-alert.com", "instagram-verify.net", "facebook-password-reset.org",
        "google-account-recovery.com", "microsoft-office-365.ru", "apple-support-help.xyz",
        "amazon-prime-renewal.co", "netflix-payment-update.net", "spotify-account-verify.org",
        "dropbox-file-share.com", "onedrive-security-alert.ru", "zoom-meeting-fix.xyz",
        "slack-workspace-update.co", "discord-server-verify.net", "reddit-account-recovery.org",
        "tiktok-security-check.com", "snapchat-password-reset.ru", "whatsapp-verify.xyz",
        "telegram-update.co", "signal-security-alert.net", "protonmail-account-fix.org",
        "gmail-login-secure.com", "outlook-mail-update.ru", "yahoo-mail-verify.xyz",
        "hotmail-password-reset.co", "icloud-account-recovery.net", "mega-file-share.org",
        "drive-google-update.com", "docs-google-verify.ru", "sheets-google-fix.xyz",
        "slides-google-update.co", "forms-google-secure.net", "calendar-google-alert.org",
        "photos-google-recovery.com", "youtube-account-verify.ru", "maps-google-update.xyz",
        "search-google-secure.co", "chrome-browser-fix.net", "firefox-update.org",
        "edge-microsoft-verify.com", "safari-apple-alert.ru", "opera-browser-update.xyz"
    ]

    if any(word in url.lower() for word in phishing_keywords) or url.lower() in known_phishing_urls:
        result = "⚠️ Phishing Website Detected"
    else:
        result = "✅ Verified Website"

    # Save log
    save_log("Phishing", url, result)

    return jsonify({"result": result})
# ---------------- UPI PAGE ----------------

@app.route("/upi")
def upi():

    if not session.get("logged_in"):
        return redirect(url_for("login"))

    return render_template("upi.html")

@app.route("/check_upi", methods=["POST"])
def check_upi():

    data = request.get_json()

    amount = float(data.get("amount"))
    location_change = int(data.get("location_change"))
    device_change = int(data.get("device_change", 0))

    # Known fraudulent UPI transaction patterns
    fraudulent_patterns = [
        {"amount": 75000, "location_change": 1, "device_change": 0},
        {"amount": 120000, "location_change": 1, "device_change": 1},
        {"amount": 50000, "location_change": 0, "device_change": 1},
        {"amount": 200000, "location_change": 1, "device_change": 1},
        {"amount": 30000, "location_change": 1, "device_change": 0},
        {"amount": 85000, "location_change": 1, "device_change": 0},
        {"amount": 150000, "location_change": 0, "device_change": 1},
        {"amount": 60000, "location_change": 1, "device_change": 1},
        {"amount": 95000, "location_change": 1, "device_change": 0},
        {"amount": 180000, "location_change": 0, "device_change": 1},
        {"amount": 25000, "location_change": 1, "device_change": 1},
        {"amount": 110000, "location_change": 1, "device_change": 0},
        {"amount": 70000, "location_change": 0, "device_change": 1},
        {"amount": 130000, "location_change": 1, "device_change": 1},
        {"amount": 40000, "location_change": 1, "device_change": 0},
        {"amount": 160000, "location_change": 0, "device_change": 1},
        {"amount": 80000, "location_change": 1, "device_change": 1},
        {"amount": 55000, "location_change": 1, "device_change": 0},
        {"amount": 140000, "location_change": 0, "device_change": 1},
        {"amount": 35000, "location_change": 1, "device_change": 1},
        {"amount": 105000, "location_change": 1, "device_change": 0},
        {"amount": 190000, "location_change": 0, "device_change": 1},
        {"amount": 45000, "location_change": 1, "device_change": 1},
        {"amount": 125000, "location_change": 1, "device_change": 0},
        {"amount": 65000, "location_change": 0, "device_change": 1},
        {"amount": 175000, "location_change": 1, "device_change": 1},
        {"amount": 28000, "location_change": 1, "device_change": 0},
        {"amount": 135000, "location_change": 0, "device_change": 1},
        {"amount": 72000, "location_change": 1, "device_change": 1},
        {"amount": 155000, "location_change": 1, "device_change": 0},
        {"amount": 38000, "location_change": 0, "device_change": 1},
        {"amount": 165000, "location_change": 1, "device_change": 1},
        {"amount": 52000, "location_change": 1, "device_change": 0},
        {"amount": 145000, "location_change": 0, "device_change": 1},
        {"amount": 78000, "location_change": 1, "device_change": 1},
        {"amount": 115000, "location_change": 1, "device_change": 0},
        {"amount": 32000, "location_change": 0, "device_change": 1},
        {"amount": 185000, "location_change": 1, "device_change": 1},
        {"amount": 58000, "location_change": 1, "device_change": 0},
        {"amount": 170000, "location_change": 0, "device_change": 1},
        {"amount": 42000, "location_change": 1, "device_change": 1},
        {"amount": 195000, "location_change": 1, "device_change": 0},
        {"amount": 68000, "location_change": 0, "device_change": 1},
        {"amount": 148000, "location_change": 1, "device_change": 1},
        {"amount": 26000, "location_change": 1, "device_change": 0},
        {"amount": 138000, "location_change": 0, "device_change": 1},
        {"amount": 92000, "location_change": 1, "device_change": 1},
        {"amount": 168000, "location_change": 1, "device_change": 0},
        {"amount": 34000, "location_change": 0, "device_change": 1},
        {"amount": 152000, "location_change": 1, "device_change": 1}
    ]

    # Check if input matches any known fraudulent pattern
    is_known_fraud = any(
        pattern["amount"] == amount and 
        pattern["location_change"] == location_change and 
        pattern["device_change"] == device_change 
        for pattern in fraudulent_patterns
    )

    # Enhanced fraud detection logic (demo)
    if is_known_fraud or amount > 50000 or location_change == 1 or device_change == 1:
        result = "⚠️ Fraudulent UPI Transaction Detected"
    else:
        result = "✅ Safe UPI Transaction"

    # Save log
    save_log("UPI", str(data), result)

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
    email = data.get("email")

    # Expanded demo dark web leaked emails database
    leaked_emails = [
        "test@gmail.com", "admin@yahoo.com", "user123@hotmail.com", "hack@example.com",
        "victim@outlook.com", "breached@protonmail.com", "leaked@icloud.com", "exposed@live.com",
        "compromised@gmail.com", "hacked@ymail.com", "stolen@live.co.uk", "leaked@me.com",
        "breach1@gmail.com", "breach2@yahoo.com", "breach3@hotmail.com", "breach4@outlook.com",
        "breach5@protonmail.com", "breach6@icloud.com", "breach7@live.com", "breach8@ymail.com",
        "breach9@me.com", "breach10@gmail.com", "breach11@yahoo.com", "breach12@hotmail.com",
        "breach13@outlook.com", "breach14@protonmail.com", "breach15@icloud.com", "breach16@live.com",
        "breach17@ymail.com", "breach18@me.com", "breach19@gmail.com", "breach20@yahoo.com",
        "breach21@hotmail.com", "breach22@outlook.com", "breach23@protonmail.com", "breach24@icloud.com",
        "breach25@live.com", "breach26@ymail.com", "breach27@me.com", "breach28@gmail.com",
        "breach29@yahoo.com", "breach30@hotmail.com", "breach31@outlook.com", "breach32@protonmail.com",
        "breach33@icloud.com", "breach34@live.com", "breach35@ymail.com", "breach36@me.com",
        "breach37@gmail.com", "breach38@yahoo.com", "breach39@hotmail.com", "breach40@outlook.com",
        "breach41@protonmail.com", "breach42@icloud.com", "breach43@live.com", "breach44@ymail.com",
        "breach45@me.com", "breach46@gmail.com", "breach47@yahoo.com", "breach48@hotmail.com",
        "breach49@outlook.com", "breach50@protonmail.com"
    ]

    if email.lower() in leaked_emails:
        result = "⚠️ Email Found in Dark Web Breach"
    else:
        result = "✅ Email Not Found in Dark Web"

    # Save log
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
    message = data.get("message")

    # Simple spam keyword detection
    spam_keywords = [
        "win",
        "prize",
        "lottery",
        "free",
        "urgent",
        "click",
        "offer",
        "money",
        "claim"
    ]

    if any(word in message.lower() for word in spam_keywords):
        result = "⚠️ Spam SMS Detected"
    else:
        result = "✅ Legitimate SMS"

    # Save log
    save_log("SMS", message, result)

    return jsonify({"result": result})


# ---------------- CALL PAGE ----------------

BLACK_LISTED_NUMBERS = ["9876543210", "1400123456", "1800999000","9008732840","9876543210", "9812345678", "9701234567", "889977665", "112233445", "445566778", "667788990", "998887766", "334455667", "223344556", "778899001", "665544332", "554433221", "443322110", "332211009", "221100998", "110099887", "009988776", "998877665", "887766554", "776655443", "665544332", "554433221", "443322110", "332211009", "221100998", "110099887", "009988776", "998877665", "887766554"]
@app.route("/call")
def call():

    if not session.get("logged_in"):
        return redirect(url_for("login"))

    return render_template("call.html")

@app.route("/check_call", methods=["POST"])
def check_call():

    data = request.get_json()
    phone_number = data.get("phone_number"," ")
    duration = float(data.get("duration",0))
    is_unknown = int(data.get("unknown_number",0))
    result = "✅ Verified Call"


    # Detection logic for fraudulent calls
    if phone_number in BLACK_LISTED_NUMBERS:
        result = "🚨 CRITICAL: Number Reported as Scammer"
    elif is_unknown == 1 and duration < 30:
        result = "⚠️ SUSPICIOUS: Possible Vishing attempt"
    elif len(phone_number) < 10 or len(phone_number) > 15:
        result = "❌ INVALID: Check Number Format"

    # Save log
    save_log("Call", f"Num: {phone_number}, Duration: {duration}, Unknown: {is_unknown}", result)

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
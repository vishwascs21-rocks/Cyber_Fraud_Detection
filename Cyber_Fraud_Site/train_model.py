import pandas as pd
import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, confusion_matrix,classification_report
import matplotlib.pyplot as plt
import joblib
from datetime import datetime
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ---------------- PHISHING MODEL ----------------
phishing_data = pd.DataFrame({
    "url_length": np.random.randint(10,100,500),
    "has_https": np.random.randint(0,2,500),
    "has_at_symbol": np.random.randint(0,2,500),
    "is_phishing": np.random.randint(0,2,500)
})
X = phishing_data.drop("is_phishing", axis=1)
y = phishing_data["is_phishing"]
X_train, X_test, y_train, y_test = train_test_split(X,y,test_size=0.2)
phishing_model = RandomForestClassifier()
phishing_model.fit(X_train,y_train)
joblib.dump(phishing_model, os.path.join(BASE_DIR,"backend/models/phishing_model.pkl"))

# Accuracy & Graph
y_pred = phishing_model.predict(X_test)
accuracy = accuracy_score(y_test, y_pred)
cm = confusion_matrix(y_test, y_pred)
plt.imshow(cm)
plt.title("Phishing Confusion Matrix")
plt.colorbar()
plt.xlabel("Predicted")
plt.ylabel("Actual")
plt.savefig(os.path.join(BASE_DIR,"frontend/static/graph.png"))
plt.close()
print("Phishing Model Accuracy:", accuracy)

# ---------------- UPI FRAUD MODEL ----------------

HIGH_RISK_CITIES = ["unknown", "international"]
BLACKLIST_NUMBERS = ["9999999999", "8888888888"]

# ---------------------------
# Feature Extraction Function
# ---------------------------

def extract_transaction_features(row):

    features = []

    sender_number = row["sender_number"]
    receiver_number = row["receiver_number"]
    sender_age = row["sender_age"]
    receiver_age = row["receiver_age"]
    sender_account_age_days = row["sender_account_age_days"]
    receiver_account_age_days = row["receiver_account_age_days"]
    sender_city = row["sender_city"]
    receiver_city = row["receiver_city"]
    amount = row["amount"]
    transaction_time = row["transaction_time"]
    sender_transaction_count_day = row["sender_transaction_count_day"]
    receiver_transaction_count_day = row["receiver_transaction_count_day"]
    device_change = row["device_change"]
    ip_change = row["ip_change"]

    # Feature 1 Amount
    features.append(float(amount))

    # Feature 2 Same sender/receiver
    features.append(1 if sender_number == receiver_number else 0)

    # Feature 3 Blacklisted receiver
    features.append(1 if receiver_number in BLACKLIST_NUMBERS else 0)

    # Feature 4 Sender account age risk
    features.append(1 if sender_account_age_days < 30 else 0)

    # Feature 5 Receiver account age risk
    features.append(1 if receiver_account_age_days < 30 else 0)

    # Feature 6 Sender transaction frequency
    features.append(1 if sender_transaction_count_day > 20 else 0)

    # Feature 7 Receiver transaction frequency
    features.append(1 if receiver_transaction_count_day > 20 else 0)

    # Feature 8 Device change
    features.append(int(device_change))

    # Feature 9 IP change
    features.append(int(ip_change))

    # Feature 10 High risk sender city
    features.append(1 if sender_city.lower() in HIGH_RISK_CITIES else 0)

    # Feature 11 High risk receiver city
    features.append(1 if receiver_city.lower() in HIGH_RISK_CITIES else 0)

    # Feature 12 Age difference
    features.append(abs(sender_age - receiver_age))

    # Feature 13 Night transaction
    hour = datetime.fromtimestamp(transaction_time).hour
    features.append(1 if hour < 5 or hour > 23 else 0)

    return features


# ---------------------------
# Load Dataset
# ---------------------------

data = pd.read_csv("transactions.csv")

# ---------------------------
# Create Feature Matrix
# ---------------------------

X = np.array(data.apply(extract_transaction_features, axis=1).tolist())
y = data["is_fraud"]

# ---------------------------
# Train/Test Split
# ---------------------------

x_train, x_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# ---------------------------
# Train Model
# ---------------------------

model = RandomForestClassifier(
    n_estimators=200,
    max_depth=8
)

model.fit(x_train, y_train)

# ---------------------------
# Evaluate Model
# ---------------------------

y_pred = model.predict(x_test)

print("Accuracy:", accuracy_score(y_test, y_pred))
print(classification_report(y_test, y_pred))

# ---------------------------
# Save Model
# ---------------------------

joblib.dump(model, "fraud_model.pkl")

print("Model saved as fraud_model.pkl")

# ---------------- SMS SPAM MODEL ----------------
sms_data = pd.DataFrame({
    "length": np.random.randint(10,200,500),
    "has_free": np.random.randint(0,2,500),
    "has_win": np.random.randint(0,2,500),
    "spam": np.random.randint(0,2,500)
})

X_sms = sms_data.drop("spam", axis=1)
y_sms = sms_data["spam"]

sms_model = RandomForestClassifier()
sms_model.fit(X_sms,y_sms)
joblib.dump(sms_model,"backend/models/sms_model.pkl")


# ---------------- FRAUD CALL MODEL ----------------
call_data = pd.DataFrame({
    "duration": np.random.randint(1,600,500),
    "unknown_number": np.random.randint(0,2,500),
    "international": np.random.randint(0,2,500),
    "fraud": np.random.randint(0,2,500)
})

X_call = call_data.drop("fraud", axis=1)
y_call = call_data["fraud"]

call_model = RandomForestClassifier()
call_model.fit(X_call,y_call)
joblib.dump(call_model,"backend/models/call_model.pkl")
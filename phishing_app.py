from flask import Flask, request, render_template_string
import re
import pickle
import os
from urllib.parse import urlparse
from datetime import datetime
import numpy as np
from sklearn.ensemble import RandomForestClassifier

# WHOIS optional (avoid crash)
try:
    import whois
    WHOIS_AVAILABLE = True
except:
    WHOIS_AVAILABLE = False

app = Flask(__name__)

# --------------------------
# FEATURE EXTRACTION
# --------------------------
def extract_features(url):
    features = []

    # URL Length
    features.append(len(url))

    # HTTPS
    features.append(1 if url.startswith("https") else 0)

    # IP Address
    ip_pattern = r'http[s]?://(?:\d{1,3}\.){3}\d{1,3}'
    features.append(1 if re.match(ip_pattern, url) else 0)

    # Suspicious words
    suspicious_words = ["login", "verify", "bank", "secure", "update"]
    features.append(1 if any(word in url.lower() for word in suspicious_words) else 0)

    # Dot count
    features.append(url.count("."))

    # Domain Age (SAFE VERSION)
    age = 0
    if WHOIS_AVAILABLE:
        try:
            domain = urlparse(url).netloc
            w = whois.whois(domain)
            creation_date = w.creation_date

            if isinstance(creation_date, list):
                creation_date = creation_date[0]

            if creation_date:
                age = (datetime.now() - creation_date).days
        except:
            age = 0

    features.append(age)

    return features


# --------------------------
# MODEL
# --------------------------
MODEL_FILE = "model.pkl"

def train_model():
    X = [
        [20,1,0,0,2,2000],
        [80,0,1,1,5,10],
        [60,1,0,1,3,50],
        [25,1,0,0,2,1500],
        [100,0,1,1,6,5],
        [30,1,0,0,2,1800]
    ]
    y = [0,1,1,0,1,0]

    model = RandomForestClassifier()
    model.fit(X, y)

    pickle.dump(model, open(MODEL_FILE, "wb"))
    return model


if os.path.exists(MODEL_FILE):
    model = pickle.load(open(MODEL_FILE, "rb"))
else:
    model = train_model()


# --------------------------
# UI
# --------------------------
HTML = """
<!DOCTYPE html>
<html>
<head>
<title>Phishing Detector</title>
<style>
body { background:#0f172a; color:white; text-align:center; font-family:Arial;}
.container { margin-top:100px;}
input { padding:10px; width:300px; border-radius:10px;}
button { padding:10px 20px; background:red; color:white; border:none; border-radius:10px;}
.result { margin-top:20px; font-size:20px;}
</style>
</head>
<body>
<div class="container">
<h1>🔐 Phishing Detector</h1>

<form method="POST">
<input type="text" name="url" placeholder="Enter URL" required>
<br><br>
<button type="submit">Check</button>
</form>

{% if result %}
<div class="result">{{ result }}</div>
{% endif %}
</div>
</body>
</html>
"""


# --------------------------
# ROUTE
# --------------------------
@app.route("/", methods=["GET", "POST"])
def home():
    result = None

    if request.method == "POST":
        url = request.form["url"]

        try:
            features = extract_features(url)
            prediction = model.predict([features])[0]

            if prediction == 1:
                result = "⚠️ Phishing Website"
            else:
                result = "✅ Legitimate Website"
        except Exception as e:
            result = f"Error: {str(e)}"

    return render_template_string(HTML, result=result)


# --------------------------
# RUN
# --------------------------
if __name__ == "__main__":
    app.run(debug=True)
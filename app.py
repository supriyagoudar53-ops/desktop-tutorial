import sqlite3
import joblib
import pandas as pd
import secrets
from pathlib import Path
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, render_template, request, redirect, url_for, flash
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from contextlib import contextmanager
from urllib.parse import urlparse

app = Flask(__name__)
app.secret_key = "phishvanta_2_0_production_secret_key"

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"

ROOT = Path(__file__).parent
MODEL_PATH = ROOT / "model" / "phishing_model.pkl"
DATABASE_PATH = ROOT / "phishvanta_2.db"

class User(UserMixin):
    def __init__(self, id, username, email):
        self.id = id
        self.username = username
        self.email = email

@contextmanager
def get_connection():
    conn = sqlite3.connect(DATABASE_PATH)
    try:
        yield conn
    finally:
        conn.close()

def init_db():
    with get_connection() as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        ''')
        conn.execute('''
            CREATE TABLE IF NOT EXISTS history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NULL,
                url TEXT NOT NULL,
                verdict TEXT NOT NULL,
                confidence REAL NOT NULL,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        ''')
        conn.commit()

@login_manager.user_loader
def load_user(user_id):
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, username, email FROM users WHERE id = ?", (user_id,))
        user = cursor.fetchone()
        if user:
            return User(user[0], user[1], user[2])
    return None

def extract_lexical_features(url):
    parsed = urlparse(url)
    domain = parsed.netloc or parsed.path
    return {
        "abnormal_url": -1 if len(domain) > 30 else 1,
        "dns_record": 1 if "." in domain else -1,
        "domain_reg": -1 if len(domain.split('.')) > 3 else 1,
        "favicon": 1,
        "google_index": 1 if "google" not in domain else -1,
        "https_token": 1 if parsed.scheme == "https" else -1,
        "iframe": 1,
        "links_tags": 0 if len(url) < 50 else -1
    }

# --- PUBLIC ROUTES ---
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/how-it-works")
def how_it_works():
    return render_template("how_it_works.html")

@app.route("/about")
def about():
    return render_template("about.html")

# --- AUTH ROUTES ---
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        fullname = request.form.get("fullname", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "").strip()
        
        if email and password:
            hashed_pwd = generate_password_hash(password)
            try:
                # Generate a mock token for local testing logs
                token = secrets.token_hex(16)
                
                with get_connection() as conn:
                    conn.execute("INSERT INTO users (username, email, password) VALUES (?, ?, ?)", (fullname, email, hashed_pwd))
                    conn.commit()
                
                # Print simulated verification link to your terminal
                print("\n" + "="*50)
                print(f"[SIMULATED EMAIL SENT TO: {email}]")
                print(f"Verification Link: http://127.0.0.1:5000/verify?token={token}")
                print("="*50 + "\n")
                
                return redirect(url_for("verify", email=email))
            except sqlite3.IntegrityError:
                flash("Email already registered.")
    return render_template("register.html")

@app.route("/verify")
def verify():
    email = request.args.get("email", "user@example.com")
    return render_template("verify.html", email=email)

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "").strip()
        
        with get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id, username, email, password FROM users WHERE email = ?", (email,))
            user = cursor.fetchone()
            
            if user and check_password_hash(user[3], password):
                user_obj = User(user[0], user[1], user[2])
                login_user(user_obj)
                return redirect(url_for("scanner"))
            else:
                flash("Invalid email or password.")
    return render_template("login.html")

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        flash("Reset link sent if email exists in system.")
    return render_template("forgot_password.html")

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("index"))

# --- SCANNER & HISTORY ROUTES ---
@app.route("/scanner", methods=["GET", "POST"])
@login_required  # Secure route: guests cannot access or type URLs here
def scanner():
    result = None
    url_input = ""

    if request.method == "POST":
        url_input = request.form.get("url", "").strip()
        if url_input:
            features = extract_lexical_features(url_input)
            
            if MODEL_PATH.exists():
                try:
                    model = joblib.load(MODEL_PATH)
                    feat_values = list(features.values())
                    prediction = model.predict([feat_values])[0]
                    proba = model.predict_proba([feat_values])[0] if hasattr(model, "predict_proba") else [0.5, 0.5]
                    confidence = round(max(proba) * 100, 1)
                except Exception as e:
                    print(f"Prediction error: {e}")
                    prediction = 1 if features["https_token"] == 1 and features["dns_record"] == 1 else -1
                    confidence = 76.8
            else:
                prediction = 1 if features["https_token"] == 1 and features["dns_record"] == 1 else -1
                confidence = 76.8

            verdict = "LEGITIMATE" if str(prediction) == "1" else "PHISHING"

            result = {
                "url": url_input,
                "verdict": verdict,
                "confidence": confidence,
                "features": features
            }

            with get_connection() as conn:
                conn.execute(
                    "INSERT INTO history (user_id, url, verdict, confidence) VALUES (?, ?, ?, ?)",
                    (current_user.id, url_input, verdict, confidence)
                )
                conn.commit()

    return render_template("scanner.html", result=result, url_input=url_input)

@app.route("/history")
@login_required
def history():
    user_history = []
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT url, verdict, confidence, timestamp FROM history WHERE user_id = ? ORDER BY id DESC", 
            (current_user.id,)
        )
        user_history = cursor.fetchall()
    return render_template("history.html", history=user_history)

if __name__ == "__main__":
    init_db()
    app.run(debug=True)
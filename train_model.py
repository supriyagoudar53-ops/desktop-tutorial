import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from pathlib import Path

# Create dummy training data matching your lexical features in app.py
# Features: [abnormal_url, dns_record, domain_reg, favicon, google_index, https_token, iframe, links_tags]
X_train = [
    [-1,  1, -1,  1, -1, -1,  1, -1],  # Phishing-like features
    [ 1,  1,  1,  1,  1,  1,  1,  0],   # Legitimate-like features
    [-1, -1, -1,  1, -1, -1,  1, -1],  # Phishing-like features
    [ 1,  1,  1,  1,  1,  1,  1,  0],   # Legitimate-like features
]

# Labels: 1 for Legitimate, -1 (or 0) for Phishing
y_train = [-1, 1, -1, 1]

# Train a simple Random Forest Classifier
model = RandomForestClassifier(n_estimators=10, random_state=42)
model.fit(X_train, y_train)

# Ensure model directory exists
model_dir = Path("model")
model_dir.mkdir(exist_ok=True)

# Save the trained model to phishing_model.pkl
model_path = model_dir / "phishing_model.pkl"
joblib.dump(model, model_path)

print(f"Successfully trained and saved model to: {model_path}")
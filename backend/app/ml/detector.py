"""
ML layer: Rule-based pre-filter + Isolation Forest + Random Forest/XGBoost ensemble
Trained on synthetic data matching CICIDS2017-style features.
"""
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.pipeline import Pipeline
import xgboost as xgb
import joblib
import os

MODEL_PATH = os.path.join(os.path.dirname(__file__), "../data/models")

THREAT_TYPES = [
    "Normal", "Port Scan", "Brute Force", "DDoS", "SQL Injection",
    "C2 Beacon", "Data Exfiltration", "Lateral Movement", "Reconnaissance"
]

MITRE_MAP = {
    "Port Scan":          {"tactic": "Reconnaissance",       "technique": "T1046 - Network Service Discovery"},
    "Brute Force":        {"tactic": "Credential Access",    "technique": "T1110 - Brute Force"},
    "DDoS":               {"tactic": "Impact",               "technique": "T1498 - Network Denial of Service"},
    "SQL Injection":      {"tactic": "Initial Access",       "technique": "T1190 - Exploit Public-Facing Application"},
    "C2 Beacon":          {"tactic": "Command & Control",    "technique": "T1071 - Application Layer Protocol"},
    "Data Exfiltration":  {"tactic": "Exfiltration",         "technique": "T1041 - Exfiltration Over C2 Channel"},
    "Lateral Movement":   {"tactic": "Lateral Movement",     "technique": "T1021 - Remote Services"},
    "Reconnaissance":     {"tactic": "Reconnaissance",       "technique": "T1595 - Active Scanning"},
    "Normal":             {"tactic": "N/A",                  "technique": "N/A"},
}

SEVERITY_MAP = {
    "Normal": "Low", "Port Scan": "Medium", "Brute Force": "High",
    "DDoS": "Critical", "SQL Injection": "High", "C2 Beacon": "Critical",
    "Data Exfiltration": "Critical", "Lateral Movement": "High", "Reconnaissance": "Medium"
}

RULES = [
    {"name": "SSH Brute Force",      "condition": lambda f: f.get("dst_port") == 22 and f.get("packet_count", 0) > 100,  "label": "Brute Force"},
    {"name": "RDP Brute Force",      "condition": lambda f: f.get("dst_port") == 3389 and f.get("packet_count", 0) > 50, "label": "Brute Force"},
    {"name": "Port Scan (SYN)",      "condition": lambda f: f.get("protocol") == "TCP" and f.get("unique_ports", 0) > 20, "label": "Port Scan"},
    {"name": "DNS Recon",            "condition": lambda f: f.get("dst_port") == 53 and f.get("packet_count", 0) > 200,  "label": "Reconnaissance"},
    {"name": "Large Outbound",       "condition": lambda f: f.get("bytes_sent", 0) > 5_000_000,                          "label": "Data Exfiltration"},
    {"name": "C2 Beacon (HTTP)",     "condition": lambda f: f.get("dst_port") in [80, 443] and f.get("duration", 0) > 3600 and f.get("packet_count", 0) < 20, "label": "C2 Beacon"},
    {"name": "SQL Injection (8080)", "condition": lambda f: f.get("dst_port") == 8080 and f.get("payload_entropy", 0) > 4.5, "label": "SQL Injection"},
]

def _generate_training_data(n=2000):
    np.random.seed(42)
    rows = []
    for _ in range(n):
        label = np.random.choice(THREAT_TYPES, p=[0.50, 0.10, 0.10, 0.07, 0.06, 0.07, 0.04, 0.03, 0.03])
        base = {
            "dst_port": np.random.choice([22, 80, 443, 3389, 53, 8080, 3306, np.random.randint(1024, 65535)]),
            "src_port": np.random.randint(1024, 65535),
            "packet_count": np.random.poisson(15),
            "bytes_sent": np.random.exponential(5000),
            "bytes_recv": np.random.exponential(3000),
            "duration": np.random.exponential(60),
            "unique_ports": np.random.poisson(2),
            "payload_entropy": np.random.uniform(2, 5),
            "protocol_enc": np.random.choice([0, 1, 2]),
        }
        if label == "Brute Force":
            base.update({"packet_count": np.random.randint(100, 1000), "dst_port": np.random.choice([22, 3389, 21])})
        elif label == "Port Scan":
            base.update({"unique_ports": np.random.randint(20, 100), "packet_count": np.random.randint(50, 500)})
        elif label == "DDoS":
            base.update({"packet_count": np.random.randint(500, 5000), "bytes_sent": np.random.randint(1_000_000, 10_000_000)})
        elif label == "Data Exfiltration":
            base.update({"bytes_sent": np.random.randint(5_000_000, 50_000_000), "duration": np.random.randint(600, 3600)})
        elif label == "C2 Beacon":
            base.update({"duration": np.random.randint(3600, 86400), "packet_count": np.random.randint(1, 15)})
        rows.append({**base, "label": label})
    return pd.DataFrame(rows)

FEATURES = ["dst_port", "src_port", "packet_count", "bytes_sent", "bytes_recv",
            "duration", "unique_ports", "payload_entropy", "protocol_enc"]

_iso_model = None
_rf_model = None
_xgb_model = None
_scaler = None
_le = None

def _load_or_train():
    global _iso_model, _rf_model, _xgb_model, _scaler, _le
    os.makedirs(MODEL_PATH, exist_ok=True)
    rf_path = os.path.join(MODEL_PATH, "rf_model.joblib")
    if os.path.exists(rf_path):
        _iso_model = joblib.load(os.path.join(MODEL_PATH, "iso_model.joblib"))
        _rf_model  = joblib.load(rf_path)
        _xgb_model = joblib.load(os.path.join(MODEL_PATH, "xgb_model.joblib"))
        _scaler    = joblib.load(os.path.join(MODEL_PATH, "scaler.joblib"))
        _le        = joblib.load(os.path.join(MODEL_PATH, "le.joblib"))
        return

    df = _generate_training_data(3000)
    le = LabelEncoder()
    y = le.fit_transform(df["label"])
    X = df[FEATURES].values
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    iso = IsolationForest(n_estimators=100, contamination=0.3, random_state=42)
    iso.fit(X_scaled)

    rf = RandomForestClassifier(n_estimators=150, max_depth=10, random_state=42)
    rf.fit(X_scaled, y)

    xgb_model = xgb.XGBClassifier(n_estimators=100, max_depth=6, learning_rate=0.1,
                                   use_label_encoder=False, eval_metric="mlogloss", random_state=42)
    xgb_model.fit(X_scaled, y)

    joblib.dump(iso,       os.path.join(MODEL_PATH, "iso_model.joblib"))
    joblib.dump(rf,        os.path.join(MODEL_PATH, "rf_model.joblib"))
    joblib.dump(xgb_model, os.path.join(MODEL_PATH, "xgb_model.joblib"))
    joblib.dump(scaler,    os.path.join(MODEL_PATH, "scaler.joblib"))
    joblib.dump(le,        os.path.join(MODEL_PATH, "le.joblib"))

    _iso_model, _rf_model, _xgb_model, _scaler, _le = iso, rf, xgb_model, scaler, le

def _rule_check(features: dict):
    for rule in RULES:
        try:
            if rule["condition"](features):
                return rule["label"], rule["name"]
        except Exception:
            pass
    return None, None

def predict_alert(features: dict) -> dict:
    _load_or_train()

    rule_label, rule_name = _rule_check(features)

    protocol_enc = {"TCP": 0, "UDP": 1, "ICMP": 2}.get(features.get("protocol", "TCP"), 0)
    vec = np.array([[
        features.get("dst_port", 80),
        features.get("src_port", 50000),
        features.get("packet_count", 10),
        features.get("bytes_sent", 1000),
        features.get("bytes_recv", 500),
        features.get("duration", 10),
        features.get("unique_ports", 1),
        features.get("payload_entropy", 3.0),
        protocol_enc,
    ]], dtype=float)

    vec_scaled = _scaler.transform(vec)
    anomaly_score = float(-_iso_model.decision_function(vec_scaled)[0])

    rf_probs  = _rf_model.predict_proba(vec_scaled)[0]
    xgb_probs = _xgb_model.predict_proba(vec_scaled)[0]
    ensemble_probs = 0.5 * rf_probs + 0.5 * xgb_probs

    pred_idx   = int(np.argmax(ensemble_probs))
    confidence = float(ensemble_probs[pred_idx])
    ml_label   = _le.inverse_transform([pred_idx])[0]

    final_label = rule_label if rule_label else ml_label
    if rule_label and confidence > 0.6 and ml_label != rule_label:
        final_label = rule_label

    mitre   = MITRE_MAP.get(final_label, MITRE_MAP["Normal"])
    severity = SEVERITY_MAP.get(final_label, "Low")

    return {
        "threat_type":    final_label,
        "severity":       severity,
        "confidence":     round(confidence * 100, 1),
        "anomaly_score":  round(anomaly_score, 3),
        "rule_triggered": rule_name,
        "ml_prediction":  ml_label,
        "mitre_tactic":   mitre["tactic"],
        "mitre_technique": mitre["technique"],
    }

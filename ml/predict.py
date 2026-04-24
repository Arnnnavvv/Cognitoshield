import json
import sys
from pathlib import Path

import joblib
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent
MODELS_DIR = BASE_DIR / "models"

rf_data = joblib.load(MODELS_DIR / "random_forest.joblib")
gb_data = joblib.load(MODELS_DIR / "gradient_boosting.joblib")
iso_data = joblib.load(MODELS_DIR / "isolation_forest.joblib")

metrics_path = MODELS_DIR / "training_metrics.json"
training_metrics = json.loads(metrics_path.read_text(encoding="utf-8")) if metrics_path.exists() else {}

rf = rf_data["model"]
gb = gb_data["model"]
iso = iso_data["model"]

FEATURE_COLUMNS = [
    "openness",
    "conscientiousness",
    "extroversion",
    "agreeableness",
    "neuroticism",
    "total_emails",
    "total_attachments",
    "total_email_size",
    "avg_email_size",
    "unique_pcs",
    "off_hours_emails",
    "emails_with_attachments",
    "cc_emails",
    "bcc_emails",
    "avg_content_length",
    "active_days",
    "off_hours_ratio",
    "attachment_ratio",
    "bcc_ratio",
    "cc_ratio",
    "emails_per_day"
]

data = json.loads(sys.argv[1])

def safe_float(value):
    try:
        if value in (None, ""):
            return 0.0
        return float(value)
    except (TypeError, ValueError):
        return 0.0


row = {}
for feature in FEATURE_COLUMNS:
    row[feature] = safe_float(data.get(feature, 0))

X = pd.DataFrame([row], columns=FEATURE_COLUMNS)

def aligned_probabilities(model, frame):
    raw_probabilities = model.predict_proba(frame)[0]
    probabilities = {"normal": 0.0, "suspicious": 0.0, "high_risk": 0.0}
    class_names = rf_data.get("class_names", {0: "normal", 1: "suspicious", 2: "high_risk"})

    for class_id, probability in zip(model.classes_, raw_probabilities):
        mapped_name = class_names.get(int(class_id), "normal")
        probabilities[mapped_name] = float(probability)

    return probabilities


def clamp(value, minimum=0.0, maximum=1.0):
    return max(minimum, min(maximum, float(value)))


rf_probabilities = aligned_probabilities(rf, X)
gb_probabilities = aligned_probabilities(gb, X)

ensemble = {
    "normal": (rf_probabilities["normal"] * 0.55) + (gb_probabilities["normal"] * 0.45),
    "suspicious": (rf_probabilities["suspicious"] * 0.55) + (gb_probabilities["suspicious"] * 0.45),
    "high_risk": (rf_probabilities["high_risk"] * 0.55) + (gb_probabilities["high_risk"] * 0.45)
}

raw_anomaly = float(-iso.score_samples(X)[0])
threshold = float(
    training_metrics.get("metrics", {})
    .get("isolation_forest", {})
    .get("anomaly_threshold", 0.5)
)

anomaly_excess = max(0.0, raw_anomaly - threshold)
relative_anomaly = anomaly_excess / max(threshold, 0.0001)

if anomaly_excess > 0:
    suspicious_boost = min(0.16, 0.05 + (relative_anomaly * 0.08))
    high_risk_boost = min(0.12, 0.03 + (relative_anomaly * 0.06))

    ensemble["suspicious"] += suspicious_boost
    ensemble["high_risk"] += high_risk_boost
    ensemble["normal"] = max(0.0, ensemble["normal"] - (suspicious_boost + high_risk_boost))

total_probability = sum(ensemble.values()) or 1.0
normalized = {
    key: clamp(value / total_probability)
    for key, value in ensemble.items()
}

score = round(
    (normalized["normal"] * 12)
    + (normalized["suspicious"] * 54)
    + (normalized["high_risk"] * 88)
)

if score >= 73 or normalized["high_risk"] >= 0.58:
    threat = "High Risk"
elif score >= 34 or (normalized["suspicious"] + normalized["high_risk"]) >= 0.45:
    threat = "Suspicious"
else:
    threat = "Normal"

print(json.dumps({
    "score": int(score),
    "threat": threat,
    "probabilities": {
        "normal": round(normalized["normal"], 4),
        "suspicious": round(normalized["suspicious"], 4),
        "high_risk": round(normalized["high_risk"], 4)
    },
    "anomaly_score": round(raw_anomaly, 6),
    "anomaly_threshold": round(threshold, 6)
}))

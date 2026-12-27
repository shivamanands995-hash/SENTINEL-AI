
from pathlib import Path

import joblib
import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[3]

MODEL_PATH = (
    PROJECT_ROOT / "models" / "threat_detector_v2.joblib"
)


def predict_threat(
    severity_score: int,
    failed_login_count: int,
    unique_ip_count: int,
    unusual_hour: int,
):
    if severity_score not in (1, 2, 3, 4):
        raise ValueError("Severity score must be between 1 and 4.")

    if failed_login_count < 0:
        raise ValueError("Failed login count cannot be negative.")

    if unique_ip_count < 1:
        raise ValueError("Unique IP count must be at least 1.")

    if unusual_hour not in (0, 1):
        raise ValueError("Unusual hour must be 0 or 1.")

    if not MODEL_PATH.exists():
        raise FileNotFoundError("V2 threat detection model not found.")

    model = joblib.load(MODEL_PATH)

    features = pd.DataFrame([{
        "severity_score": severity_score,
        "failed_login_count": failed_login_count,
        "unique_ip_count": unique_ip_count,
        "unusual_hour": unusual_hour,
    }])

    prediction = int(model.predict(features)[0])
    probabilities = model.predict_proba(features)[0]
    confidence = float(max(probabilities))

    return {
        "prediction": "threat" if prediction == 1 else "benign",
        "confidence": round(confidence, 4),
    }

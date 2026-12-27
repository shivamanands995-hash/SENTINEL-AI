
from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
)


PROJECT_ROOT = Path(__file__).resolve().parents[3]

DATASET_PATH = (
    PROJECT_ROOT / "data" / "training" / "security_training_v2.csv"
)

MODEL_DIR = PROJECT_ROOT / "models"
MODEL_PATH = MODEL_DIR / "threat_detector_v2.joblib"

FEATURE_COLUMNS = [
    "severity_score",
    "failed_login_count",
    "unique_ip_count",
    "unusual_hour",
]


def train_model():
    dataframe = pd.read_csv(DATASET_PATH)

    X = dataframe[FEATURE_COLUMNS]
    y = dataframe["is_threat"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y,
    )

    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=8,
        random_state=42,
        class_weight="balanced",
    )

    model.fit(X_train, y_train)

    predictions = model.predict(X_test)

    print("\n========== MODEL EVALUATION ==========")

    print(
        "Accuracy:",
        round(accuracy_score(y_test, predictions), 4),
    )

    print("\nClassification Report:")
    print(
        classification_report(
            y_test,
            predictions,
            zero_division=0,
        )
    )

    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, predictions))

    print("\nFeature Importance:")

    for feature, importance in zip(
        FEATURE_COLUMNS,
        model.feature_importances_,
    ):
        print(f"{feature}: {importance:.4f}")

    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    joblib.dump(model, MODEL_PATH)

    print(f"\nModel saved at: {MODEL_PATH}")


if __name__ == "__main__":
    train_model()

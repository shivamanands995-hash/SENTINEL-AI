
import csv
import random
from pathlib import Path

random.seed(42)

PROJECT_ROOT = Path(__file__).resolve().parents[1]

OUTPUT_PATH = (
    PROJECT_ROOT
    / "data"
    / "training"
    / "security_training_v2.csv"
)

def generate_dataset(number_of_records=500):
    records = []

    for _ in range(number_of_records):
        severity_score = random.randint(1, 4)
        failed_login_count = random.randint(0, 12)
        unique_ip_count = random.randint(1, 8)
        unusual_hour = random.randint(0, 1)

        # Synthetic risk score for demonstration only.
        risk_score = (
            severity_score * 0.5
            + failed_login_count * 0.35
            + unique_ip_count * 0.45
            + unusual_hour * 1.2
        )

        is_threat = int(risk_score >= 6.2)

        # Add a little label noise so the dataset
        # is not perfectly determined by one rule.
        if random.random() < 0.08:
            is_threat = 1 - is_threat

        records.append({
            "severity_score": severity_score,
            "failed_login_count": failed_login_count,
            "unique_ip_count": unique_ip_count,
            "unusual_hour": unusual_hour,
            "is_threat": is_threat,
        })

    return records

def save_dataset(records):
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT_PATH, "w", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "severity_score",
                "failed_login_count",
                "unique_ip_count",
                "unusual_hour",
                "is_threat",
            ],
        )

        writer.writeheader()
        writer.writerows(records)

    print(f"Generated {len(records)} records.")
    print(f"Dataset saved at: {OUTPUT_PATH}")

    threat_count = sum(row["is_threat"] for row in records)
    benign_count = len(records) - threat_count

    print(f"Threat records: {threat_count}")
    print(f"Benign records: {benign_count}")

if __name__ == "__main__":
    dataset = generate_dataset()
    save_dataset(dataset)
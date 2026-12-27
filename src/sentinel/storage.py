import sqlite3
from pathlib import Path
from datetime import datetime, timezone
from uuid import uuid4
from sentinel.events import SecurityEvent


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"
DATABASE_PATH = DATA_DIR / "sentinel.db"


def get_connection():
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                event_id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                source TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS threat_predictions (
                prediction_id TEXT PRIMARY KEY,
                severity_score INTEGER NOT NULL,
                failed_login_count INTEGER NOT NULL,
                unique_ip_count INTEGER NOT NULL,
                unusual_hour INTEGER NOT NULL,
                prediction TEXT NOT NULL,
                confidence REAL NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS ip_activity (
                activity_id TEXT PRIMARY KEY,
                source_ip TEXT NOT NULL,
                event_type TEXT NOT NULL,
                failed_login_count INTEGER NOT NULL DEFAULT 0,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)



def save_event(event: SecurityEvent):
    event_data = event.model_dump(mode="json")

    with get_connection() as connection:
        connection.execute("""
            INSERT INTO security_events (
                event_id,
                event_type,
                source,
                severity,
                description,
                timestamp
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            event_data["event_id"],
            event_data["event_type"],
            event_data["source"],
            event_data["severity"],
            event_data["description"],
            event_data["timestamp"],
        ))

    return event_data


def get_all_events(severity: str | None = None):
    with get_connection() as connection:
        if severity:
            rows = connection.execute("""
                SELECT * FROM security_events
                WHERE severity = ?
                ORDER BY timestamp DESC
            """, (severity,)).fetchall()
        else:
            rows = connection.execute("""
                SELECT * FROM security_events
                ORDER BY timestamp DESC
            """).fetchall()

    return [dict(row) for row in rows]


def get_event_by_id(event_id: str):
    with get_connection() as connection:
        row = connection.execute("""
            SELECT * FROM security_events
            WHERE event_id = ?
        """, (event_id,)).fetchone()

    return dict(row) if row else None

def save_prediction(
    severity_score: int,
    failed_login_count: int,
    unique_ip_count: int,
    unusual_hour: int,
    prediction: str,
    confidence: float,
):
    prediction_data = {
        "prediction_id": str(uuid4()),
        "severity_score": severity_score,
        "failed_login_count": failed_login_count,
        "unique_ip_count": unique_ip_count,
        "unusual_hour": unusual_hour,
        "prediction": prediction,
        "confidence": confidence,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    with get_connection() as connection:
        connection.execute("""
            INSERT INTO threat_predictions (
                prediction_id,
                severity_score,
                failed_login_count,
                unique_ip_count,
                unusual_hour,
                prediction,
                confidence,
                timestamp
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, tuple(prediction_data.values()))

    return prediction_data


def get_all_predictions():
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT * FROM threat_predictions
            ORDER BY timestamp DESC
        """).fetchall()

    return [dict(row) for row in rows]

def save_ip_activity(
    source_ip: str,
    event_type: str,
    failed_login_count: int,
    severity: str,
    description: str,
):
    activity_data = {
        "activity_id": str(uuid4()),
        "source_ip": source_ip,
        "event_type": event_type,
        "failed_login_count": failed_login_count,
        "severity": severity,
        "description": description,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    with get_connection() as connection:
        connection.execute("""
            INSERT INTO ip_activity (
                activity_id,
                source_ip,
                event_type,
                failed_login_count,
                severity,
                description,
                timestamp
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, tuple(activity_data.values()))

    return activity_data


def get_all_ip_activity():
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT * FROM ip_activity
            ORDER BY timestamp DESC
        """).fetchall()

    return [dict(row) for row in rows]

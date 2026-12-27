
from fastapi.testclient import TestClient

from sentinel.main import app

client = TestClient(app)


def test_valid_event_ingestion():
    payload = {
        "event_type": "suspicious_login",
        "source": "authentication_service",
        "severity": "high",
        "description": "Multiple failed login attempts"
    }

    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 201

    data = response.json()

    assert data["event"]["severity"] == "high"
    assert data["event"]["event_id"]
    assert data["event"]["timestamp"]


def test_invalid_severity():
    payload = {
        "event_type": "suspicious_login",
        "source": "authentication_service",
        "severity": "extreme",
        "description": "Invalid severity test"
    }

    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 422


def test_missing_event_type():
    payload = {
        "source": "authentication_service",
        "severity": "high",
        "description": "Missing event type"
    }

    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 422

def test_retrieve_events():
    payload = {
        "event_type": "database_access",
        "source": "database_service",
        "severity": "medium",
        "description": "Database access detected"
    }

    client.post("/api/v1/events", json=payload)

    response = client.get("/api/v1/events")

    assert response.status_code == 200
    assert response.json()["total"] >= 1


def test_filter_events_by_severity():
    payload = {
        "event_type": "suspicious_activity",
        "source": "security_service",
        "severity": "critical",
        "description": "Critical security activity detected"
    }

    client.post("/api/v1/events", json=payload)

    response = client.get(
        "/api/v1/events?severity=critical"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["total"] >= 1

    for event in data["events"]:
        assert event["severity"] == "critical"


def test_retrieve_nonexistent_event():
    response = client.get(
        "/api/v1/events/nonexistent-event-id"
    )

    assert response.status_code == 404


from fastapi.testclient import TestClient

from sentinel.main import app

client = TestClient(app)


def test_homepage():
    response = client.get("/")

    assert response.status_code == 200

    data = response.json()

    assert data["project"] == "SENTINEL AI"
    assert data["status"] == "operational"


def test_health_check():
    response = client.get("/health")

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "healthy"


def test_api_documentation():
    response = client.get("/docs")

    assert response.status_code == 200

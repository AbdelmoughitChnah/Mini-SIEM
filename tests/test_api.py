from fastapi.testclient import TestClient
from app.main import create_app


def test_detection_and_validation(tmp_path):
    with TestClient(create_app(str(tmp_path / "test.sqlite3"))) as client:
        def send(source="192.0.2.10", outcome="failure"):
            return client.post("/api/events", json={"source": source, "username": "demo", "outcome": outcome})
        for _ in range(4):
            response = send()
            assert response.status_code == 201
            assert not response.json()["alert_created"]
        assert send("192.0.2.20").json()["alert_created"] is False
        assert send(outcome="success").json()["alert_created"] is False
        assert client.get("/api/alerts").json() == []
        assert send().json()["alert_created"] is True
        assert send().json()["alert_created"] is False
        alerts = client.get("/api/alerts").json()
        assert len(alerts) == 1 and alerts[0]["failures"] == 5
        assert len(client.get("/api/events").json()) == 8
        assert client.post("/api/events", json={"source": "", "username": "demo", "outcome": "bad"}).status_code == 422


def test_demo(tmp_path):
    with TestClient(create_app(str(tmp_path / "demo.sqlite3"))) as client:
        assert client.post("/api/demo").json()["generated"] == 6
        assert len(client.get("/api/events").json()) == 6
        assert len(client.get("/api/alerts").json()) == 1
        assert client.get("/").status_code == 200

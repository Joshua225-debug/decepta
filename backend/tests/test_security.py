from fastapi.testclient import TestClient

from backend.app.main import app

client = TestClient(app)


def test_security_headers_are_present():
    response = client.get("/")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"


def test_oversized_request_is_rejected():
    response = client.post("/analyze-message", json={"text": "a" * 100_000})
    assert response.status_code == 413


def test_rate_limit_blocks_rapid_requests():
    codes = [
        client.post("/analyze", json={"url": "example.com"}).status_code
        for _ in range(25)
    ]
    assert codes[0] == 200
    assert 429 in codes
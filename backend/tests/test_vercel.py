"""The Vercel version: same API, mounted under /api."""
import importlib

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def client(monkeypatch):
    # vercel_app sets TRUSTED_PROXY_HOPS=1 if it isn't set. Set it here first,
    # so monkeypatch removes it again after the test and other tests aren't affected.
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "1")
    vercel_app = importlib.import_module("backend.app.vercel_app")
    return TestClient(vercel_app.app)


def test_api_answers_under_api_prefix(client):
    assert client.get("/api/").json()["name"] == "Decepta"


def test_analyze_link_under_api_prefix(client):
    response = client.post("/api/analyze", json={"url": "paypa1.com"},
                           headers={"X-Forwarded-For": "198.51.100.200"})
    assert response.status_code == 200
    assert response.json()["risk_score"] > 0


def test_analyze_message_under_api_prefix(client):
    response = client.post("/api/analyze-message", json={"text": "Send me your OTP now"},
                           headers={"X-Forwarded-For": "198.51.100.201"})
    assert response.status_code == 200


def test_old_paths_are_not_served_at_the_root(client):
    # On Vercel, / belongs to the website in public/, not the API.
    assert client.post("/analyze", json={"url": "example.com"}).status_code == 404


def test_security_headers_on_vercel(client):
    response = client.get("/api/")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"


def test_rate_limit_works_through_the_mount(client):
    codes = [
        client.post("/api/analyze", json={"url": "example.com"},
                    headers={"X-Forwarded-For": "198.51.100.202"}).status_code
        for _ in range(25)
    ]
    assert codes[0] == 200
    assert 429 in codes


def test_different_visitors_get_separate_limits_on_vercel(client):
    # Vercel puts only the real visitor address in X-Forwarded-For, so each
    # visitor is counted on their own. (Spoofing is checked on the live site.)
    for _ in range(21):
        client.post("/api/analyze", json={"url": "example.com"},
                    headers={"X-Forwarded-For": "198.51.100.203"})
    other = client.post("/api/analyze", json={"url": "example.com"},
                        headers={"X-Forwarded-For": "198.51.100.204"})
    assert other.status_code == 200

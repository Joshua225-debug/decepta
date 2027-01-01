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


def test_client_ip_uses_the_proxy_added_address(monkeypatch):
    # Behind one proxy: the LAST entry is what Render added. The first
    # entry is whatever the visitor typed and must be ignored.
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "1")
    response = client.get("/debug/client-ip", headers={"X-Forwarded-For": "203.0.113.88, 198.51.100.7"})
    assert response.json()["rate_limit_key"] == "198.51.100.7"


def test_client_ip_two_hops(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "2")
    response = client.get("/debug/client-ip",
                          headers={"X-Forwarded-For": "203.0.113.88, 198.51.100.8, 10.0.0.1"})
    assert response.json()["rate_limit_key"] == "198.51.100.8"


def test_render_default_skips_cloudflare_and_render_router(monkeypatch):
    # Regression for Jan 2027: the live chain is visitor, Cloudflare, Render
    # router. Trusting only 1 hop keyed the limit on Render's internal address,
    # which changes per request, so nobody was really limited.
    monkeypatch.delenv("TRUSTED_PROXY_HOPS", raising=False)
    monkeypatch.setenv("RENDER", "true")
    response = client.get("/debug/client-ip", headers={
        "X-Forwarded-For": "203.0.113.99, 197.211.58.208, 172.70.162.91, 10.193.135.184"})
    assert response.json()["rate_limit_key"] == "197.211.58.208"


def test_garbage_forwarded_value_shares_one_bucket(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "1")
    response = client.get("/debug/client-ip", headers={"X-Forwarded-For": "not-an-ip"})
    assert response.json()["rate_limit_key"] == "invalid"


def test_faked_addresses_cannot_dodge_the_rate_limit(monkeypatch):
    # Regression for the bug found on 7 Dec 2026: the live server trusted
    # the first X-Forwarded-For entry, so a new fake address on every
    # request meant no limit at all.
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "1")
    codes = [
        client.post("/analyze", json={"url": "example.com"},
                    headers={"X-Forwarded-For": f"203.0.113.{i}, 198.51.100.50"}).status_code
        for i in range(25)
    ]
    assert codes[0] == 200
    assert 429 in codes


def test_different_real_visitors_get_separate_limits(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "1")
    for _ in range(21):
        client.post("/analyze", json={"url": "example.com"}, headers={"X-Forwarded-For": "198.51.100.60"})
    other = client.post("/analyze", json={"url": "example.com"}, headers={"X-Forwarded-For": "198.51.100.61"})
    assert other.status_code == 200


def test_rate_limit_blocks_rapid_requests():
    codes = [
        client.post("/analyze", json={"url": "example.com"}).status_code
        for _ in range(25)
    ]
    assert codes[0] == 200
    assert 429 in codes
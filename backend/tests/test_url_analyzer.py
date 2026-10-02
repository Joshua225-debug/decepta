import pytest

from backend.app.analyzers.url_analyzer import analyze_url


def titles(result):
    return [f.title for f in result.findings]


# --- Legitimate sites must NOT be flagged ---
@pytest.mark.parametrize("url", [
    "https://example.com",
    "https://mail.google.com",
    "https://www.paypal.com/signin",
    "https://www.microsoft.com",
    "https://github.com/Joshua225-debug/decepta",
])
def test_benign_urls_are_low_risk(url):
    result = analyze_url(url)
    assert result.risk_level == "Low risk"
    assert result.findings == []


# --- Suspicious sites must be flagged ---
def test_brand_in_subdomain_is_flagged():
    result = analyze_url("https://paypal.com.secure-login.example.ru/verify?id=1")
    assert result.risk_score == 45
    assert result.risk_level == "Suspicious"


def test_ip_address_is_flagged():
    result = analyze_url("http://192.168.1.1/login")
    assert any("number address" in t for t in titles(result))


def test_at_symbol_is_flagged():
    result = analyze_url("https://google.com@evil-site.com/login")
    assert any("@" in t for t in titles(result))


def test_http_is_flagged():
    result = analyze_url("http://example.com")
    assert any("not encrypted" in t for t in titles(result))


def test_punycode_is_flagged():
    result = analyze_url("https://xn--pypal-4ve.com")
    assert any("look-alike" in t for t in titles(result))


def test_high_risk_example():
    result = analyze_url("http://gtbank-secure-login-verify.top/account")
    assert result.risk_level == "High risk"


# --- Input handling ---
def test_url_without_scheme_gets_https():
    result = analyze_url("example.com")
    assert result.url == "https://example.com"


def test_garbage_input_raises_error():
    with pytest.raises(ValueError):
        analyze_url("http://")


def test_score_never_exceeds_100():
    result = analyze_url("http://user@paypal-gtbank-secure-login-verify.top/" + "a" * 200)
    assert result.risk_score <= 100
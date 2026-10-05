import pytest

from backend.app.analyzers.message_analyzer import analyze_message, extract_urls


# --- Genuine-style messages must NOT be flagged ---
@pytest.mark.parametrize("text", [
    "Hi, are we still meeting at 5pm?",
    "GTBank: Do not share your OTP with anyone. Never disclose your PIN.",
    "Your OTP is 482913. Never share it with anyone.",
    "Reminder: your appointment is tomorrow at 10am.",
    "Here's the doc: https://github.com/Joshua225-debug/decepta",
])
def test_benign_messages_are_low_risk(text):
    result = analyze_message(text)
    assert result.risk_level == "Low risk"
    assert result.findings == []


# --- Scam messages must be flagged ---
def test_otp_request_is_flagged():
    result = analyze_message("Please share your OTP to continue")
    assert result.risk_score >= 35


def test_bank_scam_is_high_risk():
    text = ("URGENT!!! Your bank account will be blocked today. Click "
            "http://gtbank-secure-login-verify.top/verify immediately and confirm your PIN.")
    result = analyze_message(text)
    assert result.risk_level == "High risk"


def test_fake_prize_is_flagged():
    result = analyze_message("Congratulations! You have won a prize. Claim your prize now.")
    assert any("prize" in f.title for f in result.findings)


def test_fee_request_is_flagged():
    result = analyze_message("Send the registration fee of 5000 to receive your job.")
    assert any("fee" in f.title for f in result.findings)


# --- URL extraction ---
def test_extract_urls_finds_links_and_strips_punctuation():
    urls = extract_urls("Visit https://example.com/page, or www.test.org.")
    assert urls == ["https://example.com/page", "www.test.org"]


def test_extract_urls_removes_duplicates():
    urls = extract_urls("http://a.com http://a.com")
    assert urls == ["http://a.com"]


def test_extract_urls_caps_at_five():
    text = " ".join(f"http://site{i}.com" for i in range(10))
    assert len(extract_urls(text)) == 5


# --- Input handling ---
def test_empty_message_raises_error():
    with pytest.raises(ValueError):
        analyze_message("   ")
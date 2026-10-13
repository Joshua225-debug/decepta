from backend.app.analyzers.message_analyzer import analyze_message

FAKE_SIGNIN = """Dear Customer,

We detected an unusual sign-in attempt on your account from a device or location that you don't normally use.

Sign-in details
* Activity: New device sign-in
* Location: Unrecognized location
* Status: Verification required

Review Account Activity:
https://account-security-check.example.com/verify

If you did not attempt to sign in, do not share your password, PIN, or one-time verification code with anyone.
Account Security Team
"""


def test_fake_signin_notice_is_not_low_risk():
    result = analyze_message(FAKE_SIGNIN)
    assert result.risk_level != "Low risk"
    titles = [f.title for f in result.findings]
    assert "The message uses a fake security-alert style" in titles


def test_pure_otp_warning_stays_low_risk():
    text = "GTBank: Never share your OTP with anyone. GTBank staff will never ask for your OTP."
    assert analyze_message(text).risk_level == "Low risk"


def test_friendly_message_stays_low_risk():
    assert analyze_message("Hi, are we still meeting at 1pm tomorrow?").risk_level == "Low risk"
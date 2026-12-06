"""Nigeria-specific scam patterns, and the matched phrases used for highlighting."""
import pytest

from backend.app.analyzers.message_analyzer import analyze_message


def titles(text):
    return [f.title for f in analyze_message(text).findings]


# --- Scams that must be caught ---

def test_mistaken_transfer_refund_scam():
    text = ("Good evening, I sent 50,000 naira to your account by mistake. "
            "Please kindly refund the money, it is my school fees.")
    result = analyze_message(text)
    assert "The message claims money was sent to you by mistake" in titles(text)
    assert result.risk_level != "Low risk"


def test_fake_job_with_training_fee():
    text = ("Congratulations, you have been shortlisted for the Shoprite job. "
            "Pay the training fee of N7,500 to confirm your slot.")
    result = analyze_message(text)
    assert "The message asks you to pay to get a job" in titles(text)
    assert result.risk_level in ("Suspicious", "High risk")


def test_loan_app_shaming_threat():
    text = ("Your loan is overdue. Pay today or we will send your photo to all "
            "your contacts and tell them you are a fraudster.")
    assert "The message threatens to shame you to your contacts" in titles(text)


# --- Genuine messages that must NOT trigger the new rules ---

@pytest.mark.parametrize("text", [
    "Your order has been cancelled and we will refund your payment within 5 days.",
    "We will never share your details with your contacts or anyone else.",
    "Thanks for the interview today. We will send the offer letter on Monday.",
    "Acct: 0123***789 Amt: NGN5,000.00 CR Desc: Transfer from Ada Bal: NGN25,000.00",
])
def test_genuine_messages_do_not_trigger_nigeria_rules(text):
    new_rules = {
        "The message claims money was sent to you by mistake",
        "The message asks you to pay to get a job",
        "The message threatens to shame you to your contacts",
    }
    assert not new_rules & set(titles(text))


# --- Highlighting support ---

def test_findings_include_matched_phrases_from_the_text():
    text = "URGENT: share your OTP now."
    result = analyze_message(text)
    phrases = [p for f in result.findings for p in f.matched_phrases]
    assert phrases, "every text finding should say which words triggered it"
    for p in phrases:
        assert p.lower() in text.lower()


def test_link_findings_point_at_the_link():
    url = "http://gtbank-secure-login-verify.top/verify"
    result = analyze_message(f"Click {url} now")
    link_findings = [f for f in result.findings if f.title.startswith("Link:")]
    assert link_findings
    assert all(f.matched_phrases == [url] for f in link_findings)

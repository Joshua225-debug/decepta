"""Detection accuracy tests: every labelled case, plus engine behaviour.

Run with -s to also print the precision/recall report:
    python -m pytest backend/tests/test_detection_corpus.py -s
"""
import pytest

from backend.app.analyzers.email_parser import parse_message
from backend.app.analyzers.message_analyzer import analyze_message
from backend.tests.detection_corpus import CASES
from backend.tests.detection_metrics import evaluate


@pytest.mark.parametrize("case", CASES, ids=[c.name for c in CASES])
def test_case_level_and_clues(case):
    result = analyze_message(case.text)
    titles = [f.title for f in result.findings]
    if case.known_limitation:
        # We can't get the level right yet, but the clues we DO expect
        # (e.g. "we can't see this link") must still appear.
        for expected in case.expect:
            assert any(expected in t for t in titles), f"{case.name}: missing clue '{expected}'. Clues: {titles}"
        return
    assert result.risk_level in case.levels, (
        f"{case.name}: got {result.risk_level} ({result.risk_score}), expected {case.levels}. Clues: {titles}"
    )
    for expected in case.expect:
        assert any(expected in t for t in titles), f"{case.name}: missing clue '{expected}'. Clues: {titles}"


def test_report_metrics():
    rows, m = evaluate()
    print(f"\nCorpus: TP={m['TP']} TN={m['TN']} FP={m['FP']} FN={m['FN']} "
          f"precision={m['precision']:.2f} recall={m['recall']:.2f}")
    # Only known limitations may be wrong; anything else is a regression.
    limitations = {c.name for c in CASES if c.known_limitation}
    unexpected = [r for r in rows if r[0] in ("FN", "FP") and r[1] not in limitations]
    assert not unexpected, unexpected


# --- Engine behaviour ---------------------------------------------------

def test_every_clue_has_severity_category_and_explanation():
    result = analyze_message(CASES[0].text)
    for f in result.findings:
        assert f.severity in {"high", "medium", "low", "info"}
        assert f.category in {"content", "sender", "links", "context"}
        assert f.why_it_matters and f.technical_detail


def test_evidence_comes_from_the_message():
    text = "URGENT: confirm your login credentials at https://it-helpdesk-support.com/x"
    for f in analyze_message(text).findings:
        for phrase in f.matched_phrases:
            assert phrase.lower() in text.lower(), f"{f.title}: '{phrase}' is not in the message"


def test_no_sender_clues_without_a_from_line():
    text = "Please confirm your login credentials at https://it-helpdesk-support.com/x"
    assert parse_message(text).sender is None
    assert not [f for f in analyze_message(text).findings if f.category == "sender"]


def test_from_line_deep_in_body_is_not_the_sender():
    text = "Hi Ada, forwarding this.\n\nFrom: PayPal <x@paypa1.com>\nSubject: hi"
    assert parse_message(text).sender is None


def test_single_weak_signal_stays_low_risk():
    for text in ["Please verify your account information.", "Urgent: lunch is ready.", "Dear Customer, happy new year!"]:
        assert analyze_message(text).risk_level == "Low risk", text


def test_combination_scores_higher_than_its_parts():
    alone = analyze_message("Please confirm your login credentials.").risk_score
    combined = analyze_message(
        "Your account will be restricted unless you confirm your login credentials through this external page: "
        "https://account-review-center.com/login"
    ).risk_score
    assert combined > alone


def test_same_domain_is_not_counted_twice():
    text = ("From: IT Security <security@it-helpdesk-support.com>\n\n"
            "Please open https://it-helpdesk-support.com/portal")
    result = analyze_message(text)
    sender_domain_clues = [f for f in result.findings
                           if f.category == "sender" and "official-sounding" in f.title]
    assert sender_domain_clues and all(f.points == 0 for f in sender_domain_clues)


def test_credential_request_is_not_double_counted_as_verification():
    titles = [f.title for f in analyze_message("Verify your account password now.").findings]
    assert "The message asks for sensitive information" in titles
    assert "The message asks you to verify or confirm your account details" not in titles


def test_score_stays_between_0_and_100():
    huge = " ".join(c.text for c in CASES if c.phishing)[:5000]
    assert 0 <= analyze_message(huge).risk_score <= 100
    offset_case = next(c for c in CASES if c.name == "google-security-alert-real")
    assert analyze_message(offset_case.text).risk_score >= 0


def test_html_link_text_mismatch_is_detected():
    text = '<a href="http://185.243.11.7/login">https://www.gtbank.com</a>'
    titles = [f.title for f in analyze_message(text).findings]
    assert "The link text shows one website but goes to another" in titles


def test_matching_link_text_is_not_flagged():
    text = '<a href="https://www.gtbank.com/help">https://www.gtbank.com/help</a>'
    titles = [f.title for f in analyze_message(text).findings]
    assert "The link text shows one website but goes to another" not in titles


def test_markdown_link_real_destination_is_analysed():
    # Regression: "[shown](real)" used to be read as ONE address on the
    # shown (official) host, so the real destination was never checked.
    from backend.app.analyzers.message_analyzer import extract_urls
    text = "Renew: [https://www.gtbank.com/token](http://gtb-token-renew.com/renew)"
    assert "http://gtb-token-renew.com/renew" in extract_urls(text)
    result = analyze_message(text)
    assert any("gtb-token-renew.com" in f.technical_detail for f in result.findings if f.category == "links")


@pytest.mark.parametrize("text", [
    "<<<>>>", "From:", "From: <>", "[x](", "http://", "www.", "a" * 5000,
    '<a href="javascript:alert(1)">https://bank.com</a>',
])
def test_malformed_input_does_not_crash(text):
    result = analyze_message(text)
    assert 0 <= result.risk_score <= 100

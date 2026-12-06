import re

from backend.app.schemas.analysis import Finding

URGENCY = [
    r"\burgent(ly)?\b", r"\bimmediately\b", r"\bwithin \d+ (hours?|minutes?)\b",
    r"\bact now\b", r"\blast chance\b", r"\bexpires? (today|soon|tonight)\b",
    r"\bfinal (notice|warning)\b",
]
CREDENTIAL_REQUESTS = [
    r"\b(send|share|provide|give|enter|confirm|verify|reply with)\b[^.\n]{0,40}\b(otp|pin|password|cvv|bvn|card (number|details)|token)\b",
    r"\b(otp|pin|password|cvv|bvn)\b[^.\n]{0,20}\b(is required|needed|to continue)\b",
]
ACCOUNT_THREATS = [
    r"\b(account|card|sim|line)\b[^.\n]{0,40}\b(will be|has been|is)\b[^.\n]{0,15}\b(blocked|suspended|closed|deactivated|restricted|locked)\b",
    r"\bunauthori[sz]ed (login|access|transaction)\b",
]
FAKE_REWARDS = [
    r"\byou('ve| have)? (won|been selected)\b", r"\bcongratulations\b[^.\n]{0,60}\b(prize|winner|won|reward|gift)\b",
    r"\bclaim your (prize|reward|gift|funds?)\b", r"\bfree (data|airtime|money|gift)\b",
]
MONEY_REQUESTS = [
    r"\b(send|transfer|pay|deposit)\b[^.\n]{0,30}\b(fee|registration|processing|clearance|activation)\b",
    r"\b(registration|processing|clearance|activation) fee\b",
    r"\b(gift cards?|bitcoin|crypto(currency)?)\b[^.\n]{0,30}\b(pay|send|buy)\b",
]
JOB_INVEST = [
    r"\b(guaranteed|assured) (returns?|profit|income|job)\b",
    r"\bdouble your (money|investment)\b", r"\bwork from home\b[^.\n]{0,60}\b(earn|₦|\$|daily|weekly)\b",
    r"\binvest\b[^.\n]{0,40}\b(daily|weekly) (returns?|profit)\b",
]
# Calm "security alert" wording that fake sign-in notices use.
ACCOUNT_LURES = [
    r"\bunusual (sign-?in|log-?in|activity)\b",
    r"\bnew device sign-?in\b",
    r"\bunrecogni[sz]ed (location|device)\b",
    r"\bverification required\b",
    r"\breview (your )?account activity\b",
]
# Scam messages are usually mass-sent, so they rarely use your name.
GENERIC_GREETINGS = [
    r"\bdear (valued )?(customer|user|client|member|account holder)\b",
]

# --- Nigeria-specific scam patterns ---

# Fake credit alert + "I sent money to your account by mistake, please refund".
# The SMS alert is fake; the "refund" is real money leaving your account.
MISTAKEN_TRANSFER = [
    r"\b(sent|transferred|paid|credited)\b[^.\n]{0,50}\bby mistake\b",
    r"\b(wrong|mistaken|erroneous) (transfer|credit|account|number)\b",
    r"\b(refund|reverse|send back|return)\b[^.\n]{0,20}\b(the|my) (money|funds?|transfer)\b",
]
# Fake job offers that charge you to get the job.
JOB_FEES = [
    r"\b(pay|payment|fee|charge)\b[^.\n]{0,40}\b(training|uniform|medicals?|screening|application form|accreditation|id card)\b",
    r"\b(training|uniform|medical|screening|application form|accreditation)\b[^.\n]{0,25}\b(fee|payment|charge)\b",
    r"\byou have been shortlisted\b",
]
# Illegal loan-app harassment: threats to shame you to your contacts.
LOAN_SHAMING = [
    # (?!...) = "not followed by": skips "we will never/not share..."
    r"\b(we will|we'll|will be)\b(?![^.\n]{0,15}\b(never|not)\b)[^.\n]{0,15}\b(send|sent|share|shared|post|posted|broadcast|message)\b[^.\n]{0,40}\b(contacts|family|friends|social media)\b",
    r"\b(fraudster|thief|ritualist|debtor)\b[^.\n]{0,60}\b(contacts|family|friends|social media)\b",
    r"\b(loan|debt)\b[^.\n]{0,40}\b(overdue|defaulted)\b[^.\n]{0,60}\b(contacts|family|friends|police|arrest)\b",
]

# If one of these appears just before a match, the message is warning
# the reader rather than asking them to do something.
NEGATIONS = re.compile(
    r"\b(do not|don't|dont|never|should not|shouldn't|must not|will never)\b[^.\n]{0,30}$",
    re.IGNORECASE,
)


def _matches(patterns: list[str], text: str) -> list[str]:
    found = []
    for pattern in patterns:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            before = text[: match.start()][-40:]
            if NEGATIONS.search(before):
                continue  # "Do not share your OTP" is a warning, not a request
            found.append(match.group(0).strip())
            break  # one finding per pattern is enough
    return found


def _build(patterns, text, points, title, why):
    hits = _matches(patterns, text)
    if hits:
        return Finding(
            points=points, title=title, why_it_matters=why,
            technical_detail="Matched phrases: " + "; ".join(hits[:3]),
            matched_phrases=hits,
        )


def check_urgency(text):
    return _build(URGENCY, text, 10, "The message pressures you to act quickly",
                  "Scammers create urgency so you act before thinking. Genuine organizations rarely demand instant action.")


def check_credentials(text):
    return _build(CREDENTIAL_REQUESTS, text, 35, "The message asks for sensitive information",
                  "Real banks and services never ask you to send your password, PIN, OTP or card details by message.")


def check_account_threat(text):
    return _build(ACCOUNT_THREATS, text, 20, "The message threatens to block or suspend something",
                  "Fear of losing access is a common way to push people into clicking. Check through the official app or website instead.")


def check_fake_reward(text):
    return _build(FAKE_REWARDS, text, 25, "The message promises a prize or reward",
                  "Unexpected prizes and giveaways are a very common scam hook.")


def check_money_request(text):
    return _build(MONEY_REQUESTS, text, 30, "The message asks you to pay a fee or send money",
                  "Being asked to pay upfront to receive a job, prize or loan is a classic scam pattern.")


def check_job_invest(text):
    return _build(JOB_INVEST, text, 20, "The message promises unrealistic earnings or returns",
                  "Guaranteed profits and easy income offers are commonly used in job and investment scams.")


def check_account_lure(text):
    return _build(ACCOUNT_LURES, text, 15, "The message uses a fake security-alert style",
                  "Scammers copy the calm wording of real security alerts to get you to click a link. Open your app or type the website yourself instead of using the link.")


def check_generic_greeting(text):
    return _build(GENERIC_GREETINGS, text, 10, "The message does not use your name",
                  "Mass-sent scam messages often start with a generic greeting. Real providers usually know your name. This is only a weak signal.")


def check_mistaken_transfer(text):
    return _build(MISTAKEN_TRANSFER, text, 25, "The message claims money was sent to you by mistake",
                  "A common Nigerian scam: a fake credit alert SMS, then a request to 'refund' it. Check your real balance in your bank app, never trust the SMS alone.")


def check_job_fees(text):
    return _build(JOB_FEES, text, 30, "The message asks you to pay to get a job",
                  "Genuine employers do not charge for training, uniforms, medicals or forms. Paying to get hired is a classic fake-job scam.")


def check_loan_shaming(text):
    return _build(LOAN_SHAMING, text, 20, "The message threatens to shame you to your contacts",
                  "Illegal loan apps threaten to message your contacts or post your photo. This is harassment; you can report it to the FCCPC.")


MESSAGE_RULES = [
    check_urgency, check_credentials, check_account_threat,
    check_fake_reward, check_money_request, check_job_invest,
    check_account_lure, check_generic_greeting,
    check_mistaken_transfer, check_job_fees, check_loan_shaming,
]
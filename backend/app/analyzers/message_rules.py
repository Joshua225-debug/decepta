"""Text rules: each looks for one kind of warning sign in the message.

Weights follow one idea: a single weak hint (like "verify your account")
must stay Low risk on its own, while strong evidence (asking for a
password or OTP) counts heavily. Combinations of signs are scored
separately in context_rules.py so each combination is explained.
"""
import re

from backend.app.schemas.analysis import Finding

URGENCY = [
    r"\burgent(ly)?\b", r"\bimmediately\b", r"\bwithin \d+ (hours?|minutes?)\b",
    r"\bact now\b", r"\blast chance\b", r"\bexpires? (today|soon|tonight)\b",
    r"\bfinal (notice|warning)\b", r"\baction (required|needed)\b",
    r"\brespond (now|immediately|today)\b", r"\btime[- ]sensitive\b",
    r"\bby (the )?end of (the )?(day|today)\b",
]
CREDENTIAL_REQUESTS = [
    r"\b(send|share|provide|give|enter|re-?enter|confirm|verify|validate|submit|type|input|forward|reply with|tell me)\b"
    r"[^.\n]{0,40}\b(otp|one[- ]time (pass(word|code)|code|pin)|pin|passcode|password|cvv|bvn|card (number|details)|token|"
    r"login (credentials|details|information|info)|sign[- ]?in (details|credentials)|credentials|username and password)\b",
    r"\b(otp|pin|password|cvv|bvn)\b[^.\n]{0,20}\b(is required|needed|to continue)\b",
    # "Log in with your email and password" (to a page the message links to)
    r"\b(log ?in|sign ?in)\b[^.\n]{0,10}\b(with|using)\b[^.\n]{0,40}\b(password|passcode|pin|credentials)\b",
    # Asking you to pass on a code that was sent to YOUR phone: the classic
    # WhatsApp / bank account takeover ("forward the code you just got").
    r"\b(send|forward|share|give|tell)\b[^.\n]{0,25}\b(code|digits)\b[^.\n]{0,25}"
    r"\b(you (just )?(got|received|receive)|sent to (you|your))\b",
]
# "Enter a new password" is what real password-reset pages say.
CREDENTIAL_EXCLUDE = re.compile(r"\bnew (password|pin|passcode)\b", re.IGNORECASE)

ACCOUNT_VERIFICATION = [
    r"\b(verify|confirm|update|validate|restore|reactivate|unlock|re-?confirm)\b[^.\n]{0,15}"
    r"\b(account|identity|records|details|information|profile|data|access)\b",
    # Noun forms, used by calmer phishing: "records may require confirmation",
    # "available for staff verification".
    r"\b(require|requires|required|need|needs|pending|awaiting|available for)\b[^.\n]{0,12}"
    r"\b(verification|confirmation|validation|re-?verification)\b",
]
# A gentler form of threat: hinting you might lose access. Real billing
# emails say similar things, so this counts less than an outright threat.
SOFT_PRESSURE = [
    r"\b(maintain|keep|ensure|continue)\b[^.\n]{0,15}\b(uninterrupted|continued|continuous)\b[^.\n]{0,10}\b(access|service|use)\b",
    r"\bavoid (any )?(interruption|disruption)s?\b",
    r"\b(may|might|could) (lose|be unable to) access\b",
]
ACCOUNT_THREATS = [
    r"\b(account|card|sim|line|mailbox|email|nin|bvn|wallet|membership|subscription|profile)\b[^.\n]{0,40}"
    r"\b(will be|has been|is)\b[^.\n]{0,15}"
    r"\b(blocked|suspended|closed|deactivated|restricted|locked|limited|disabled|cancell?ed|terminated)\b",
    r"\bunauthori[sz]ed (login|access|transaction)\b",
    r"\b(avoid|prevent)\b[^.\n]{0,25}\b(suspension|deactivation|interruption|termination|closure|restriction|losing access|loss of access)\b",
    r"\b(are|is|be|being) not (interrupted|disrupted|discontinued|suspended|delayed)\b",
    r"\brestricted unless\b",
    r"\bunless you\b[^.\n]{0,40}\b(confirm|verify|update|upgrade|pay|click|log ?in|sign ?in)\b",
    r"\bwill (stop|lose|be locked out|no longer)\b[^.\n]{0,30}\b(access|receiving|working|messages|emails?)\b",
    r"\b(permanently|temporarily) (suspended|disabled|deleted|locked|limited|restricted|closed)\b",
    r"\bpermanent (suspension|closure|deactivation|deletion)\b",
]
FAKE_REWARDS = [
    r"\byou('ve| have)? (won|been selected)\b", r"\bcongratulations\b[^.\n]{0,60}\b(prize|winner|won|reward|gift)\b",
    r"\bclaim your (prize|reward|gift|funds?)\b", r"\bfree (data|airtime|money|gift)\b",
]
MONEY_REQUESTS = [
    r"\b(send|transfer|pay|deposit)\b[^.\n]{0,30}\b(fee|registration|processing|clearance|activation)\b",
    r"\b(registration|processing|clearance|activation|customs|delivery|handling|release|unlock) fee\b",
    r"\b(gift cards?|bitcoin|crypto(currency)?)\b[^.\n]{0,30}\b(pay|send|buy)\b",
]
# Business email compromise: fake bosses and suppliers asking for money.
UNUSUAL_PAYMENTS = [
    r"\b(urgent|immediate|quick)\b[^.\n]{0,20}\b(wire transfer|bank transfer|transfer|payment)\b",
    r"\bwire transfer\b",
    r"\b(change|update|new)\b[^.\n]{0,20}\b(bank|banking|payroll|account|payment|vendor|supplier)( bank)? (details|information|account)\b",
    r"\bkeep (this|it) (confidential|between us|secret|private)\b",
    r"\b(bank|banking|account|payment) (details|information) (have|has) (changed|been (changed|updated))\b",
    r"\b(to|into) (our|my|the) new (bank )?account\b",
]
JOB_INVEST = [
    r"\b(guaranteed|assured) (returns?|profit|income|job)\b",
    r"\bdouble your (money|investment)\b", r"\bwork from home\b[^.\n]{0,60}\b(earn|₦|\$|daily|weekly)\b",
    r"\binvest\b[^.\n]{0,40}\b(daily|weekly) (returns?|profit)\b",
]
# Calm "security alert" wording that fake sign-in and mailbox notices use.
ACCOUNT_LURES = [
    r"\bunusual (sign-?in|log-?in|activity)\b",
    r"\bnew device sign-?in\b",
    r"\bunrecogni[sz]ed (location|device)\b",
    r"\bverification required\b",
    r"\breview (your )?account activity\b",
    r"\b(identified|detected|noticed|found)\b[^.\n]{0,25}\b(issue|problem|unusual|suspicious|irregular|unauthori[sz]ed)\b",
    r"\bsecurity (alert|notice|warning)\b",
    r"\bmailbox (is )?(almost |nearly )?(full|over quota)\b",
    r"\bstorage (is )?(almost |nearly )?full\b",
    r"\bpassword (will )?(expires?|expired)\b",
]
DOCUMENT_LURES = [
    r"\bshared (a|an|the) (document|file|folder|spreadsheet|pdf|invoice)\b",
    r"\bshared (a |an )?(document |file |folder )?with you\b",
    r"\b(received|sent you) (a|an) (document|file|invoice|pdf)\b",
    r"\b(review|view|open|access|download|sign) (the |this )?(shared )?(document|file|invoice|pdf)\b",
    r"\b(document|file) (is )?(waiting|pending|ready) (for )?(your )?(review|signature)\b",
    # Voicemail and fax notices work the same way: "something is waiting, click to see it".
    r"\bnew voice ?mail\b", r"\bvoice ?mail message\b", r"\bmissed voice ?mail\b",
    r"\b(e-?fax|fax) (received|message|document)\b",
]
SENSITIVE_PERSONAL = [
    r"\b(send|share|provide|give|enter|confirm|submit|reply with|update)\b[^.\n]{0,40}"
    r"\b(date of birth|nin|national identity number|social security|ssn|mother'?s maiden name|"
    r"(bank )?account number|passport (number|details)|atm card)\b",
]
# Scam messages are usually mass-sent, so they rarely use your name.
GENERIC_GREETINGS = [
    r"\bdear (valued )?(customer|user|client|member|account holder|employee|staff|colleague|beneficiary|sir/madam|account owner)\b",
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

# If one of these appears just before a match, in the same clause, the
# message is warning the reader rather than asking them to do something.
# Commas end the clause, so "Do not ignore this, confirm your password"
# is still treated as a request.
NEGATIONS = re.compile(
    r"\b(do not|don't|dont|never|should not|shouldn't|must not|will never)\b[^.,;!?\n]{0,30}$",
    re.IGNORECASE,
)


def _matches(patterns: list[str], text: str, exclude: re.Pattern | None = None) -> list[str]:
    found = []
    for pattern in patterns:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            before = text[: match.start()][-40:]
            if NEGATIONS.search(before):
                continue  # "Do not share your OTP" is a warning, not a request
            if exclude and exclude.search(match.group(0)):
                continue
            found.append(match.group(0).strip())
            break  # one finding per pattern is enough
    return found


def _build(patterns, text, points, title, why, exclude=None):
    hits = _matches(patterns, text, exclude)
    if hits:
        return Finding(
            points=points, title=title, why_it_matters=why,
            technical_detail="Matched phrases: " + "; ".join(hits[:3]),
            matched_phrases=hits,
            category="content",
        )


def check_urgency(text):
    return _build(URGENCY, text, 10, "The message pressures you to act quickly",
                  "Scammers create urgency so you act before thinking. Genuine organizations rarely demand instant action.")


def check_credentials(text):
    return _build(CREDENTIAL_REQUESTS, text, 35, "The message asks for sensitive information",
                  "Real banks, employers and IT teams never ask you to send your password, PIN, OTP, login details or card details by message.",
                  exclude=CREDENTIAL_EXCLUDE)


def check_account_verification(text):
    return _build(ACCOUNT_VERIFICATION, text, 10, "The message asks you to verify or confirm your account details",
                  "On its own this is common in real messages, so it only counts a little. It matters more when combined with threats, odd senders or unknown links.")


def check_account_threat(text):
    return _build(ACCOUNT_THREATS, text, 20, "The message threatens loss of access to your account or service",
                  "Fear of losing access is a common way to push people into clicking. Check through the official app or website instead.")


def check_soft_pressure(text):
    return _build(SOFT_PRESSURE, text, 10, "The message hints that you could lose access",
                  "Phrases like 'to maintain uninterrupted access' are a softer way of threatening you. Real services say this too, so it only counts a little on its own.")


def check_fake_reward(text):
    return _build(FAKE_REWARDS, text, 25, "The message promises a prize or reward",
                  "Unexpected prizes and giveaways are a very common scam hook.")


def check_money_request(text):
    return _build(MONEY_REQUESTS, text, 30, "The message asks you to pay a fee or send money",
                  "Being asked to pay upfront to receive a job, prize, parcel or loan is a classic scam pattern.")


def check_unusual_payment(text):
    return _build(UNUSUAL_PAYMENTS, text, 25, "The message makes an unusual payment or bank-details request",
                  "Fake bosses and suppliers ask for urgent transfers, secrecy or 'new bank details'. Confirm by phone with someone you know before paying.")


def check_job_invest(text):
    return _build(JOB_INVEST, text, 20, "The message promises unrealistic earnings or returns",
                  "Guaranteed profits and easy income offers are commonly used in job and investment scams.")


def check_account_lure(text):
    return _build(ACCOUNT_LURES, text, 15, "The message uses a fake security-alert style",
                  "Scammers copy the calm wording of real security alerts to get you to click a link. Open your app or type the website yourself instead of using the link.")


def check_document_lure(text):
    return _build(DOCUMENT_LURES, text, 10, "The message is a shared-document or voicemail notice",
                  "Fake 'document shared with you' and 'new voicemail' messages are among the most common phishing tricks. Real ones are common too, so this only matters with other warning signs.")


def check_sensitive_personal(text):
    return _build(SENSITIVE_PERSONAL, text, 25, "The message asks for personal identity or bank details",
                  "Details like your NIN, date of birth or account number can be used to steal your identity or money. Only give them on official channels you opened yourself.")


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


# key -> rule. The keys are used by context_rules.py to spot combinations.
RULES_BY_KEY = {
    "urgency": check_urgency,
    "credentials": check_credentials,
    "verification": check_account_verification,
    "threat": check_account_threat,
    "soft_pressure": check_soft_pressure,
    "reward": check_fake_reward,
    "money": check_money_request,
    "unusual_payment": check_unusual_payment,
    "job_invest": check_job_invest,
    "security_lure": check_account_lure,
    "document_lure": check_document_lure,
    "personal_info": check_sensitive_personal,
    "greeting": check_generic_greeting,
    "mistaken_transfer": check_mistaken_transfer,
    "job_fees": check_job_fees,
    "loan_shaming": check_loan_shaming,
}

# When a stronger rule fires, these weaker rules describe the same request
# and are dropped so one issue isn't counted twice.
SUBSUMES = {
    "credentials": {"verification", "personal_info"},
    "unusual_payment": {"verification"},
    "personal_info": {"verification"},
    "threat": {"soft_pressure"},
}

MESSAGE_RULES = list(RULES_BY_KEY.values())

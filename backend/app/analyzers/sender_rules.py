"""Checks on the sender, used only when the user pasted the From line.

When there is no From line these rules return nothing: Decepta never
invents sender information.
"""
import re

from backend.app.analyzers import domain_utils as du
from backend.app.analyzers.email_parser import ParsedMessage
from backend.app.schemas.analysis import Finding

# Words that show someone is claiming to be an organisation or a department.
# "HR" and "IT" are matched in capitals only, so the word "it" doesn't count.
ORG_CLAIM_UPPER = re.compile(r"\b(HR|IT|CEO|MD)\b")
ORG_CLAIM = re.compile(
    r"\b(human resources|payroll|benefits|help ?desk|service desk|tech(nical)? support|"
    r"support team|security|admin(istrator|istration)?|accounts? (team|department)|finance|"
    r"billing|director|management|bank|customer (care|support|service)|department|"
    r"team|office|official|notifications?)\b",
    re.IGNORECASE,
)


def claimed_identity(text: str) -> str | None:
    """The organisation or department some text claims to speak for, if any."""
    if not text:
        return None
    brand = du.brand_mentioned(text)
    if brand:
        return brand
    match = ORG_CLAIM_UPPER.search(text) or ORG_CLAIM.search(text)
    return match.group(0) if match else None


def _sender(points, title, why, detail, phrases):
    return Finding(points=points, title=title, why_it_matters=why, technical_detail=detail,
                   matched_phrases=[p for p in phrases if p], category="sender")


def check_sender(parsed: ParsedMessage) -> list[Finding]:
    s = parsed.sender
    if s is None:
        return []
    findings = []

    lookalike = du.lookalike_brand(s.domain)
    claimed_brand = du.brand_mentioned(s.display_name)

    if lookalike:
        brand, word = lookalike
        findings.append(_sender(
            30, f"The sender's address is a look-alike of '{brand}'",
            f"The email comes from '{s.domain}'. '{word}' is spelled to pass for '{brand}' at a glance. Real companies send from their own domain.",
            f"Sender domain {s.domain} imitates {brand} ({du.BRANDS[brand][0]})",
            [s.domain],
        ))
    elif claimed_brand and not du.is_official_for(s.domain, claimed_brand):
        findings.append(_sender(
            30, f"The sender's name says '{claimed_brand}' but the address doesn't belong to it",
            f"Anyone can type any name into the 'From' field. The real address is '{s.address}', which is not on {du.BRANDS[claimed_brand][0]}.",
            f"Display name '{s.display_name}' vs sender domain {s.domain}",
            [s.display_name, s.domain],
        ))

    claim = claimed_identity(s.display_name)
    if du.is_free_email(s.domain) and claim:
        findings.append(_sender(
            20, "An organisation is writing from a free personal email account",
            f"The sender calls themselves '{s.display_name}' but uses a free {s.domain} address. Real companies, banks and HR departments use their own email domain.",
            f"Claimed identity '{claim}' with free-mail domain {s.domain}",
            [s.display_name, s.domain],
        ))

    words = du.service_words_in(s.domain)
    if len(words) >= 2 and not du.is_known_official(s.domain):
        findings.append(_sender(
            12, "The sender's domain is made of generic 'official-sounding' words",
            f"'{s.domain}' is built from words like {', '.join(repr(w) for w in words)}. Such names are cheap to register and designed to sound official.",
            f"Generic words {words} in sender domain {s.domain}",
            [s.domain],
        ))

    if parsed.reply_to_domain and du.registrable_domain(parsed.reply_to_domain) != du.registrable_domain(s.domain):
        findings.append(_sender(
            15, "Replies would go to a different address than the sender",
            f"The email is from {s.domain}, but your reply would go to {parsed.reply_to_domain}. Scammers do this to receive your answers while looking official.",
            f"From domain {s.domain} vs Reply-To domain {parsed.reply_to_domain}",
            [parsed.reply_to_domain],
        ))

    return findings

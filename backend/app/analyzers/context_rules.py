"""Context: how warning signs combine.

Single signs are weak: "please verify your account" is common in real
mail. What makes phishing is the combination, e.g. a threat + a request
for credentials + a link to an unknown site. Each combination below is
added as its own clue, with its own explanation, so the score always
shows its working. Each combination counts at most once.

There is also one mitigating clue: when every link goes to a known
official site and nothing sensitive is requested, the weak "alert-style"
wording is offset, because real notifications use the same words.
"""
import re
from dataclasses import dataclass

from backend.app.analyzers import domain_utils as du
from backend.app.analyzers.email_parser import ParsedMessage
from backend.app.analyzers.sender_rules import claimed_identity
from backend.app.schemas.analysis import Finding

# Stricter than the sender's display-name check: in a message body,
# words like "team" or "office" are too common to count as a claim.
BODY_CLAIM_UPPER = re.compile(r"\b(HR|IT)\b")
BODY_CLAIM = re.compile(
    r"\b(human resources|people (operations|team)|payroll|employee benefits|benefits (team|administration|department|office)|"
    r"it (support|department|team|help ?desk|security)|help ?desk|service desk|security team|"
    r"accounts? (team|department)|customer (care|support|service))\b",
    re.IGNORECASE,
)

PRESSURE = {"urgency", "threat", "soft_pressure"}
REQUESTS = {"credentials", "verification", "money", "unusual_payment", "personal_info"}
SENSITIVE = {"credentials", "money", "unusual_payment", "personal_info", "job_fees", "mistaken_transfer"}
# Weak, alert-style signs that real notifications also contain.
SOFT = {"urgency", "verification", "threat", "soft_pressure", "security_lure", "document_lure", "greeting"}


@dataclass
class LinkInfo:
    url: str
    host: str
    score: int        # the link's own risk score from the link rules

    @property
    def official(self) -> bool:
        return du.is_known_official(self.host)

    @property
    def risky(self) -> bool:
        return self.score > 0 and not self.official


def _context(points, title, why, detail, severity=""):
    return Finding(points=points, title=title, why_it_matters=why,
                   technical_detail=detail, category="context", severity=severity)


def body_claim(parsed: ParsedMessage) -> str | None:
    """Who the message claims to be from: sender name first, then the body."""
    if parsed.sender:
        claim = claimed_identity(parsed.sender.display_name)
        if claim:
            return claim
    match = BODY_CLAIM_UPPER.search(parsed.text) or BODY_CLAIM.search(parsed.text)
    if match:
        return match.group(0)
    return du.brand_mentioned(parsed.text)


def context_findings(hits: dict[str, Finding], parsed: ParsedMessage,
                     links: list[LinkInfo], sender_points: int) -> list[Finding]:
    keys = set(hits)
    risky = [l for l in links if l.risky]
    unknown = [l for l in links if not l.official]
    out = []

    if "credentials" in keys and unknown:
        out.append(_context(
            15, "It asks for your login details AND gives a link to type them in",
            "This is the classic phishing setup: a reason to log in, plus a page to do it on. Real services tell you to open their app or type their address yourself.",
            f"credentials request + link to {unknown[0].host}",
        ))

    pressure = keys & PRESSURE
    requests = keys & REQUESTS
    if pressure and (requests or risky):
        what = sorted(requests) or [f"link to {risky[0].host}"]
        out.append(_context(
            10, "Pressure is combined with a request",
            "Urgency or threats on their own are common. Together with a request to act (verify, pay, log in or click), they are a strong sign of manipulation.",
            f"pressure {sorted(pressure)} + request {what}",
        ))

    claim = body_claim(parsed)
    if claim and risky:
        out.append(_context(
            15, f"The message claims to be from '{claim}' but links to an outside site",
            f"It presents itself as '{claim}', yet its link goes to {risky[0].host}, which has its own warning signs. Real departments and companies link to their own systems.",
            f"claimed identity '{claim}' vs risky link host {risky[0].host} (link score {risky[0].score})",
        ))

    if "document_lure" in keys and risky and not any(du.is_document_service(l.host) for l in links):
        out.append(_context(
            15, "The shared-document notice points to a site that isn't a real document service",
            "Real shared documents open on services like Google Drive, OneDrive, SharePoint, Dropbox or DocuSign. This link goes somewhere else.",
            f"document lure + link to {risky[0].host}",
        ))
    elif "security_lure" in keys and risky:
        out.append(_context(
            15, "The security-alert message links to a site with its own warning signs",
            "Real security alerts tell you to open the official app or site. An alert that sends you to a doubtful link is a common phishing setup.",
            f"security lure + link to {risky[0].host} (link score {risky[0].score})",
        ))

    soft_points = sum(f.points for k, f in hits.items() if k in SOFT)
    if (links and all(l.official for l in links) and not keys & SENSITIVE
            and sender_points == 0 and soft_points > 0 and not out):
        offset = min(soft_points, 15)
        out.append(_context(
            -offset, "Every link goes to the official website of a known organisation",
            "Real notifications use alert-style words too. Because every link points to the genuine site and nothing sensitive is requested, those words count for less. Still open the app yourself rather than tapping links.",
            "all link hosts: " + ", ".join(l.host for l in links),
            severity="info",
        ))
    return out

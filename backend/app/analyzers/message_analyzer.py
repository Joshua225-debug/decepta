"""Analyse a pasted message: text rules + sender + links + context.

Score = text and sender points + combination points (+ any offset)
        + the score of the single worst link, capped to 0..100.

Each link's own clues are shown with 0 points because the worst link's
score is added once as a whole; counting every link's clues as well
would count the same evidence twice.
"""
import logging
import re
from urllib.parse import urlparse

from backend.app.analyzers import domain_utils as du
from backend.app.analyzers.context_rules import LinkInfo, context_findings
from backend.app.analyzers.email_parser import mismatched_links, parse_message
from backend.app.analyzers.message_rules import RULES_BY_KEY, SUBSUMES
from backend.app.analyzers.sender_rules import check_sender
from backend.app.analyzers.url_analyzer import LEVELS, analyze_url
from backend.app.schemas.analysis import AnalyzeResponse, Finding

logger = logging.getLogger(__name__)

# Square brackets end a URL so "[shown](real)" style links split into two
# addresses instead of being read as one long (wrong) address.
URL_PATTERN = re.compile(r"(https?://[^\s<>\"'\[\]]+|www\.[^\s<>\"'\[\]]+)", re.IGNORECASE)
MAX_LINKS = 5  # cap work per request

# Signs the message relies on a link or button whose address was lost when
# the text was copied, e.g. "[View Shared Document]" or "the link below".
HIDDEN_LINK = re.compile(
    r"\[[A-Za-z][^\]\n]{1,40}\](?!\()|\b(link|button) below\b|\bclick (here|the link|the button)\b",
    re.IGNORECASE,
)

# Sender clues that describe the domain itself. If a link uses the same
# domain, the link's score already counts that, so these are shown with 0.
DOMAIN_TRAIT_TITLES = ("look-alike", "generic 'official-sounding'")


def extract_urls(text: str, extra: list[str] | None = None) -> list[str]:
    """Links in the text, plus real destinations of disguised links.

    Real destinations come first: if a message hides a link behind other
    text, that hidden address is the one that matters most.
    """
    found = [u.rstrip(".,;:!?)") for u in URL_PATTERN.findall(text)]
    urls = [u for u in (extra or []) if u.lower().startswith(("http://", "https://"))] + found
    return list(dict.fromkeys(urls))[:MAX_LINKS]  # dedupe, keep order


def analyze_message(raw_text: str) -> AnalyzeResponse:
    text = raw_text.strip()
    if not text:
        raise ValueError("Please paste a message to check.")

    parsed = parse_message(text)
    failed_checks: list[str] = []

    # 1. Text rules
    hits: dict[str, Finding] = {}
    for key, rule in RULES_BY_KEY.items():
        try:
            finding = rule(parsed.text)
        except Exception:  # a broken rule must not hide the others
            logger.exception("Message rule %s failed", key)
            failed_checks.append(key)
            continue
        if finding is not None:
            hits[key] = finding
    for strong, weaker in SUBSUMES.items():
        if strong in hits:
            for key in weaker:
                hits.pop(key, None)

    # 2. Sender rules (only if a From line was pasted)
    sender_findings = check_sender(parsed)

    # 3. Links: analyse each one; never visit it
    findings: list[Finding] = list(hits.values())
    links: list[LinkInfo] = []
    worst_link_score = 0
    for url in extract_urls(text, extra=[l.actual for l in parsed.shown_links]):
        try:
            result = analyze_url(url)
        except ValueError:
            continue  # not a usable link (e.g. "www." alone)
        host = (urlparse(result.url).hostname or "").lower()
        links.append(LinkInfo(url=url, host=host, score=result.risk_score))
        worst_link_score = max(worst_link_score, result.risk_score)
        for f in result.findings:
            findings.append(Finding(
                points=0,  # link points are counted via worst_link_score
                title=f"Link: {f.title}",
                why_it_matters=f.why_it_matters,
                technical_detail=f"{url} | {f.technical_detail}",
                matched_phrases=[url],
                severity=f.severity,
                category="links",
            ))

    # A link or button we can't see: say so instead of staying silent.
    # It adds no points, because we have no evidence about where it goes.
    hidden = HIDDEN_LINK.search(parsed.text) if not links else None
    if hidden:
        findings.append(Finding(
            points=0, severity="info", category="links",
            title="The message points to a link or button we can't see",
            why_it_matters="The text tells you to use a link or button, but its real address isn't in what you pasted (copying a message usually drops it), so Decepta couldn't check it. Before tapping it, long-press or hover over it to see where it really goes, or paste that link into the Link tab.",
            technical_detail=f"Link reference without a visible address: {hidden.group(0)}",
            matched_phrases=[hidden.group(0)],
        ))

    # Link text that names one site while pointing at another
    for link in mismatched_links(parsed):
        findings.append(Finding(
            points=30,
            title="The link text shows one website but goes to another",
            why_it_matters=f"You see '{link.shown}', but clicking goes to '{link.actual}'. Real organisations have no reason to disguise their links.",
            technical_detail=f"shown: {link.shown} | actual href: {link.actual}",
            matched_phrases=[link.shown],
            category="links",
        ))

    # Avoid counting a sender domain trait twice when a link uses that domain
    link_domains = {du.registrable_domain(l.host) for l in links}
    for f in sender_findings:
        same_domain = parsed.sender and du.registrable_domain(parsed.sender.domain) in link_domains
        if same_domain and any(t in f.title for t in DOMAIN_TRAIT_TITLES):
            f.technical_detail += " | counted once, through the link score"
            f.points = 0
    findings.extend(sender_findings)

    # 4. Combinations of signs, and the official-links offset
    sender_points = sum(f.points for f in sender_findings)
    findings.extend(context_findings(hits, parsed, links, sender_points))

    if failed_checks:
        findings.append(Finding(
            points=0, severity="info", category="context",
            title="Some checks could not run",
            why_it_matters="This result may be incomplete. Please try again; if it keeps happening, the problem is on our side.",
            technical_detail="Failed checks: " + ", ".join(failed_checks),
        ))

    message_points = sum(f.points for f in findings)
    score = max(0, min(100, message_points + worst_link_score))

    for minimum, level, summary, action in LEVELS:
        if score >= minimum:
            break

    return AnalyzeResponse(
        url="(message)",
        risk_score=score,
        risk_level=level,
        summary=summary,
        findings=findings,
        recommended_action=action,
    )

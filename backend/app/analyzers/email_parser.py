"""Pull structure out of a pasted message, without guessing.

If the user pasted a full email, the header lines (From, Reply-To,
Subject) are read. If they only pasted the body, the sender stays None:
Decepta never invents sender information.
"""
import html
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

HEADER_LINE = re.compile(r"^(from|reply-to|subject|to|date|cc|sent)\s*:\s*(.*)$", re.IGNORECASE)
ADDRESS = re.compile(r"<?\s*([A-Za-z0-9._%+'-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,}))\s*>?")

# <a href="REAL">SHOWN</a>
HTML_LINK = re.compile(r"<a\s[^>]*href\s*=\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", re.IGNORECASE | re.DOTALL)
# [SHOWN](REAL)
MARKDOWN_LINK = re.compile(r"\[([^\]]{1,200})\]\((https?://[^)\s]+)\)")
# SHOWN <REAL>  (how many mail apps copy links as plain text)
ANGLE_LINK = re.compile(r"(\S+\.[A-Za-z]{2,}\S*)\s*<(https?://[^>\s]+)>")
TAG = re.compile(r"<[^>]+>")
DOMAIN_LIKE = re.compile(r"^(https?://)?([a-z0-9-]+\.)+[a-z]{2,}(/\S*)?$", re.IGNORECASE)


@dataclass
class Sender:
    display_name: str   # e.g. "PayPal Security" (may be empty)
    address: str        # e.g. service@paypa1-verify.com
    domain: str         # e.g. paypa1-verify.com
    raw: str            # the From line as written, for highlighting


@dataclass
class ShownLink:
    shown: str   # what the reader sees
    actual: str  # where it really goes


@dataclass
class ParsedMessage:
    text: str                       # plain text the text rules read
    sender: Sender | None = None
    reply_to_domain: str | None = None
    reply_to_raw: str | None = None
    subject: str | None = None
    shown_links: list[ShownLink] = field(default_factory=list)


def _parse_sender(value: str) -> Sender | None:
    match = ADDRESS.search(value)
    if not match:
        return None
    name = value[: match.start()].strip().strip('"').strip("'").strip()
    return Sender(display_name=name, address=match.group(1).lower(),
                  domain=match.group(2).lower(), raw=value.strip())


def _host(url: str) -> str:
    if "://" not in url:
        url = "http://" + url
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def parse_message(raw: str) -> ParsedMessage:
    parsed = ParsedMessage(text=raw)

    # Header lines are only read from the top of the message, before the
    # first blank line, so a "From:" deep in a forwarded body is not
    # mistaken for the real sender.
    seen_header = False
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            if seen_header:
                break  # blank line after headers = start of the body
            continue   # skip blank lines before anything
        match = HEADER_LINE.match(stripped)
        if not match:
            break  # first non-header line: there are no (more) headers
        seen_header = True
        key, value = match.group(1).lower(), match.group(2)
        if key == "from":
            parsed.sender = _parse_sender(value)
        elif key == "reply-to":
            reply = _parse_sender(value)
            if reply:
                parsed.reply_to_domain = reply.domain
                parsed.reply_to_raw = value.strip()
        elif key == "subject":
            parsed.subject = value.strip()

    # Links whose visible text is itself a web address.
    for real, shown in HTML_LINK.findall(raw):
        parsed.shown_links.append(ShownLink(html.unescape(TAG.sub("", shown)).strip(), real.strip()))
    for shown, real in MARKDOWN_LINK.findall(raw):
        parsed.shown_links.append(ShownLink(shown.strip(), real.strip()))
    for shown, real in ANGLE_LINK.findall(raw):
        parsed.shown_links.append(ShownLink(shown.strip(), real.strip()))

    # Text rules read the message without HTML tags.
    if "<" in raw and ">" in raw and TAG.search(raw):
        parsed.text = html.unescape(TAG.sub(" ", raw))
    return parsed


def mismatched_links(parsed: ParsedMessage) -> list[ShownLink]:
    """Links where the visible text names one site but the link goes to another."""
    out = []
    for link in parsed.shown_links:
        if not DOMAIN_LIKE.match(link.shown):
            continue  # text like "Click here" doesn't claim a destination
        shown_host, real_host = _host(link.shown), _host(link.actual)
        if shown_host and real_host and shown_host.removeprefix("www.") != real_host.removeprefix("www."):
            out.append(link)
    return out

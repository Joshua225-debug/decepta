"""Shared domain knowledge used by the link rules and the sender rules.

Nothing here contacts the internet: every check works on the text of the
domain only. That keeps Decepta private and means it never visits a
suspicious site.
"""
import ipaddress

# brand keyword -> the domains that really belong to it.
# Only list domains you have verified; a wrong entry causes false alarms.
BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "google": ("google.com", "google.com.ng", "googleapis.com", "googleusercontent.com", "googlemail.com"),
    "microsoft": ("microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com",),
    "facebook": ("facebook.com",),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com", "whatsapp.net"),
    "linkedin": ("linkedin.com",),
    "netflix": ("netflix.com",),
    "dropbox": ("dropbox.com",),
    "onedrive": ("onedrive.live.com", "onedrive.com", "live.com", "microsoft.com"),
    "sharepoint": ("sharepoint.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "gtbank": ("gtbank.com",),
    "zenithbank": ("zenithbank.com",),
    "accessbank": ("accessbankplc.com",),
    "firstbank": ("firstbanknigeria.com",),
}

# Services that host shared documents for real. A "document shared with
# you" message that links somewhere else is a common phishing lure.
DOCUMENT_SERVICES = (
    "docs.google.com", "drive.google.com", "onedrive.live.com", "sharepoint.com",
    "dropbox.com", "docusign.com", "docusign.net", "box.com",
)

URL_SHORTENERS = {
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rebrand.ly", "rb.gy", "shorturl.at", "tiny.cc",
    "t.ly", "s.id", "lnkd.in", "shorte.st", "v.gd",
}

FREE_EMAIL = {
    "gmail.com", "yahoo.com", "ymail.com", "outlook.com", "hotmail.com",
    "live.com", "aol.com", "icloud.com", "proton.me", "protonmail.com",
    "gmx.com", "mail.com", "zoho.com", "yandex.com",
}

# Free website hosts. Real projects use them too (Decepta itself is on
# web.app), so they only matter combined with login/verify wording.
FREE_HOSTING = (
    "web.app", "firebaseapp.com", "netlify.app", "vercel.app", "github.io",
    "pages.dev", "weebly.com", "wixsite.com", "000webhostapp.com", "glitch.me",
    "blogspot.com", "sites.google.com",
)

# Words scammers string together to make a domain look official,
# e.g. "it-helpdesk-support.com" or "docs-share-portal.com".
SERVICE_WORDS = (
    "secure", "security", "verify", "verification", "login", "signin", "account",
    "update", "support", "helpdesk", "portal", "service", "alert", "notice",
    "docs", "share", "benefits", "billing", "auth", "confirm", "recovery",
    "unlock", "webmail", "wallet", "quota", "check", "review", "center", "centre",
)

# Second-level labels used under country endings, so "unilag.edu.ng" and
# "bbc.co.uk" are treated as one registered name.
_SECOND_LEVEL = {"com", "edu", "gov", "org", "net", "co", "ac", "sch", "mil", "ng"}

# Characters that imitate letters, and letter pairs that imitate one letter.
_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a"})
_PAIRS = (("rn", "m"), ("vv", "w"), ("cl", "d"))


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def registrable_domain(host: str) -> str:
    """The part of a host name that someone registers: mail.paypal.com -> paypal.com."""
    host = (host or "").lower().strip(".")
    if is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _belongs_to(host: str, domains) -> bool:
    host = (host or "").lower()
    return any(host == d or host.endswith("." + d) for d in domains)


def is_official_for(host: str, brand: str) -> bool:
    return _belongs_to(host, BRANDS[brand])


def is_known_official(host: str) -> bool:
    """True if the host belongs to any brand we know, or a real document service."""
    return any(_belongs_to(host, d) for d in BRANDS.values()) or _belongs_to(host, DOCUMENT_SERVICES)


def is_document_service(host: str) -> bool:
    return _belongs_to(host, DOCUMENT_SERVICES)


def is_shortener(host: str) -> bool:
    return registrable_domain(host) in URL_SHORTENERS or (host or "").lower() in URL_SHORTENERS


def is_free_email(domain: str) -> bool:
    return (domain or "").lower() in FREE_EMAIL


def is_free_hosting(host: str) -> bool:
    return _belongs_to(host, FREE_HOSTING)


def brand_mentioned(text: str) -> str | None:
    """The first known brand named in some text (e.g. a sender's display name)."""
    squashed = (text or "").lower().replace(" ", "")
    for brand in BRANDS:
        if brand in squashed:
            return brand
    return None


def _edit_distance_one(a: str, b: str) -> bool:
    """True if a and b differ by exactly one insert, delete or substitution."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b)) == 1
    if len(a) > len(b):
        a, b = b, a
    for i in range(len(b)):
        if a == b[:i] + b[i + 1:]:
            return True
    return False


def lookalike_brand(host: str) -> tuple[str, str] | None:
    """Find a brand that a domain imitates with swapped characters.

    Returns (brand, the imitating word) or None. Exact brand names are not
    look-alikes; they are handled by the brand-impersonation rule.
    """
    name = registrable_domain(host).split(".")[0]
    for word in name.replace("_", "-").split("-"):
        if not word:
            continue
        normalised = word.translate(_HOMOGLYPHS)
        for pair, single in _PAIRS:
            normalised = normalised.replace(pair, single)
        for brand in BRANDS:
            if brand in word:
                continue  # exact spelling: not a look-alike
            if brand in normalised and normalised != word:
                return brand, word  # e.g. paypa1 -> paypal, rnicrosoft -> microsoft
            # one-letter typos, only for longer names to avoid "apple"/"apply"
            if len(brand) >= 6 and _edit_distance_one(word, brand):
                return brand, word
    return None


def service_words_in(host: str) -> list[str]:
    """Generic 'official-sounding' words in the registered name of a domain."""
    name = registrable_domain(host).split(".")[0]
    return [w for w in SERVICE_WORDS if w in name]

"""Rules that inspect a single link. Each returns a Finding or None.

Every check reads the text of the link only. Decepta never opens or
visits the link, so a malicious page can't harm the server or the user.
"""
from urllib.parse import ParseResult, parse_qsl

from backend.app.analyzers import domain_utils as du
from backend.app.schemas.analysis import Finding

SUSPICIOUS_TLDS = {"zip", "top", "xyz", "click", "loan", "work", "tk", "ml", "ga", "cf", "gq"}

# Kept for backwards compatibility: brand -> main official domain.
BRANDS = {brand: domains[0] for brand, domains in du.BRANDS.items()}

LOGIN_WORDS = ("login", "signin", "sign-in", "verify", "account", "secure", "password", "wallet", "update")


def _link(points, title, why, detail, severity=""):
    return Finding(points=points, title=title, why_it_matters=why,
                   technical_detail=detail, severity=severity, category="links")


def check_not_https(url: str, parts: ParseResult) -> Finding | None:
    if parts.scheme == "http":
        return _link(
            10, "The connection is not encrypted",
            "Information you type on this page could be seen by others. Legitimate login and payment pages almost always use HTTPS.",
            "Scheme is http, not https.",
        )


def check_ip_host(url: str, parts: ParseResult) -> Finding | None:
    if du.is_ip(parts.hostname or ""):
        return _link(
            25, "The link uses a number address instead of a website name",
            "Real organizations use names like bank.com. Scam links sometimes use raw numbers to avoid being recognized.",
            f"Host is an IP address: {parts.hostname}",
        )


def check_at_symbol(url: str, parts: ParseResult) -> Finding | None:
    if "@" in parts.netloc:
        return _link(
            20, "The link contains an @ symbol that can hide the real destination",
            "Everything before the @ is ignored by the browser, so a link can look like a trusted site while actually going somewhere else.",
            f"Userinfo present in netloc: {parts.netloc}",
        )


def check_many_subdomains(url: str, parts: ParseResult) -> Finding | None:
    labels = (parts.hostname or "").split(".")
    if len(labels) > 4:
        return _link(
            10, "The web address has an unusually long chain of parts",
            "Scammers stack extra words in front of their real domain to make a link look official.",
            f"{len(labels)} labels in hostname: {parts.hostname}",
        )


def check_suspicious_tld(url: str, parts: ParseResult) -> Finding | None:
    tld = (parts.hostname or "").rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        return _link(
            10, "The website ending is often used by throwaway sites",
            "Some endings are cheap or free, so they are used more often for short-lived scam sites. Many legitimate sites use them too, so this is only a weak signal.",
            f"TLD: .{tld}",
        )


def check_punycode(url: str, parts: ParseResult) -> Finding | None:
    labels = (parts.hostname or "").split(".")
    if any(label.startswith("xn--") for label in labels):
        return _link(
            15, "The address uses look-alike characters",
            "Special characters can imitate letters in a trusted name (for example a Cyrillic 'a' instead of a Latin 'a').",
            f"Punycode label found in: {parts.hostname}",
        )


def check_long_url(url: str, parts: ParseResult) -> Finding | None:
    if len(url) > 100:
        return _link(
            5, "The link is very long",
            "Long links can hide the important part or carry tracking and redirect data.",
            f"URL length: {len(url)} characters",
        )


def check_many_hyphens(url: str, parts: ParseResult) -> Finding | None:
    host = parts.hostname or ""
    if host.count("-") >= 3:
        return _link(
            8, "The website name contains many hyphens",
            "Names like 'bank-secure-login-verify' are a common way to imitate a real service.",
            f"{host.count('-')} hyphens in hostname: {host}",
        )


def check_brand_impersonation(url: str, parts: ParseResult) -> Finding | None:
    host = (parts.hostname or "").lower()
    for brand, official in du.BRANDS.items():
        if brand in host and not du.is_official_for(host, brand):
            return _link(
                35, f"The address mentions '{brand}' but does not belong to it",
                f"The name appears in the address, but the site is not on {official[0]}. Scammers use trusted names to build false confidence.",
                f"Brand keyword '{brand}' in host {host}; official domain(s): {', '.join(official)}",
            )


def check_lookalike_domain(url: str, parts: ParseResult) -> Finding | None:
    host = parts.hostname or ""
    found = du.lookalike_brand(host)
    if found:
        brand, word = found
        return _link(
            30, f"The address is a look-alike of '{brand}'",
            f"'{word}' is spelled to look like '{brand}' at a glance (for example the number 1 instead of the letter l). This trick only makes sense if someone wants you to mistake the site for the real one.",
            f"Look-alike word '{word}' in {host}; imitates '{brand}' ({du.BRANDS[brand][0]})",
        )


def check_shortener(url: str, parts: ParseResult) -> Finding | None:
    host = parts.hostname or ""
    if du.is_shortener(host):
        return _link(
            15, "The link is shortened, so you can't see where it really goes",
            "Short links hide the real destination. Decepta does not open links, so it cannot check the final site. Be careful with short links in unexpected messages.",
            f"URL shortener: {host}",
        )


def check_service_word_domain(url: str, parts: ParseResult) -> Finding | None:
    host = parts.hostname or ""
    if du.is_known_official(host) or du.is_ip(host):
        return None
    words = du.service_words_in(host)
    if len(words) >= 2:
        return _link(
            12, "The website name is made of generic 'official-sounding' words",
            "Names like 'it-helpdesk-support' or 'docs-share-portal' are easy for anyone to register and are designed to sound official without belonging to a real organisation.",
            f"Generic words {words} in {du.registrable_domain(host)}",
        )


def check_redirect_parameter(url: str, parts: ParseResult) -> Finding | None:
    for key, value in parse_qsl(parts.query):
        if value.lower().startswith(("http://", "https://", "www.")):
            return _link(
                10, "The link contains another web address inside it",
                "This is how redirects are built: you click one site and get sent on to another. It can be used to hide the final destination.",
                f"Query parameter '{key}' holds a URL: {value[:80]}",
            )


def check_free_hosting_login(url: str, parts: ParseResult) -> Finding | None:
    host = (parts.hostname or "").lower()
    where = (host + parts.path).lower()
    if du.is_free_hosting(host) and any(w in where for w in LOGIN_WORDS):
        return _link(
            12, "A login-style page on a free website host",
            "Free hosts let anyone publish a page in minutes. Real banks and services don't host their login pages there.",
            f"Free host {host} with login/verify wording in {where[:80]}",
        )


ALL_RULES = [
    check_not_https,
    check_ip_host,
    check_at_symbol,
    check_many_subdomains,
    check_suspicious_tld,
    check_punycode,
    check_long_url,
    check_many_hyphens,
    check_brand_impersonation,
    check_lookalike_domain,
    check_shortener,
    check_service_word_domain,
    check_redirect_parameter,
    check_free_hosting_login,
]

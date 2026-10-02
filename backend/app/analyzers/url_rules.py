import ipaddress
from urllib.parse import ParseResult

from backend.app.schemas.analysis import Finding

SUSPICIOUS_TLDS = {"zip", "top", "xyz", "click", "loan", "work", "tk", "ml", "ga", "cf", "gq"}

# brand keyword -> its real domain. Verify these before relying on them.
BRANDS = {
    "paypal": "paypal.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "facebook": "facebook.com",
    "whatsapp": "whatsapp.com",
    "netflix": "netflix.com",
    "gtbank": "gtbank.com",
    "zenithbank": "zenithbank.com",
    "accessbank": "accessbankplc.com",
}


def check_not_https(url: str, parts: ParseResult) -> Finding | None:
    if parts.scheme == "http":
        return Finding(
            points=10,
            title="The connection is not encrypted",
            why_it_matters="Information you type on this page could be seen by others. Legitimate login and payment pages almost always use HTTPS.",
            technical_detail="Scheme is http, not https.",
        )


def check_ip_host(url: str, parts: ParseResult) -> Finding | None:
    try:
        ipaddress.ip_address(parts.hostname or "")
    except ValueError:
        return None
    return Finding(
        points=25,
        title="The link uses a number address instead of a website name",
        why_it_matters="Real organizations use names like bank.com. Scam links sometimes use raw numbers to avoid being recognized.",
        technical_detail=f"Host is an IP address: {parts.hostname}",
    )


def check_at_symbol(url: str, parts: ParseResult) -> Finding | None:
    if "@" in parts.netloc:
        return Finding(
            points=20,
            title="The link contains an @ symbol that can hide the real destination",
            why_it_matters="Everything before the @ is ignored by the browser, so a link can look like a trusted site while actually going somewhere else.",
            technical_detail=f"Userinfo present in netloc: {parts.netloc}",
        )


def check_many_subdomains(url: str, parts: ParseResult) -> Finding | None:
    labels = (parts.hostname or "").split(".")
    if len(labels) > 4:
        return Finding(
            points=10,
            title="The web address has an unusually long chain of parts",
            why_it_matters="Scammers stack extra words in front of their real domain to make a link look official.",
            technical_detail=f"{len(labels)} labels in hostname: {parts.hostname}",
        )


def check_suspicious_tld(url: str, parts: ParseResult) -> Finding | None:
    tld = (parts.hostname or "").rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        return Finding(
            points=10,
            title="The website ending is often used by throwaway sites",
            why_it_matters="Some endings are cheap or free, so they are used more often for short-lived scam sites. Many legitimate sites use them too, so this is only a weak signal.",
            technical_detail=f"TLD: .{tld}",
        )


def check_punycode(url: str, parts: ParseResult) -> Finding | None:
    labels = (parts.hostname or "").split(".")
    if any(label.startswith("xn--") for label in labels):
        return Finding(
            points=15,
            title="The address uses look-alike characters",
            why_it_matters="Special characters can imitate letters in a trusted name (for example a Cyrillic 'a' instead of a Latin 'a').",
            technical_detail=f"Punycode label found in: {parts.hostname}",
        )


def check_long_url(url: str, parts: ParseResult) -> Finding | None:
    if len(url) > 100:
        return Finding(
            points=5,
            title="The link is very long",
            why_it_matters="Long links can hide the important part or carry tracking and redirect data.",
            technical_detail=f"URL length: {len(url)} characters",
        )


def check_many_hyphens(url: str, parts: ParseResult) -> Finding | None:
    host = parts.hostname or ""
    if host.count("-") >= 3:
        return Finding(
            points=8,
            title="The website name contains many hyphens",
            why_it_matters="Names like 'bank-secure-login-verify' are a common way to imitate a real service.",
            technical_detail=f"{host.count('-')} hyphens in hostname: {host}",
        )


def check_brand_impersonation(url: str, parts: ParseResult) -> Finding | None:
    host = parts.hostname or ""
    for brand, official in BRANDS.items():
        is_official = host == official or host.endswith("." + official)
        if brand in host and not is_official:
            return Finding(
                points=35,
                title=f"The address mentions '{brand}' but does not belong to it",
                why_it_matters=f"The name appears in the address, but the site is not on {official}. Scammers use trusted names to build false confidence.",
                technical_detail=f"Brand keyword '{brand}' in host {host}; official domain is {official}",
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
]
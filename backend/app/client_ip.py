"""Find the visitor's real IP address for rate limiting, safely.

On Render, requests pass through Render's proxy before reaching us. Each
proxy ADDS the address it saw to the END of the X-Forwarded-For header:

    X-Forwarded-For: <anything the visitor typed>, <added by Render's proxy>

A visitor can put any fake address at the START of that list, but only
Render's proxy writes the END. So we count back from the end by the
number of proxies we trust (TRUSTED_PROXY_HOPS). Reading the START (what
`--forwarded-allow-ips="*"` does) would let anyone dodge the rate limit
by sending a new fake address with every request.

The address is only used in memory to count requests. It is never stored
or logged (see docs/privacy.md).
"""
import ipaddress
import os

from starlette.requests import Request


def trusted_hops() -> int:
    """How many proxies sit in front of the app.

    Default: 1 on Render (which sets RENDER=true), 0 everywhere else, so
    local development uses the real connection address.
    """
    default = "1" if os.environ.get("RENDER") else "0"
    try:
        return max(0, int(os.environ.get("TRUSTED_PROXY_HOPS", default)))
    except ValueError:
        return int(default)


def forwarded_chain(request: Request) -> list[str]:
    """All addresses in X-Forwarded-For, oldest first."""
    values = []
    for raw in request.headers.getlist("x-forwarded-for"):
        values.extend(part.strip() for part in raw.split(",") if part.strip())
    return values


def client_ip(request: Request) -> str:
    hops = trusted_hops()
    if hops > 0:
        chain = forwarded_chain(request)
        if chain:
            candidate = chain[-hops] if len(chain) >= hops else chain[0]
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                # Not a real address: put all such requests in one shared
                # bucket, so garbage values can't be used to dodge the limit.
                return "invalid"
    return request.client.host if request.client else "unknown"

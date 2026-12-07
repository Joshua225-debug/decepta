import logging
import os

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from backend.app.analyzers.message_analyzer import analyze_message
from backend.app.analyzers.url_analyzer import analyze_url
from backend.app.client_ip import client_ip, forwarded_chain, trusted_hops
from backend.app.schemas.analysis import (
    AnalyzeRequest,
    AnalyzeResponse,
    MessageRequest,
)

# Privacy: on Render, turn off Uvicorn's access log. It writes every
# visitor's IP address into Render's logs, and our privacy notice promises
# IPs are only counted in memory. (Errors are still logged.)
if os.environ.get("RENDER"):
    logging.getLogger("uvicorn.access").disabled = True

app = FastAPI(title="Decepta")

# Rate limiting: max 20 checks per minute per visitor, per endpoint.
# client_ip reads the address Render's proxy added, which can't be faked.
limiter = Limiter(key_func=client_ip)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Reject oversized requests before doing any work on them
MAX_BODY_BYTES = 40_000


@app.middleware("http")
async def limit_body_size(request: Request, call_next):
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_BODY_BYTES:
        return JSONResponse({"detail": "Request too large."}, status_code=413)
    return await call_next(request)


# Security headers on every response
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


# Only these websites are allowed to call this API from a browser.
# The first two are for local development, the last two are the live site.
ALLOWED_ORIGINS = [
    "http://127.0.0.1:5500",
    "http://localhost:5500",
    "https://decepta-8aaa2.web.app",
    "https://decepta-8aaa2.firebaseapp.com",
]

# CORS is added last so it wraps everything, which lets the browser
# read our error responses (413, 429).
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["POST", "GET"],
    allow_headers=["Content-Type"],
)


@app.get("/")
def root():
    return {"name": "Decepta", "tagline": "See Through Deception."}


# TEMPORARY (Dec 2026): shows the CALLER how their own request reached the
# app, so we can confirm how many proxies Render adds. It only echoes the
# caller's own headers back to them; nothing is stored or logged.
# Remove this once TRUSTED_PROXY_HOPS is confirmed.
@app.get("/debug/client-ip")
@limiter.limit("5/minute")
def debug_client_ip(request: Request):
    return {
        "x_forwarded_for": forwarded_chain(request),
        "trusted_hops": trusted_hops(),
        "rate_limit_key": client_ip(request),
        "on_render": bool(os.environ.get("RENDER")),
    }


# slowapi needs the first parameter to be named `request`,
# so the request body is called `payload`.
@app.post("/analyze", response_model=AnalyzeResponse)
@limiter.limit("20/minute")
def analyze(request: Request, payload: AnalyzeRequest):
    try:
        return analyze_url(payload.url)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


@app.post("/analyze-message", response_model=AnalyzeResponse)
@limiter.limit("20/minute")
def analyze_message_route(request: Request, payload: MessageRequest):
    try:
        return analyze_message(payload.text)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
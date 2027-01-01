"""The Decepta API as Vercel runs it.

On Vercel the website and the API share one address: the website files in
public/ are served at /, and this app answers under /api (for example
/api/analyze). It is the same app as on Render, just mounted at /api.

Visitor address: Vercel overwrites X-Forwarded-For with the visitor's real
address "to prevent IP spoofing", so exactly one trusted hop. (Render has
three: visitor, Cloudflare, Render's router.)
"""
import os

os.environ.setdefault("TRUSTED_PROXY_HOPS", "1")

from fastapi import FastAPI  # noqa: E402

from backend.app.main import app as decepta_api  # noqa: E402

app = FastAPI(title="Decepta on Vercel", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/api", decepta_api)

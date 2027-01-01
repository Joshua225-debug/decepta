# Entry point Vercel looks for. The real code is in backend/app/vercel_app.py.
# (Locally and on Render, run backend.app.main:app with uvicorn as before.)
from backend.app.vercel_app import app  # noqa: F401

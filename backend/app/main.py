from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from backend.app.analyzers.message_analyzer import analyze_message
from backend.app.analyzers.url_analyzer import analyze_url
from backend.app.schemas.analysis import (
    AnalyzeRequest,
    AnalyzeResponse,
    MessageRequest,
)

app = FastAPI(title="Decepta")

# Only our own frontend may call this API from a browser.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5500", "http://localhost:5500"],
    allow_methods=["POST", "GET"],
    allow_headers=["Content-Type"],
)


@app.get("/")
def root():
    return {"name": "Decepta", "tagline": "See Through Deception."}


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze(request: AnalyzeRequest):
    try:
        return analyze_url(request.url)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


@app.post("/analyze-message", response_model=AnalyzeResponse)
def analyze_message_route(request: MessageRequest):
    try:
        return analyze_message(request.text)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
from fastapi import FastAPI, HTTPException

from backend.app.analyzers.url_analyzer import analyze_url
from backend.app.schemas.analysis import AnalyzeRequest, AnalyzeResponse

app = FastAPI(title="Decepta")


@app.get("/")
def root():
    return {"name": "Decepta", "tagline": "See Through Deception."}


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze(request: AnalyzeRequest):
    try:
        return analyze_url(request.url)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
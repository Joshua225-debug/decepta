from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="Decepta")


class AnalyzeRequest(BaseModel):
    url: str


@app.get("/")
def root():
    return {"name": "Decepta", "tagline": "See Through Deception."}


@app.post("/analyze")
def analyze(request: AnalyzeRequest):
    return {"received": request.url, "status": "not analyzed yet"}
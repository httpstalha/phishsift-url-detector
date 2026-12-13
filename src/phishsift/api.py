"""FastAPI application.

Run locally:
    PYTHONPATH=src uvicorn phishsift.api:app --reload

The API never fetches the submitted URL; analysis is lexical only.
"""

from __future__ import annotations

from fastapi import FastAPI, HTTPException

from . import __version__
from .schemas import AnalyzeRequest, BatchAnalyzeRequest
from .service import analyze_batch, analyze_url, evaluate

app = FastAPI(
    title="PhishSift URL Detector",
    description=(
        "Explainable offline phishing/scam URL risk checker. Pure "
        "lexical analysis — submitted URLs are never fetched, "
        "resolved or followed. No API keys."
    ),
    version=__version__,
)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__,
            "method": "lexical_only_no_fetch"}


@app.post("/analyze")
def analyze(request: AnalyzeRequest) -> dict:
    try:
        return analyze_url(request.url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/analyze/batch")
def analyze_batch_endpoint(request: BatchAnalyzeRequest) -> dict:
    try:
        results = analyze_batch(request.urls)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"count": len(results), "results": results}


@app.get("/metrics")
def metrics() -> dict:
    """Evaluation on the bundled curated sample set (not real-world
    accuracy)."""
    return evaluate()

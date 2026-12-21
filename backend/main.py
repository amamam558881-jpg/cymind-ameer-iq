"""
CyMind Mini-Sentinel — FastAPI Backend Server
Serves the /api/analyze endpoint and the frontend index.
100% Offline — no external API calls.
"""

import os
import time
from datetime import datetime
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

# Ensure backend/ is on the path for sibling imports
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))

from schemas import AnalysisResponse, AnalyzerResult
from analyzers.text_analyzer import analyze_text
from analyzers.url_analyzer import analyze_urls
from core.report_engine import build_report
from fastapi.templating import Jinja2Templates

PROJECT_ROOT = Path(__file__).resolve().parent.parent
templates = Jinja2Templates(directory=str(PROJECT_ROOT / "frontend"))


# ── App setup ────────────────────────────────────────────────────────────────
app = FastAPI(
    title="CyMind Mini-Sentinel",
    description="Instant Text & URL Suspicious-Content Analyzer — 100% Offline",
    version="1.0.0",
)


# ── In-memory live stats
_live_stats = {
    "analyses": 0,
    "threats": 0,
    "uptime_start": datetime.utcnow().isoformat() + "Z",
}


# ── Request schema (redefined inline to avoid import cycles) ─────────────────
class AnalyzeBody(BaseModel):
    text: str | None = None


# ── Routes ───────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"now": datetime.utcnow().isoformat() + "Z"},
    )

@app.post("/api/analyze", response_model=AnalysisResponse)
async def analyze(body: AnalyzeBody):
    t0 = time.perf_counter()

    text = body.text or ""

    # Run both analyzers
    text_result = analyze_text(text) if text else AnalyzerResult(
        analyzer="Text Analyzer", score=0, confidence=0.0, indicators=[]
    )
    url_result = analyze_urls(text) if text else AnalyzerResult(
        analyzer="URL Analyzer", score=0, confidence=0.0, indicators=[]
    )

    results = [text_result, url_result]
    report = build_report(results)

    elapsed_ms = (time.perf_counter() - t0) * 1000

    # Update live stats
    _live_stats["analyses"] += 1
    if report["classification"] in ("Suspicious", "Dangerous"):
        _live_stats["threats"] += 1

    return AnalysisResponse(
        overall_score=report["overall_score"],
        classification=report["classification"],
        results=results,
        analysis_ms=round(elapsed_ms, 2),
        indicator_count=report["indicator_count"],
    )


@app.get("/api/stats")
async def stats():
    return JSONResponse(_live_stats)

from pydantic import BaseModel
from typing import List, Optional


class Indicator(BaseModel):
    name: str
    severity: str   # low | medium | high | critical
    explanation: str


class AnalyzerResult(BaseModel):
    analyzer: str
    score: float     # 0-100
    confidence: float  # 0-1
    indicators: List[Indicator]


class AnalysisRequest(BaseModel):
    text: Optional[str] = None


class AnalysisResponse(BaseModel):
    overall_score: float
    classification: str
    results: List[AnalyzerResult]
    analysis_ms: float
    indicator_count: int

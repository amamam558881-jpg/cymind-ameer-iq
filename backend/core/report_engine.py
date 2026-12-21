"""
Report Engine for CyMind Mini-Sentinel
Aggregates analyzer results and computes unified risk score + classification.
"""

from typing import List
from schemas import AnalyzerResult


def compute_risk_score(results: List[AnalyzerResult]) -> float:
    """Blend individual analyzer scores into a single 0-100 risk score."""
    if not results:
        return 0.0

    # Keep only analyzers that actually found indicators
    flagged = [r for r in results if r.indicators and r.score > 0]
    if not flagged:
        return 0.0

    # Base score uses the highest risk detected so a dangerous URL isn't diluted by neutral text
    max_score = max(r.score for r in flagged)

    # Weighted average of flagged analyzers only
    total_weight = sum(r.confidence for r in flagged)
    avg_score = (
        sum(r.score * r.confidence for r in flagged) / total_weight
        if total_weight > 0
        else max_score
    )

    # Blend 70% max score + 30% weighted average of flagged analyzers
    raw = (max_score * 0.7) + (avg_score * 0.3)

    # Boost if multiple analyzers flagged indicators
    if len(flagged) >= 2:
        raw = min(100, raw * 1.15)

    return round(min(100.0, raw), 2)


def classify(score: float) -> str:
    if score < 25:
        return "Safe"
    elif score < 55:
        return "Suspicious"
    return "Dangerous"


def build_report(results: List[AnalyzerResult]) -> dict:
    overall = compute_risk_score(results)
    total_indicators = sum(len(r.indicators) for r in results)
    return {
        "overall_score": overall,
        "classification": classify(overall),
        "results": [r.model_dump() for r in results],
        "indicator_count": total_indicators,
    }
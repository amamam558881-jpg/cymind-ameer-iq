"""
Text Analyzer for CyMind Mini-Sentinel
Detects scam indicators in Arabic/English text including:
- Urgency language
- Authority impersonation
- Sensitive data / OTP / payment requests
- Regional keywords (Iraq, Gulf)
"""

import re
import time
from typing import List

from schemas import AnalyzerResult, Indicator


# ---------------------------------------------------------------------------
# Keyword banks
# ---------------------------------------------------------------------------

# ── Urgency words ────────────────────────────────────────────────────────────
URGENCY_AR = [
    "عاجل", "فوراً", "فوري", "سريع", "سريعة", "ضيق الوقت", "آخر مهلة",
    "خلال ساعات", "الآن فقط", "لا تتردد", "محدود", "ينتهي اليوم",
    "آخر فرصة", "بسرعة", "بأسرع وقت", "قبل فوات الأوان",
]

URGENCY_EN = [
    "urgent", "immediately", "immediate", "act now", "hurry", "limited time",
    "deadline", "last chance", "expires today", "don't delay", "right now",
    "only today", "last warning", "act fast",
]

# ── Authority impersonation ──────────────────────────────────────────────────
IMPERSONATION_AR = [
    "مصرف", "بنك", "البنك المركزي", "الرافدين", "الرشيد", "زين كاش",
    "كي كارد", "ماستركارد", "فيزا", "مدى", "أمريكان إكسبريس",
    "شرطة", "الدفاع المدني", "الجمهورية", "وزارة", "هيئة", "الضرائب",
    "البلدية", "الاتصالات", "أمين", "السفارة", "القنصلية", "الجوازات",
    "المرور", "التأمينات", "التقاعد", "التضامن", "الكهرباء", "الماء",
    "هاتف", "انترنت", "stc", " zain", " ooredoo", " asiacell",
    "تلرز", "تلغرام", "واتساب", "support", "customer service",
    "الحساب", "حسابك", "الحساب البنكي", "الايبان", "iban",
]

IMPERSONATION_EN = [
    "bank", "paypal", "amazon", "microsoft", "google", "apple", "visa",
    "mastercard", "irs", "police", "government", "court", "official",
    "irs ", "tax authority", "social security", "customer service",
    "your account", "your bank", "your profile",
]

# ── Sensitive data / OTP / Payment requests ──────────────────────────────────
SENSITIVE_AR = [
    "رمز التحقق", "رمز الامان", "otp", "رمز OTP", "الرمز",
    "كلمة المرور", "باسورد", "كلمة السر", "رقم السري", "الرقم السري",
    "تحديث البيانات", "تحديث", "تعبئة البيانات", "ادخال البيانات",
    "بطاقة الصراف", "بطاقة ائتمان", "الرقم الوطني", "رقم الهوية",
    "رقم البطاقة", "تاريخ الانتهاء", "cvv", "cv2",
    "حول", "تحويل", "تحويل مبلغ", "ايداع", "ايداع مبلغ",
    "دفع", "رسوم", "عمولة", "مبلغ",
    "رقم الحساب", "الايبان", "iban", "رقم الهاتف",
    "تسجيل الدخول", "دخول", "توثيق", "تفعيل",
]

SENSITIVE_EN = [
    "otp", "password", "pin", "verification code", "security code",
    "update your", "confirm your", "enter your", "provide your",
    "credit card", "debit card", "card number", "expiry", "cvv",
    "bank account", "account number", "routing number",
    "transfer", "wire transfer", "payment", "pay now", "deposit",
    "login", "sign in", "verify your identity",
    "social security number", "ssn", "national id",
]

# ── Threat / Manipulation words ──────────────────────────────────────────────
THREAT_AR = [
    "إغلاق", "إيقاف", "تجميد", "حجز", "محاكم", "قضية",
    "غرامة", "عقوبة", "تجنب", "ارهاب", "غسيل", "احتيال",
    "خطر", "مخالفة", "مخالفة قانونية",
]

THREAT_EN = [
    "suspend", "suspended", "closed", "freeze", "legal action",
    "lawsuit", "penalty", "fine", "investigation", "fraudulent",
    "arrest", "criminal", "violation", "unauthorized",
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _count_hits(text: str, words: list) -> int:
    return sum(1 for w in words if re.search(r'\b' + re.escape(w) + r'\b', text, re.IGNORECASE))


def _score_to_class(score: float) -> str:
    if score < 25:
        return "Safe"
    elif score < 55:
        return "Suspicious"
    return "Dangerous"


def analyze_text(text: str) -> AnalyzerResult:
    start = time.perf_counter()
    lower = text

    indicators: List[Indicator] = []
    weights: List[float] = []

    # ── Urgency ──────────────────────────────────────────────────────────────
    urg_ar = _count_hits(lower, URGENCY_AR)
    urg_en = _count_hits(lower, URGENCY_EN)
    urg_total = urg_ar + urg_en
    if urg_total:
        indicators.append(Indicator(
            name="Language of Urgency",
            severity="medium" if urg_total == 1 else "high",
            explanation=f"Found {urg_total} urgency marker(s) (Arabic: {urg_ar}, English: {urg_en}). Scammers use pressure tactics to prevent critical thinking."
        ))
        weights.append(min(30, urg_total * 10))

    # ── Impersonation ────────────────────────────────────────────────────────
    imp_ar = _count_hits(lower, IMPERSONATION_AR)
    imp_en = _count_hits(lower, IMPERSONATION_EN)
    imp_total = imp_ar + imp_en
    if imp_total:
        indicators.append(Indicator(
            name="Authority Impersonation",
            severity="high" if imp_total >= 3 else "medium",
            explanation=f"Found {imp_total} institution/brand reference(s) (Arabic: {imp_ar}, English: {imp_en}). Messages impersonating banks, telecoms or government are a classic phishing pattern."
        ))
        weights.append(min(35, imp_total * 8))

    # ── Sensitive Data Request ───────────────────────────────────────────────
    sen_ar = _count_hits(lower, SENSITIVE_AR)
    sen_en = _count_hits(lower, SENSITIVE_EN)
    sen_total = sen_ar + sen_en
    if sen_total:
        indicators.append(Indicator(
            name="Sensitive Data / Payment Request",
            severity="critical" if sen_total >= 3 else "high",
            explanation=f"Found {sen_total} sensitive keyword(s) (Arabic: {sen_ar}, English: {sen_en}). Requests for OTP, passwords, or payment details are strong fraud signals."
        ))
        weights.append(min(40, sen_total * 9))

    # ── Threat language ──────────────────────────────────────────────────────
    thr_ar = _count_hits(lower, THREAT_AR)
    thr_en = _count_hits(lower, THREAT_EN)
    thr_total = thr_ar + thr_en
    if thr_total:
        indicators.append(Indicator(
            name="Threat / Fear Manipulation",
            severity="high",
            explanation=f"Found {thr_total} threat-related word(s). Scammers use fear (suspension, fines, legal action) to coerce immediate action."
        ))
        weights.append(min(25, thr_total * 8))

    # ── Compute score ────────────────────────────────────────────────────────
    score = min(100, sum(weights)) if weights else 0
    confidence = min(1.0, 0.5 + (len(indicators) * 0.15))

    elapsed = (time.perf_counter() - start) * 1000  # ms

    return AnalyzerResult(
        analyzer="Text Analyzer",
        score=round(score, 2),
        confidence=round(confidence, 2),
        indicators=indicators,
    )

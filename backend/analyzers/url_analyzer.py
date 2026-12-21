"""
URL Analyzer for CyMind Mini-Sentinel
Performs fully offline URL risk analysis:
- HTTP (non-HTTPS) scheme
- Raw IP address as host
- URL shortener domains
- Suspicious tokens in the URL path/domain
- Excessively long URLs
- Presence of '@' character
- Multiple subdomains
- Suspicious TLD patterns
- Known local/regional scam blacklist
"""

import re
import ipaddress
import time
from typing import List

from schemas import AnalyzerResult, Indicator


# ---------------------------------------------------------------------------
# Known URL shorteners (offline list)
# ---------------------------------------------------------------------------
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "cutt.ly", "rb.gy", "shorturl.at",
    "rebrand.ly", "bl.ink", "tr.im", "x.gd",
}

# Suspicious TLDs (free / abused TLDs)
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "zip", "men", "click",
    "link", "work", "bid", "loan", "racing", "online", "stream",
}

# Known local/regional scam domains & campaign patterns
KNOWN_SCAM_PATTERNS = {
    "cnymr.xyz",
    "taawon-promo",
    "zaincash-iq",
    "qi-card",
    "qicard-",
    "rafidain-bank",
}

SUSPICIOUS_WORDS = {
    "verify", "secure", "account", "login", "signin", "update",
    "confirm", "bank", "pay", "payment", "wallet", "crypto",
    "bonus", "free", "win", "prize", "gift", "reset", "password",
    "redirect", "webscr", "security", "alert", "suspended",
    "urgent", "mfa", "authenticate", "otp", "zaincash", "qicard",
    "promo", "offer", "reward", "discount", "claim",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _extract_urls(text: str) -> List[str]:
    """Extract URLs from text using regex (fixed to preserve dots inside URLs)."""
    url_pattern = re.compile(
        r'(?i)\b((?:https?://|www\.)[^\s<>"\'\)\]]+)',
        re.IGNORECASE
    )
    return list(set(u.rstrip('.,;:') for u in url_pattern.findall(text)))


def _parse_url(url: str) -> dict:
    """Parse a URL into its components."""
    if not re.match(r'^https?://', url, re.IGNORECASE):
        url = 'http://' + url
    m = re.match(
        r'^(https?)://([^/:]+)(?::(\d+))?([^\?]*)(?:\?(.*))?$',
        url, re.IGNORECASE
    )
    if not m:
        return {}
    scheme, host, port, path, query = m.groups()
    return {
        "original": url,
        "scheme": (scheme or "http").lower(),
        "host": host.lower().strip() if host else "",
        "port": port,
        "path": path or "",
        "query": query or "",
    }


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_shortener(host: str) -> bool:
    return host in URL_SHORTENERS


def _tld(host: str) -> str:
    parts = host.rsplit('.', 1)
    return parts[1] if len(parts) == 2 else ""


def _subdomain_count(host: str) -> int:
    return max(0, len(host.split('.')) - 2)


def analyze_urls(text: str) -> AnalyzerResult:
    start = time.perf_counter()
    urls = _extract_urls(text)
    indicators: List[Indicator] = []
    weights: List[float] = []

    if not urls:
        return AnalyzerResult(
            analyzer="URL Analyzer",
            score=0.0,
            confidence=0.0,
            indicators=[],
        )

    for raw_url in urls:
        parsed = _parse_url(raw_url)
        if not parsed:
            continue
        host = parsed["host"]
        scheme = parsed["scheme"]

        # 1. HTTP (non-HTTPS)
        if scheme == "http":
            indicators.append(Indicator(
                name="Non-HTTPS URL",
                severity="medium",
                explanation=f"The URL uses HTTP (unencrypted): {raw_url}. Data transmitted over this link can be intercepted."
            ))
            weights.append(20)

        # 2. Raw IP
        if _is_ip(host):
            indicators.append(Indicator(
                name="Raw IP Address URL",
                severity="high",
                explanation=f"URL uses a raw IP address ({host}) instead of a domain name. Phishing sites commonly hide behind IPs."
            ))
            weights.append(35)

        # 3. URL shortener
        if _is_shortener(host):
            indicators.append(Indicator(
                name="URL Shortener",
                severity="medium",
                explanation=f"The link uses a shortening service ({host}). The actual destination is hidden until clicked."
            ))
            weights.append(20)

        # 4. Suspicious words
        full = (host + parsed["path"] + parsed["query"]).lower()
        found_words = [w for w in SUSPICIOUS_WORDS if w in full]
        if found_words:
            indicators.append(Indicator(
                name="Suspicious URL Keywords",
                severity="high" if len(found_words) >= 2 else "medium",
                explanation=f"Suspicious tokens found: {', '.join(found_words)}. These are commonly used in phishing URLs."
            ))
            weights.append(min(35, len(found_words) * 10))

        # 5. Excessive length
        if len(raw_url) > 150:
            indicators.append(Indicator(
                name="Excessively Long URL",
                severity="medium",
                explanation=f"URL length is {len(raw_url)} characters. Overly long URLs often hide obfuscated parameters used for tracking or deception."
            ))
            weights.append(15)

        # 6. @ character
        if '@' in raw_url:
            indicators.append(Indicator(
                name="'@' Character in URL",
                severity="high",
                explanation="The '@' symbol in a URL can redirect browsers to a different domain than displayed (URL homograph risk)."
            ))
            weights.append(35)

        # 7. Multiple subdomains
        subs = _subdomain_count(host)
        if subs >= 3:
            indicators.append(Indicator(
                name="Excessive Subdomains",
                severity="medium",
                explanation=f"Found {subs} subdomain levels. Deep subdomain chains are sometimes used to mimic legitimate domains."
            ))
            weights.append(15)

        # 8. Suspicious TLD
        tld = _tld(host)
        if tld in SUSPICIOUS_TLDS:
            indicators.append(Indicator(
                name="Suspicious Top-Level Domain",
                severity="high",
                explanation=f"The TLD '.{tld}' is commonly abused for phishing or scam sites."
            ))
            weights.append(25)

        # 9. Known local scam blacklist
        full_url_lower = raw_url.lower()
        matched_scam = [p for p in KNOWN_SCAM_PATTERNS if p in full_url_lower]
        if matched_scam:
            indicators.append(Indicator(
                name="Known Local Scam Pattern",
                severity="high",
                explanation=f"Matches known regional phishing/scam pattern(s): {', '.join(matched_scam)}."
            ))
            weights.append(60)

    score = min(100, sum(weights))
    confidence = min(1.0, 0.5 + (len(indicators) * 0.18))
    _ = (time.perf_counter() - start) * 1000

    return AnalyzerResult(
        analyzer="URL Analyzer",
        score=round(score, 2),
        confidence=round(confidence, 2),
        indicators=indicators,
    )
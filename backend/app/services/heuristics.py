"""
Layer 1: Deterministic lexical, structural, and social-engineering heuristics.
"""

from __future__ import annotations

import os
import re
import tempfile
from urllib.parse import urlparse

import tldextract

from app.schemas import EvidenceItem
from ml.feature_extractor import (
    SUSPICIOUS_TLDS,
    SUSPICIOUS_TOKENS,
    detect_typosquat_brand,
    extract_features_dict,
    is_ip_literal,
    normalize_url,
)

_EXTRACTOR = tldextract.TLDExtract(
    cache_dir=os.path.join(tempfile.gettempdir(), "tldextract_cache")
)

URL_SHORTENERS: set[str] = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
    "rebrand.ly",
}

SOCIAL_ENGINEERING_PATTERNS: tuple[str, ...] = (
    "account suspended",
    "verify within 24 hours",
    "immediate action required",
    "unauthorized login",
    "unusual sign-in activity",
    "confirm your identity",
    "your account will be closed",
    "urgent security alert",
    "update payment method",
    "wire transfer",
    "overdue invoice",
    "password expires today",
    "click below to verify",
)

URL_REGEX = re.compile(
    r"""(?i)\b((?:https?://|www\d{0,3}[.]|[a-z0-9.\-]+[.][a-z]{2,10}/)(?:[^\s()<>]+|\(([^\s()<>]+|(\([^\s()<>]+\)))*\))+(?:\(([^\s()<>]+|(\([^\s()<>]+\)))*\)|[^\s`!()\[\]{};:'".,<>?]))"""
)


def analyze_heuristics(raw_url: str) -> tuple[int, list[EvidenceItem], bool]:
    """
    Evaluate Layer 1 lexical rules.
    Returns (heuristic_score_0_to_100, evidence_items, is_shortener).
    """
    normalized = normalize_url(raw_url)
    parsed = urlparse(normalized)
    hostname = (parsed.hostname or "").lower()
    ext = _EXTRACTOR(hostname)
    registered_domain = f"{ext.domain}.{ext.suffix}".lower() if ext.suffix else hostname
    features = extract_features_dict(normalized)

    evidence: list[EvidenceItem] = []
    score = 0
    is_shortener = registered_domain in URL_SHORTENERS

    if is_ip_literal(hostname):
        score += 35
        evidence.append(
            EvidenceItem(
                layer="Layer 1: Lexical & Heuristic",
                title="Raw IP Address Host",
                status="fail",
                detail=f"Host uses raw IP ({hostname}) instead of a registered domain name.",
                impact_score=35,
            )
        )

    typo_brand = detect_typosquat_brand(ext.domain)
    if typo_brand:
        score += 40
        evidence.append(
            EvidenceItem(
                layer="Layer 1: Lexical & Heuristic",
                title="Brand Typosquatting Detected",
                status="fail",
                detail=f"Domain '{ext.domain}' closely mimics '{typo_brand}' (1-2 character edit distance).",
                impact_score=40,
            )
        )
    else:
        evidence.append(
            EvidenceItem(
                layer="Layer 1: Lexical & Heuristic",
                title="Brand Impersonation Check",
                status="pass",
                detail="No close typosquatting match against monitored high-value brands.",
                impact_score=0,
            )
        )

    if features["at_symbol_count"] > 0:
        score += 30
        evidence.append(
            EvidenceItem(
                layer="Layer 1: Lexical & Heuristic",
                title="Obfuscated '@' Authority Symbol",
                status="fail",
                detail="URL contains '@', which browsers interpret by ignoring text preceding '@'.",
                impact_score=30,
            )
        )

    if "xn--" in hostname:
        score += 25
        evidence.append(
            EvidenceItem(
                layer="Layer 1: Lexical & Heuristic",
                title="Punycode / IDN Domain",
                status="warn",
                detail="Hostname uses Punycode (xn--), which can disguise lookalike Unicode characters.",
                impact_score=25,
            )
        )

    depth = int(features["subdomain_depth"])
    if depth >= 3:
        score += 20
        evidence.append(
            EvidenceItem(
                layer="Layer 1: Lexical & Heuristic",
                title="Excessive Subdomain Nesting",
                status="fail",
                detail=f"Detected {depth} nested subdomain levels, often used to mask the true root domain.",
                impact_score=20,
            )
        )
    elif depth == 2:
        score += 8
        evidence.append(
            EvidenceItem(
                layer="Layer 1: Lexical & Heuristic",
                title="Multi-Level Subdomain",
                status="warn",
                detail=f"Detected {depth} subdomain levels under '{registered_domain}'.",
                impact_score=8,
            )
        )

    if is_shortener:
        score += 18
        evidence.append(
            EvidenceItem(
                layer="Layer 1: Lexical & Heuristic",
                title="URL Shortener Service",
                status="warn",
                detail=f"Domain '{registered_domain}' masks the final destination until followed.",
                impact_score=18,
            )
        )

    tld = ext.suffix.split(".")[-1].lower() if ext.suffix else ""
    if tld in SUSPICIOUS_TLDS:
        score += 15
        evidence.append(
            EvidenceItem(
                layer="Layer 1: Lexical & Heuristic",
                title="High-Abuse Top-Level Domain",
                status="warn",
                detail=f"TLD '.{tld}' exhibits elevated phishing registration rates.",
                impact_score=15,
            )
        )

    url_len = int(features["url_length"])
    if url_len > 110:
        score += 15
        evidence.append(
            EvidenceItem(
                layer="Layer 1: Lexical & Heuristic",
                title="Excessive URL Length",
                status="warn",
                detail=f"URL is {url_len} characters long, often used to hide parameters off-screen.",
                impact_score=15,
            )
        )

    if parsed.scheme.lower() != "https":
        score += 12
        evidence.append(
            EvidenceItem(
                layer="Layer 1: Lexical & Heuristic",
                title="Unencrypted HTTP Protocol",
                status="warn",
                detail="Link does not enforce HTTPS transport encryption.",
                impact_score=12,
            )
        )
    else:
        evidence.append(
            EvidenceItem(
                layer="Layer 1: Lexical & Heuristic",
                title="HTTPS Scheme Present",
                status="pass",
                detail="URL specifies encrypted HTTPS transport.",
                impact_score=0,
            )
        )

    matched_tokens = [tok for tok in SUSPICIOUS_TOKENS if tok in normalized.lower()]
    if len(matched_tokens) >= 2:
        score += 15
        evidence.append(
            EvidenceItem(
                layer="Layer 1: Lexical & Heuristic",
                title="Credential-Harvesting Keywords",
                status="warn",
                detail=f"Found multiple sensitive keywords in URL: {', '.join(matched_tokens[:4])}.",
                impact_score=15,
            )
        )

    return min(score, 100), evidence, is_shortener


def extract_urls_and_urgency(email_text: str) -> tuple[list[str], list[str], str]:
    """Extract unique URLs and social-engineering urgency phrases from raw email body."""
    raw_matches = [match[0].rstrip(".,;:!?)\"'") for match in URL_REGEX.findall(email_text)]
    unique_urls: list[str] = []
    seen: set[str] = set()
    for item in raw_matches:
        norm = normalize_url(item)
        if norm not in seen:
            seen.add(norm)
            unique_urls.append(norm)

    lower_body = email_text.lower()
    matched_phrases = [phrase for phrase in SOCIAL_ENGINEERING_PATTERNS if phrase in lower_body]

    if len(matched_phrases) >= 2:
        risk = "High"
    elif len(matched_phrases) == 1:
        risk = "Medium"
    else:
        risk = "Low"

    return unique_urls, matched_phrases, risk

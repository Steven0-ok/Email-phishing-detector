"""
Layer 3: Modular Threat Intelligence integration for Google Safe Browsing v4
with automatic graceful fallback when API keys are omitted.
"""

from __future__ import annotations

import httpx

from app.config import settings
from app.schemas import EvidenceItem, ThreatIntelResult
from ml.feature_extractor import normalize_url

GSB_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


async def check_threat_intelligence(raw_url: str) -> tuple[int, EvidenceItem, ThreatIntelResult]:
    """
    Query configured Threat Intelligence feed.
    Returns (score_0_or_100, evidence_item, threat_intel_result).
    """
    normalized = normalize_url(raw_url)
    api_key = settings.google_safe_browsing_api_key.strip()

    if not api_key:
        result = ThreatIntelResult(
            configured=False,
            provider="Google Safe Browsing v4",
            flagged=False,
            verdict="Skipped (API key not configured)",
        )
        evidence = EvidenceItem(
            layer="Layer 3: Threat Intelligence",
            title="Threat Feed Lookup Skipped",
            status="info",
            detail="No external Threat Intelligence API key configured; relying on Layers 1, 2, and 4.",
            impact_score=0,
        )
        return 0, evidence, result

    payload = {
        "client": {"clientId": "explainable-phishing-detector", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": normalized}],
        },
    }

    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            resp = await client.post(GSB_ENDPOINT, params={"key": api_key}, json=payload)
            resp.raise_for_status()
            data = resp.json()

        matches = data.get("matches", [])
        if matches:
            threat_type = matches[0].get("threatType", "SOCIAL_ENGINEERING")
            result = ThreatIntelResult(
                configured=True,
                provider="Google Safe Browsing v4",
                flagged=True,
                verdict=f"Matched threat list ({threat_type})",
            )
            evidence = EvidenceItem(
                layer="Layer 3: Threat Intelligence",
                title="Known Malicious URL Match",
                status="fail",
                detail=f"Flagged by Google Safe Browsing under category: {threat_type}.",
                impact_score=100,
            )
            return 100, evidence, result

        result = ThreatIntelResult(
            configured=True,
            provider="Google Safe Browsing v4",
            flagged=False,
            verdict="No known threat matches",
        )
        evidence = EvidenceItem(
            layer="Layer 3: Threat Intelligence",
            title="Threat Feed Clean",
            status="pass",
            detail="URL is not present on Google Safe Browsing blocklists.",
            impact_score=0,
        )
        return 0, evidence, result

    except Exception as exc:
        result = ThreatIntelResult(
            configured=True,
            provider="Google Safe Browsing v4",
            flagged=False,
            verdict="Lookup unavailable (network/API timeout)",
        )
        evidence = EvidenceItem(
            layer="Layer 3: Threat Intelligence",
            title="Threat Feed Timeout",
            status="info",
            detail=f"External threat feed could not be reached ({type(exc).__name__}).",
            impact_score=0,
        )
        return 0, evidence, result

"""
Hybrid 4-layer risk aggregation engine combining Lexical Heuristics,
Network/WHOIS Metadata, Threat Intelligence, and ML inference.
"""

from __future__ import annotations

from app.schemas import ScanResponse
from app.services.heuristics import analyze_heuristics
from app.services.ml_predictor import predictor
from app.services.network_inspector import inspect_network_and_domain
from app.services.threat_intel import check_threat_intelligence
from ml.feature_extractor import normalize_url


async def run_full_scan(raw_url: str) -> ScanResponse:
    """Execute all 4 detection layers and compute calibrated risk score and verdict."""
    normalized = normalize_url(raw_url)

    heuristic_score, heuristic_evidence, _ = analyze_heuristics(normalized)
    ml_score, ml_evidence, ml_result = predictor.predict(normalized)

    network_score, network_evidence, network_meta = await inspect_network_and_domain(normalized)
    intel_score, intel_evidence, intel_result = await check_threat_intelligence(normalized)

    if intel_result.flagged:
        final_score = 98
    else:
        weighted = (
            (0.35 * ml_score)
            + (0.35 * heuristic_score)
            + (0.30 * network_score)
        )
        high_layers = sum(s >= 50 for s in (ml_score, heuristic_score, network_score))
        if high_layers >= 2:
            weighted = max(weighted, 75.0)
        final_score = int(min(100, max(0, round(weighted))))

    if network_meta.ssrf_blocked:
        final_score = max(final_score, 35)

    if final_score >= 70:
        verdict = "High Risk"
        summary = (
            "Multiple technical and machine-learning indicators strongly suggest this link "
            "is malicious or designed for credential harvesting. Do not enter credentials."
        )
    elif final_score >= 35:
        verdict = "Suspicious"
        summary = (
            "This link exhibits notable structural or domain anomalies. Verify the sender "
            "through an independent trusted channel before interacting."
        )
    else:
        verdict = "Safe"
        summary = (
            "No significant phishing indicators were detected across lexical heuristics, "
            "domain metadata, threat feeds, or the machine-learning model."
        )

    priority = {"fail": 0, "warn": 1, "info": 2, "pass": 3}
    all_evidence = [intel_evidence, ml_evidence] + heuristic_evidence + network_evidence
    all_evidence.sort(key=lambda item: (priority[item.status], -item.impact_score))

    return ScanResponse(
        target_url=raw_url,
        normalized_url=normalized,
        risk_score=final_score,
        verdict=verdict,
        summary=summary,
        evidence=all_evidence,
        ml_analysis=ml_result,
        network_metadata=network_meta,
        threat_intel=intel_result,
    )

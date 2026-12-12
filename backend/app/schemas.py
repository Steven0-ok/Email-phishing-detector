"""Typed API request and response models for explainable scan results."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048, description="Target URL to inspect")


class EmailExtractRequest(BaseModel):
    email_text: str = Field(..., min_length=5, max_length=25000, description="Raw email body text")


class EvidenceItem(BaseModel):
    layer: str
    title: str
    status: Literal["pass", "warn", "fail", "info"]
    detail: str
    impact_score: int


class FeatureContribution(BaseModel):
    feature: str
    label: str
    value: float
    direction: Literal["increases_risk", "decreases_risk"]
    contribution_pct: float


class MLResult(BaseModel):
    phishing_probability: float
    confidence_pct: float
    inference_ms: float
    top_features: list[FeatureContribution]


class NetworkMetadata(BaseModel):
    final_url: str
    redirect_hops: list[str]
    domain_age_days: int | None
    registrar: str | None
    ssl_valid: bool | None
    ssl_issuer: str | None
    ssrf_blocked: bool = False
    ssrf_reason: str | None = None


class ThreatIntelResult(BaseModel):
    configured: bool
    provider: str
    flagged: bool
    verdict: str


class ScanResponse(BaseModel):
    target_url: str
    normalized_url: str
    risk_score: int = Field(..., ge=0, le=100)
    verdict: Literal["Safe", "Suspicious", "High Risk"]
    summary: str
    evidence: list[EvidenceItem]
    ml_analysis: MLResult
    network_metadata: NetworkMetadata
    threat_intel: ThreatIntelResult


class EmailExtractResponse(BaseModel):
    extracted_urls: list[str]
    urgency_keywords_found: list[str]
    social_engineering_risk: Literal["Low", "Medium", "High"]


class HealthResponse(BaseModel):
    status: str
    model_loaded: bool
    model_metrics: dict
    threat_intel_configured: bool

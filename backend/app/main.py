"""
FastAPI application entrypoint with lifespan model loading, SlowAPI rate
limiting, security response headers, and production CORS.
"""

from contextlib import asynccontextmanager

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi.errors import RateLimitExceeded

from app.config import settings
from app.schemas import (
    EmailExtractRequest,
    EmailExtractResponse,
    HealthResponse,
    ScanRequest,
    ScanResponse,
)
from app.security import (
    SecurityHeadersMiddleware,
    limiter,
    rate_limit_exceeded_handler,
)
from app.services.heuristics import extract_urls_and_urgency
from app.services.ml_predictor import predictor
from app.services.scanner import run_full_scan


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Load ML model artifact once at startup so inference stays <10ms per request."""
    predictor.load(
        model_path=settings.model_path,
        auto_train=settings.auto_train_if_missing,
    )
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    lifespan=lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, rate_limit_exceeded_handler)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
    expose_headers=["Retry-After"],
)


@app.get("/api/health", response_model=HealthResponse, tags=["System"])
@limiter.exempt
async def health_check() -> HealthResponse:
    """Lightweight health endpoint exempt from rate limits for frontend cold-start pings."""
    return HealthResponse(
        status="ok",
        model_loaded=predictor.is_loaded,
        model_metrics=predictor.metrics,
        threat_intel_configured=bool(settings.google_safe_browsing_api_key.strip()),
    )


@app.post("/api/scan", response_model=ScanResponse, tags=["Scanner"])
@limiter.limit(settings.scan_rate_limit)
async def scan_url(
    request: Request,
    payload: ScanRequest = Body(...),
) -> ScanResponse:
    """Analyze a single URL across all 4 hybrid security and ML detection layers."""
    try:
        return await run_full_scan(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/extract-email", response_model=EmailExtractResponse, tags=["Scanner"])
@limiter.limit(settings.extract_rate_limit)
async def extract_email_indicators(
    request: Request,
    payload: EmailExtractRequest = Body(...),
) -> EmailExtractResponse:
    """Extract embedded URLs and flag social-engineering urgency phrases in raw email text."""
    urls, keywords, risk = extract_urls_and_urgency(payload.email_text)
    return EmailExtractResponse(
        extracted_urls=urls,
        urgency_keywords_found=keywords,
        social_engineering_risk=risk,
    )

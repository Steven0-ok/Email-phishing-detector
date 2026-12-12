"""
Shared pytest fixtures for training an isolated model artifact once per session
and providing a lifespan-initialized FastAPI TestClient.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from app.schemas import EvidenceItem, NetworkMetadata, ThreatIntelResult
from app.services.ml_predictor import PhishingMLPredictor, predictor
from ml.train_model import train_and_export


@pytest.fixture(scope="session")
def trained_model_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    artifact_dir = tmp_path_factory.mktemp("ml_artifacts")
    model_file = artifact_dir / "test_phishing_model.joblib"
    train_and_export(output_path=model_file)
    return model_file


@pytest.fixture(scope="session")
def loaded_predictor(trained_model_path: Path) -> PhishingMLPredictor:
    instance = PhishingMLPredictor()
    instance.load(model_path=trained_model_path, auto_train=False)
    return instance


@pytest.fixture()
def client(trained_model_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "model_path", trained_model_path)
    monkeypatch.setattr(settings, "google_safe_browsing_api_key", "")
    predictor.model = None

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def mock_safe_network(monkeypatch: pytest.MonkeyPatch):
    async def _fake_inspect(raw_url: str):
        evidence = [
            EvidenceItem(
                layer="Layer 2: Domain & Network",
                title="Established Domain Age",
                status="pass",
                detail="Domain has been active for 1825 days.",
                impact_score=0,
            ),
            EvidenceItem(
                layer="Layer 2: Domain & Network",
                title="Valid TLS Certificate",
                status="pass",
                detail="Verified TLS certificate issued by DigiCert Inc.",
                impact_score=0,
            ),
        ]
        meta = NetworkMetadata(
            final_url=raw_url,
            redirect_hops=[raw_url],
            domain_age_days=1825,
            registrar="MarkMonitor Inc.",
            ssl_valid=True,
            ssl_issuer="DigiCert Inc.",
            ssrf_blocked=False,
            ssrf_reason=None,
        )
        return 0, evidence, meta

    monkeypatch.setattr(
        "app.services.scanner.inspect_network_and_domain",
        AsyncMock(side_effect=_fake_inspect),
    )
    monkeypatch.setattr(
        "app.services.scanner.check_threat_intelligence",
        AsyncMock(
            return_value=(
                0,
                EvidenceItem(
                    layer="Layer 3: Threat Intelligence",
                    title="Threat Feed Skipped",
                    status="info",
                    detail="No external Threat Intelligence API key configured.",
                    impact_score=0,
                ),
                ThreatIntelResult(
                    configured=False,
                    provider="Google Safe Browsing v4",
                    flagged=False,
                    verdict="Skipped (API key not configured)",
                ),
            )
        ),
    )

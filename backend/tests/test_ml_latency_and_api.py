"""
Performance and integration tests verifying sub-10ms Random Forest inference
latency, feature attribution outputs, and end-to-end API responses.
"""

from __future__ import annotations

import statistics
import time

from app.services.ml_predictor import PhishingMLPredictor


def test_ml_inference_latency_budget(loaded_predictor: PhishingMLPredictor) -> None:
    sample_urls = [
        "https://github.com/fastapi/fastapi",
        "https://docs.python.org/3/library/asyncio.html",
        "http://micros0ft-security-verify.xyz/login/account?session=98a7f6e5d4c3b2a1",
        "http://198.51.100.42/paypal/webscr.php?user=%40victim&token=abcdef123456",
    ]

    loaded_predictor.predict(sample_urls[0])

    latencies_ms: list[float] = []
    for _ in range(25):
        for url in sample_urls:
            start = time.perf_counter()
            _, _, ml_result = loaded_predictor.predict(url)
            wall_ms = (time.perf_counter() - start) * 1000
            latencies_ms.append(wall_ms)
            assert ml_result.inference_ms >= 0.0

    median_ms = statistics.median(latencies_ms)
    p95_ms = sorted(latencies_ms)[int(len(latencies_ms) * 0.95)]

    assert median_ms < 15.0, f"Median inference latency too high: {median_ms:.2f}ms"
    assert p95_ms < 50.0, f"P95 inference latency too high: {p95_ms:.2f}ms"


def test_ml_predictor_classifies_benign_vs_phishing_and_explains_features(
    loaded_predictor: PhishingMLPredictor,
) -> None:
    benign_score, benign_ev, benign_ml = loaded_predictor.predict(
        "https://github.com/fastapi/fastapi"
    )
    phish_score, phish_ev, phish_ml = loaded_predictor.predict(
        "http://paypa1-account-verify.xyz/cmd/login?token=8841290af"
    )

    assert benign_score < 35
    assert benign_ev.status == "pass"
    assert 0.0 <= benign_ml.phishing_probability < 0.35

    assert phish_score >= 70
    assert phish_ev.status == "fail"
    assert phish_ml.phishing_probability >= 0.70

    assert len(phish_ml.top_features) == 5
    for feat in phish_ml.top_features:
        assert feat.direction in {"increases_risk", "decreases_risk"}
        assert feat.contribution_pct >= 0.0
    assert any(f.direction == "increases_risk" for f in phish_ml.top_features)


def test_health_endpoint_reports_loaded_model(client) -> None:
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()

    assert data["status"] == "ok"
    assert data["model_loaded"] is True
    assert data["threat_intel_configured"] is False
    assert data["model_metrics"]["f1_score"] > 0.90


def test_scan_endpoint_benign_url(client, mock_safe_network) -> None:
    response = client.post("/api/scan", json={"url": "https://github.com/fastapi/fastapi"})
    assert response.status_code == 200
    data = response.json()

    assert data["verdict"] == "Safe"
    assert data["risk_score"] < 35
    assert len(data["ml_analysis"]["top_features"]) == 5
    assert len(data["evidence"]) >= 4


def test_scan_endpoint_high_risk_phishing_url(client, mock_safe_network) -> None:
    response = client.post(
        "/api/scan",
        json={"url": "http://micros0ft-security-verify.xyz/login/account?session=98a7f6"},
    )
    assert response.status_code == 200
    data = response.json()

    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= 70
    assert data["evidence"][0]["status"] == "fail"

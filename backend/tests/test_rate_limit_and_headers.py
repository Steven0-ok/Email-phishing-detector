"""
Security tests verifying HTTP security response headers and SlowAPI
per-IP rate limiting on /api/scan.
"""

from __future__ import annotations

import pytest

from app.security import limiter


@pytest.fixture(autouse=True)
def reset_rate_limiter():
    limiter.reset()
    yield
    limiter.reset()


def test_security_response_headers_present_on_api_routes(client) -> None:
    response = client.get(
        "/api/health",
        headers={"X-Forwarded-Proto": "https"},
    )
    assert response.status_code == 200

    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert "camera=()" in response.headers["Permissions-Policy"]
    assert response.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert response.headers["Cross-Origin-Resource-Policy"] == "cross-origin"
    assert "default-src 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["Cache-Control"] == "no-store"
    assert "max-age=31536000" in response.headers["Strict-Transport-Security"]


def test_scan_endpoint_enforces_per_ip_rate_limit(client, mock_safe_network) -> None:
    headers = {
        "X-Forwarded-For": "203.0.113.50",
        "Origin": "http://localhost:5173",
    }

    for _ in range(15):
        res = client.post(
            "/api/scan",
            json={"url": "https://github.com/fastapi/fastapi"},
            headers=headers,
        )
        assert res.status_code == 200

    blocked = client.post(
        "/api/scan",
        json={"url": "https://github.com/fastapi/fastapi"},
        headers=headers,
    )
    assert blocked.status_code == 429
    assert blocked.headers.get("Retry-After") == "60"
    assert blocked.headers.get("Access-Control-Allow-Origin") == "http://localhost:5173"
    assert "Rate limit exceeded" in blocked.json()["detail"]

    other_client = client.post(
        "/api/scan",
        json={"url": "https://github.com/fastapi/fastapi"},
        headers={"X-Forwarded-For": "198.51.100.77"},
    )
    assert other_client.status_code == 200


def test_health_endpoint_is_exempt_from_rate_limiting(client) -> None:
    for _ in range(30):
        res = client.get("/api/health", headers={"X-Forwarded-For": "203.0.113.99"})
        assert res.status_code == 200

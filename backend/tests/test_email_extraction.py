"""
Unit and API tests for raw email body URL extraction, normalization,
deduplication, and social-engineering urgency keyword detection.
"""

from __future__ import annotations

from app.services.heuristics import extract_urls_and_urgency


def test_extract_urls_deduplicates_and_strips_trailing_punctuation() -> None:
    sample_email = """
    Hello User,
    Please check https://example.com/verify?id=99.
    If that fails, visit (https://example.com/verify?id=99) or www.backup-portal.org/login!
    """
    urls, keywords, risk = extract_urls_and_urgency(sample_email)

    assert urls == [
        "https://example.com/verify?id=99",
        "http://www.backup-portal.org/login",
    ]
    assert keywords == []
    assert risk == "Low"


def test_extract_urls_detects_high_urgency_phishing_email() -> None:
    phishing_email = """
    URGENT SECURITY ALERT:
    We detected unauthorized login activity on your account.
    Your account suspended notice is active. You must verify within 24 hours
    or your account will be closed:
    http://paypa1-account-verify.xyz/cmd/login?token=8841290af
    """
    urls, keywords, risk = extract_urls_and_urgency(phishing_email)

    assert urls == ["http://paypa1-account-verify.xyz/cmd/login?token=8841290af"]
    assert "account suspended" in keywords
    assert "verify within 24 hours" in keywords
    assert "unauthorized login" in keywords
    assert risk == "High"


def test_extract_urls_medium_urgency_single_trigger() -> None:
    email_text = "Notice: Please update payment method at https://billing-portal.example.com/pay"
    urls, keywords, risk = extract_urls_and_urgency(email_text)

    assert urls == ["https://billing-portal.example.com/pay"]
    assert keywords == ["update payment method"]
    assert risk == "Medium"


def test_extract_email_endpoint_success(client) -> None:
    response = client.post(
        "/api/extract-email",
        json={
            "email_text": (
                "Immediate action required: confirm your identity at "
                "https://secure-auth-check.xyz/login before midnight."
            )
        },
    )
    assert response.status_code == 200
    data = response.json()

    assert data["extracted_urls"] == ["https://secure-auth-check.xyz/login"]
    assert "immediate action required" in data["urgency_keywords_found"]
    assert "confirm your identity" in data["urgency_keywords_found"]
    assert data["social_engineering_risk"] == "High"


def test_extract_email_endpoint_rejects_too_short_payload(client) -> None:
    response = client.post("/api/extract-email", json={"email_text": "hi"})
    assert response.status_code == 422

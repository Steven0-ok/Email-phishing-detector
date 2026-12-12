"""
Security tests verifying SSRF protections across IP validation, DNS resolution,
HTTP redirect hop chaining, and the /api/scan endpoint.
"""

from __future__ import annotations

import socket
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from app.services.network_inspector import (
    _is_forbidden_ip,
    _trace_redirects_safely,
    _validate_target_ssrf,
    inspect_network_and_domain,
)


@pytest.mark.parametrize(
    ("ip_str", "expected_forbidden"),
    [
        ("127.0.0.1", True),
        ("127.255.255.254", True),
        ("::1", True),
        ("[::1]", True),
        ("10.0.0.1", True),
        ("10.255.12.8", True),
        ("172.16.0.1", True),
        ("172.31.255.255", True),
        ("192.168.1.1", True),
        ("169.254.169.254", True),
        ("0.0.0.0", True),
        ("::ffff:127.0.0.1", True),
        ("::ffff:169.254.169.254", True),
        ("not-an-ip", True),
        ("8.8.8.8", False),
        ("1.1.1.1", False),
        ("93.184.216.34", False),
        ("2606:4700:4700::1111", False),
    ],
)
def test_is_forbidden_ip_classification(ip_str: str, expected_forbidden: bool) -> None:
    assert _is_forbidden_ip(ip_str) is expected_forbidden


@pytest.mark.parametrize(
    "blocked_url",
    [
        "file:///etc/passwd",
        "ftp://example.com/archive.zip",
        "gopher://127.0.0.1:6379/_INFO",
        "http://localhost:8000/api/health",
        "http://metadata.google.internal/computeMetadata/v1/",
    ],
)
def test_validate_target_ssrf_blocks_schemes_and_internal_hosts(blocked_url: str) -> None:
    allowed, reason = _validate_target_ssrf(blocked_url)
    assert allowed is False
    assert reason is not None


def test_validate_target_ssrf_blocks_private_dns_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _fake_getaddrinfo(host, port, proto=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.128.0.42", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)

    allowed, reason = _validate_target_ssrf("https://internal-rebind.attacker.xyz/login")
    assert allowed is False
    assert reason is not None
    assert "SSRF protection blocked" in reason
    assert "10.128.0.42" in reason


def test_validate_target_ssrf_allows_public_dns_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_getaddrinfo(host, port, proto=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)

    allowed, reason = _validate_target_ssrf("https://example.com/docs")
    assert allowed is True
    assert reason is None


async def test_redirect_tracer_blocks_redirect_to_cloud_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _fake_validate(url: str) -> tuple[bool, str | None]:
        if "169.254.169.254" in url:
            return False, "SSRF protection blocked private/reserved IP (169.254.169.254)"
        return True, None

    monkeypatch.setattr("app.services.network_inspector._validate_target_ssrf", _fake_validate)

    mock_response = MagicMock()
    mock_response.status_code = 302
    mock_response.headers = {"location": "http://169.254.169.254/latest/meta-data/iam/"}

    mock_client_instance = AsyncMock()
    mock_client_instance.head = AsyncMock(return_value=mock_response)
    mock_client_instance.__aenter__ = AsyncMock(return_value=mock_client_instance)
    mock_client_instance.__aexit__ = AsyncMock(return_value=None)

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: mock_client_instance)

    final_url, hops, block_reason = await _trace_redirects_safely(
        "https://redirector.example.com/go"
    )

    assert final_url == "http://169.254.169.254/latest/meta-data/iam/"
    assert len(hops) == 2
    assert block_reason is not None
    assert "SSRF protection blocked" in block_reason
    mock_client_instance.head.assert_awaited_once_with("https://redirector.example.com/go")


async def test_inspect_network_marks_ssrf_blocked_on_loopback() -> None:
    score, evidence, meta = await inspect_network_and_domain("http://127.0.0.1:8080/secret")

    assert score == 30
    assert meta.ssrf_blocked is True
    assert meta.ssrf_reason is not None
    assert any(item.title == "Network Probe Halted" and item.status == "fail" for item in evidence)


def test_scan_endpoint_flags_ssrf_target_safely(client) -> None:
    response = client.post("/api/scan", json={"url": "http://192.168.1.1/admin"})
    assert response.status_code == 200

    payload = response.json()
    assert payload["network_metadata"]["ssrf_blocked"] is True
    assert payload["risk_score"] >= 30
    assert any(
        ev["title"] == "Network Probe Halted" and ev["status"] == "fail"
        for ev in payload["evidence"]
    )

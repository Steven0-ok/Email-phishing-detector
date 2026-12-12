"""
Unit tests for Levenshtein edit distance, brand typosquatting detection,
and Layer 1 lexical heuristic scoring.
"""

from __future__ import annotations

import pytest

from app.services.heuristics import analyze_heuristics
from ml.feature_extractor import detect_typosquat_brand, levenshtein_distance


@pytest.mark.parametrize(
    ("s1", "s2", "expected"),
    [
        ("microsoft", "microsoft", 0),
        ("microsoft", "micros0ft", 1),
        ("paypal", "paypa1", 1),
        ("amazon", "arnazon", 2),
        ("google", "g00gle", 2),
        ("", "abc", 3),
        ("abc", "", 3),
    ],
)
def test_levenshtein_distance_accuracy(s1: str, s2: str, expected: int) -> None:
    assert levenshtein_distance(s1, s2) == expected
    assert levenshtein_distance(s2, s1) == expected


@pytest.mark.parametrize(
    ("domain_label", "expected_brand"),
    [
        ("micros0ft", "microsoft"),
        ("micros0ft-security-verify", "microsoft"),
        ("paypa1", "paypal"),
        ("paypa1-account-update", "paypal"),
        ("g00gle", "google"),
        ("netfl1x", "netflix"),
        ("linkedln", "linkedin"),
        ("dropb0x", "dropbox"),
    ],
)
def test_detect_typosquat_brand_catches_impersonation(
    domain_label: str, expected_brand: str
) -> None:
    assert detect_typosquat_brand(domain_label) == expected_brand


@pytest.mark.parametrize(
    "clean_label",
    [
        "microsoft",
        "microsoft-docs",
        "paypal",
        "google",
        "github",
        "stripe",
        "abc",
        "python",
        "fastapi",
    ],
)
def test_detect_typosquat_brand_ignores_exact_and_unrelated_domains(clean_label: str) -> None:
    assert detect_typosquat_brand(clean_label) is None


def test_analyze_heuristics_flags_typosquat_and_risky_tld() -> None:
    score, evidence, is_shortener = analyze_heuristics(
        "http://micros0ft-security-verify.xyz/login/account?session=12345"
    )
    titles = {item.title: item.status for item in evidence}

    assert is_shortener is False
    assert score >= 65
    assert titles["Brand Typosquatting Detected"] == "fail"
    assert titles["High-Abuse Top-Level Domain"] == "warn"
    assert titles["Unencrypted HTTP Protocol"] == "warn"


def test_analyze_heuristics_flags_at_symbol_and_deep_subdomains() -> None:
    score, evidence, _ = analyze_heuristics(
        "http://paypal.com@login.verify.account.evil-host.xyz/cmd"
    )
    titles = {item.title: item.status for item in evidence}

    assert score >= 80
    assert titles["Obfuscated '@' Authority Symbol"] == "fail"
    assert titles["Excessive Subdomain Nesting"] == "fail"


def test_analyze_heuristics_identifies_url_shortener() -> None:
    score, evidence, is_shortener = analyze_heuristics("https://bit.ly/3xDemoLink")
    titles = {item.title: item.status for item in evidence}

    assert is_shortener is True
    assert score >= 18
    assert titles["URL Shortener Service"] == "warn"


def test_analyze_heuristics_passes_clean_https_url() -> None:
    score, evidence, is_shortener = analyze_heuristics("https://github.com/fastapi/fastapi")
    titles = {item.title: item.status for item in evidence}

    assert is_shortener is False
    assert score == 0
    assert titles["Brand Impersonation Check"] == "pass"
    assert titles["HTTPS Scheme Present"] == "pass"

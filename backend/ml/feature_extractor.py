"""
Shared lexical URL feature extractor used identically during model training
and real-time FastAPI inference to prevent training-serving skew.
"""

from __future__ import annotations

import ipaddress
import math
import os
import re
import tempfile
from collections import Counter
from urllib.parse import urlparse

import numpy as np
import tldextract

_EXTRACTOR = tldextract.TLDExtract(
    cache_dir=os.path.join(tempfile.gettempdir(), "tldextract_cache")
)

SUSPICIOUS_TLDS: set[str] = {
    "xyz",
    "top",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "work",
    "click",
    "link",
    "zip",
    "mov",
    "icu",
    "buzz",
    "support",
    "rest",
    "online",
    "site",
    "club",
    "live",
    "stream",
    "surf",
    "cam",
    "cfd",
    "sbs",
}

SUSPICIOUS_TOKENS: tuple[str, ...] = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "update",
    "secure",
    "security",
    "account",
    "banking",
    "confirm",
    "wallet",
    "password",
    "credential",
    "suspend",
    "suspended",
    "urgent",
    "invoice",
    "billing",
    "recover",
    "unlock",
    "webscr",
    "cmd",
    "auth",
    "oauth",
)

PROTECTED_BRANDS: tuple[str, ...] = (
    "paypal",
    "microsoft",
    "apple",
    "amazon",
    "google",
    "netflix",
    "facebook",
    "instagram",
    "linkedin",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "citibank",
    "dropbox",
    "docusign",
    "coinbase",
    "binance",
    "github",
    "adobe",
    "stripe",
    "usps",
    "fedex",
    "dhl",
)

FEATURE_METADATA: list[dict[str, str]] = [
    {
        "name": "url_length",
        "label": "Total URL Length",
        "description": "Character length of the full URL",
    },
    {
        "name": "hostname_length",
        "label": "Hostname Length",
        "description": "Character length of the domain host",
    },
    {
        "name": "path_length",
        "label": "Path & Query Length",
        "description": "Combined length of path and query string",
    },
    {
        "name": "url_entropy",
        "label": "URL Shannon Entropy",
        "description": "Randomness measure of full URL characters",
    },
    {
        "name": "hostname_entropy",
        "label": "Hostname Entropy",
        "description": "Randomness measure of domain characters",
    },
    {
        "name": "digit_letter_ratio",
        "label": "Digit-to-Letter Ratio",
        "description": "Ratio of numeric digits to alphabetic letters",
    },
    {
        "name": "dot_count",
        "label": "Dot Count",
        "description": "Total period delimiters in the URL",
    },
    {
        "name": "hyphen_count",
        "label": "Hostname Hyphen Count",
        "description": "Number of hyphens inside the domain host",
    },
    {
        "name": "at_symbol_count",
        "label": "At-Symbol (@) Presence",
        "description": "Count of @ characters used to obscure real hosts",
    },
    {
        "name": "query_param_count",
        "label": "Query Delimiter Count",
        "description": "Count of ? and & query parameters",
    },
    {
        "name": "percent_encoding_count",
        "label": "Percent-Encoding Count",
        "description": "Count of hex-encoded % sequences",
    },
    {
        "name": "subdomain_depth",
        "label": "Subdomain Depth",
        "description": "Number of nested subdomain levels",
    },
    {
        "name": "has_ip_address",
        "label": "Raw IP Host",
        "description": "Whether the host is a raw IPv4/IPv6 address",
    },
    {
        "name": "is_https",
        "label": "HTTPS Scheme",
        "description": "Whether the URL uses HTTPS encryption",
    },
    {
        "name": "suspicious_tld",
        "label": "High-Risk TLD",
        "description": "Whether the top-level domain has elevated abuse rates",
    },
    {
        "name": "suspicious_token_count",
        "label": "Phishing Keyword Count",
        "description": "Occurrences of credential-harvesting keywords",
    },
    {
        "name": "brand_typosquat_flag",
        "label": "Brand Typosquatting Signal",
        "description": "Domain is 1-2 edits away from a targeted brand",
    },
]

FEATURE_NAMES: list[str] = [item["name"] for item in FEATURE_METADATA]


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def levenshtein_distance(s1: str, s2: str) -> int:
    """Compute standard Levenshtein edit distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if not s2:
        return len(s1)

    previous_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def normalize_url(raw_url: str) -> str:
    """Ensure URL has an explicit scheme so urllib parses netloc accurately."""
    cleaned = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        cleaned = f"http://{cleaned}"
    return cleaned


def is_ip_literal(hostname: str) -> bool:
    """Return True if hostname is an IPv4 or IPv6 literal address."""
    host = hostname.strip("[]")
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def detect_typosquat_brand(domain_label: str) -> str | None:
    """
    Return the targeted brand name if domain_label (or any hyphen-delimited
    segment within it) has a Levenshtein distance of 1 or 2 from a protected
    brand (excluding exact matches).
    """
    label = domain_label.lower().strip()
    if len(label) < 4:
        return None

    candidates = [label]
    if "-" in label:
        candidates.extend(part for part in label.split("-") if len(part) >= 4)

    for candidate in candidates:
        for brand in PROTECTED_BRANDS:
            if candidate == brand:
                continue
            if abs(len(candidate) - len(brand)) <= 2:
                dist = levenshtein_distance(candidate, brand)
                if 1 <= dist <= 2:
                    return brand
    return None


def extract_features_dict(raw_url: str) -> dict[str, float]:
    """Extract ordered lexical features from a URL as a dictionary."""
    normalized = normalize_url(raw_url)
    parsed = urlparse(normalized)

    hostname = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path or ''}?{parsed.query}" if parsed.query else (parsed.path or "")
    lower_url = normalized.lower()

    ext = _EXTRACTOR(hostname)
    subdomain_parts = [part for part in ext.subdomain.split(".") if part]
    subdomain_depth = len(subdomain_parts)
    tld = ext.suffix.split(".")[-1].lower() if ext.suffix else ""
    domain_label = ext.domain.lower()

    digits = sum(ch.isdigit() for ch in normalized)
    letters = sum(ch.isalpha() for ch in normalized)
    digit_letter_ratio = round(digits / max(letters, 1), 4)

    token_hits = sum(1 for token in SUSPICIOUS_TOKENS if token in lower_url)
    typosquat_brand = detect_typosquat_brand(domain_label)

    return {
        "url_length": float(len(normalized)),
        "hostname_length": float(len(hostname)),
        "path_length": float(len(path_and_query)),
        "url_entropy": round(shannon_entropy(normalized), 4),
        "hostname_entropy": round(shannon_entropy(hostname), 4),
        "digit_letter_ratio": digit_letter_ratio,
        "dot_count": float(normalized.count(".")),
        "hyphen_count": float(hostname.count("-")),
        "at_symbol_count": float(normalized.count("@")),
        "query_param_count": float(normalized.count("?") + normalized.count("&")),
        "percent_encoding_count": float(normalized.count("%")),
        "subdomain_depth": float(subdomain_depth),
        "has_ip_address": 1.0 if is_ip_literal(hostname) else 0.0,
        "is_https": 1.0 if parsed.scheme.lower() == "https" else 0.0,
        "suspicious_tld": 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        "suspicious_token_count": float(token_hits),
        "brand_typosquat_flag": 1.0 if typosquat_brand is not None else 0.0,
    }


def extract_feature_vector(raw_url: str) -> np.ndarray:
    """Return a 1D NumPy float32 array aligned to FEATURE_NAMES."""
    feat_dict = extract_features_dict(raw_url)
    return np.array([feat_dict[name] for name in FEATURE_NAMES], dtype=np.float32)

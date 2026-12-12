"""
Unit and integration tests for Kaggle multi-class CSV ingestion, label
conflict removal, subtype filtering, and ROC-AUC / confusion matrix persistence.
"""

from __future__ import annotations

import csv
from pathlib import Path

import joblib
import pytest

from app.services.ml_predictor import PhishingMLPredictor
from ml.train_model import (
    DEFAULT_MALICIOUS_CLASSES,
    _resolve_columns,
    load_and_clean_csv_dataset,
    train_and_export,
)


def _write_csv(csv_path: Path, headers: list[str], rows: list[list[str]]) -> Path:
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        writer.writerows(rows)
    return csv_path


@pytest.mark.parametrize(
    ("headers", "expected_url_col", "expected_label_col"),
    [
        (["url", "type"], "url", "type"),
        (["LINK", "Category"], "LINK", "Category"),
        (["Domain", "CLASS"], "Domain", "CLASS"),
        (["uri", "Result"], "uri", "Result"),
        (["id", "URL", "source", "Label"], "URL", "Label"),
    ],
)
def test_resolve_columns_case_insensitive_aliases(
    headers: list[str],
    expected_url_col: str,
    expected_label_col: str,
) -> None:
    url_col, label_col = _resolve_columns(headers)
    assert url_col == expected_url_col
    assert label_col == expected_label_col


def test_resolve_columns_raises_on_missing_or_unknown_headers() -> None:
    with pytest.raises(ValueError, match="no header row"):
        _resolve_columns(None)

    with pytest.raises(ValueError, match="Could not detect URL and label columns"):
        _resolve_columns(["timestamp", "status_code", "notes"])


def test_load_and_clean_deduplicates_and_drops_malformed_rows(tmp_path: Path) -> None:
    csv_file = _write_csv(
        tmp_path / "noisy_urls.csv",
        ["LINK", "Category"],
        [
            ["https://github.com/fastapi/fastapi", "benign"],
            ["https://github.com/fastapi/fastapi", "benign"],
            ["micros0ft-verify.xyz/login", "phishing"],
            ["http://micros0ft-verify.xyz/login", "phishing"],
            ["not a valid url with spaces", "phishing"],
            ["ab", "benign"],
            ["https://example.org/docs", ""],
        ],
    )

    urls, labels, subtypes, report = load_and_clean_csv_dataset(
        csv_path=csv_file,
        malicious_classes=set(DEFAULT_MALICIOUS_CLASSES),
    )

    assert report.raw_rows == 7
    assert report.skipped_empty_or_malformed == 3
    assert report.skipped_duplicates == 2
    assert report.skipped_conflicting_labels == 0
    assert report.retained_rows == 2
    assert report.class_counts == {"benign": 1, "phishing": 1}

    assert set(urls) == {
        "https://github.com/fastapi/fastapi",
        "http://micros0ft-verify.xyz/login",
    }
    assert sorted(labels) == [0, 1]
    assert sorted(subtypes) == ["benign", "phishing"]


def test_load_and_clean_removes_conflicting_benign_and_malicious_labels(tmp_path: Path) -> None:
    csv_file = _write_csv(
        tmp_path / "conflicting.csv",
        ["url", "type"],
        [
            ["https://ambiguous-portal.example.com/auth", "benign"],
            ["https://ambiguous-portal.example.com/auth", "phishing"],
            ["https://clean-site.example.org/about", "legitimate"],
            ["http://paypa1-secure-check.xyz/cmd", "malware"],
        ],
    )

    urls, labels, subtypes, report = load_and_clean_csv_dataset(
        csv_path=csv_file,
        malicious_classes=set(DEFAULT_MALICIOUS_CLASSES),
    )

    assert report.skipped_conflicting_labels == 1
    assert report.retained_rows == 2
    assert "https://ambiguous-portal.example.com/auth" not in urls
    assert urls == [
        "https://clean-site.example.org/about",
        "http://paypa1-secure-check.xyz/cmd",
    ]
    assert labels == [0, 1]
    assert subtypes == ["benign", "malware"]


def test_load_and_clean_filters_subtypes_when_restricted(tmp_path: Path) -> None:
    csv_file = _write_csv(
        tmp_path / "multiclass.csv",
        ["url", "type"],
        [
            ["https://wikipedia.org/wiki/Python", "benign"],
            ["http://apple-id-verify.xyz/login", "phishing"],
            ["http://compromised-blog.example.net/hacked.html", "defacement"],
            ["http://dropper-payload.top/bin/update.exe", "malware"],
        ],
    )

    urls, labels, subtypes, report = load_and_clean_csv_dataset(
        csv_path=csv_file,
        malicious_classes={"phishing"},
    )

    assert report.raw_rows == 4
    assert report.skipped_unselected_class == 2
    assert report.retained_rows == 2
    assert report.class_counts == {"benign": 1, "phishing": 1}
    assert urls == [
        "https://wikipedia.org/wiki/Python",
        "http://apple-id-verify.xyz/login",
    ]
    assert labels == [0, 1]
    assert subtypes == ["benign", "phishing"]


def test_load_and_clean_stratified_max_samples_cap(tmp_path: Path) -> None:
    rows: list[list[str]] = []
    for idx in range(30):
        rows.append([f"https://docs.example{idx}.org/guide", "benign"])
    for idx in range(15):
        rows.append([f"http://verify-account-{idx}.xyz/login", "phishing"])
    for idx in range(15):
        rows.append([f"http://payload-host-{idx}.top/drop.exe", "malware"])

    csv_file = _write_csv(tmp_path / "large_corpus.csv", ["url", "type"], rows)

    urls, labels, subtypes, report = load_and_clean_csv_dataset(
        csv_path=csv_file,
        malicious_classes=set(DEFAULT_MALICIOUS_CLASSES),
        max_samples=20,
        seed=42,
    )

    assert len(urls) == 20
    assert len(labels) == 20
    assert len(subtypes) == 20
    assert report.retained_rows == 20
    assert report.class_counts == {"benign": 10, "malware": 5, "phishing": 5}


def test_train_and_export_persists_roc_auc_and_confusion_matrix(tmp_path: Path) -> None:
    rows: list[list[str]] = []
    for idx in range(40):
        rows.append([f"https://engineering-blog-{idx}.com/articles/security", "benign"])
    for idx in range(20):
        rows.append([f"http://micros0ft-login-{idx}.xyz/verify/session?id={idx}", "phishing"])
    for idx in range(20):
        rows.append([f"http://198.51.100.{idx + 10}/bin/payload_{idx}.exe", "malware"])

    csv_file = _write_csv(tmp_path / "kaggle_sample.csv", ["url", "type"], rows)
    model_output = tmp_path / "artifacts" / "kaggle_rf.joblib"

    train_and_export(
        data_path=csv_file,
        output_path=model_output,
        malicious_classes=set(DEFAULT_MALICIOUS_CLASSES),
    )

    assert model_output.exists()
    persisted = joblib.load(model_output)
    metrics = persisted["metrics"]

    assert 0.0 <= metrics["roc_auc"] <= 1.0
    assert metrics["roc_auc"] > 0.90

    cm = metrics["confusion_matrix"]
    assert set(cm.keys()) == {"tn", "fp", "fn", "tp"}
    assert cm["tn"] + cm["fp"] + cm["fn"] + cm["tp"] == metrics["test_samples"]

    cleaning = metrics["dataset_cleaning"]
    assert cleaning["raw_rows"] == 80
    assert cleaning["retained_rows"] == 80
    assert cleaning["class_counts"] == {"benign": 40, "malware": 20, "phishing": 20}

    inference_engine = PhishingMLPredictor()
    inference_engine.load(model_path=model_output, auto_train=False)
    assert inference_engine.is_loaded is True
    assert inference_engine.metrics["roc_auc"] == metrics["roc_auc"]

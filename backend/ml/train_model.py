"""
Train a lightweight Random Forest phishing URL classifier from either a
multi-class Kaggle CSV dataset or the built-in synthetic generator, and
evaluate ROC-AUC, confusion matrix, and per-class recall metrics.
"""

from __future__ import annotations

import argparse
import csv
import os
import random
import string
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from ml.feature_extractor import (
    FEATURE_NAMES,
    PROTECTED_BRANDS,
    SUSPICIOUS_TLDS,
    SUSPICIOUS_TOKENS,
    extract_feature_vector,
    normalize_url,
)

DEFAULT_OUTPUT_PATH = Path(__file__).resolve().parent / "artifacts" / "phishing_model.joblib"

URL_COLUMN_CANDIDATES: tuple[str, ...] = ("url", "link", "domain", "uri")
LABEL_COLUMN_CANDIDATES: tuple[str, ...] = (
    "type",
    "label",
    "class",
    "category",
    "target",
    "result",
)
BENIGN_ALIASES: set[str] = {"0", "benign", "safe", "legitimate", "good", "clean", "false"}
DEFAULT_MALICIOUS_CLASSES: tuple[str, ...] = (
    "phishing",
    "malware",
    "defacement",
    "malicious",
    "1",
    "true",
)


@dataclass
class CleaningReport:
    raw_rows: int = 0
    skipped_empty_or_malformed: int = 0
    skipped_unselected_class: int = 0
    skipped_duplicates: int = 0
    skipped_conflicting_labels: int = 0
    retained_rows: int = 0
    class_counts: dict[str, int] = field(default_factory=dict)


def _resolve_columns(fieldnames: list[str] | None) -> tuple[str, str]:
    if not fieldnames:
        raise ValueError("CSV file has no header row.")

    lower_map = {col.strip().lower(): col for col in fieldnames if col}
    url_col = next((lower_map[c] for c in URL_COLUMN_CANDIDATES if c in lower_map), None)
    label_col = next((lower_map[c] for c in LABEL_COLUMN_CANDIDATES if c in lower_map), None)

    if not url_col or not label_col:
        raise ValueError(
            f"Could not detect URL and label columns from headers {fieldnames}. "
            f"Expected one of {URL_COLUMN_CANDIDATES} and one of {LABEL_COLUMN_CANDIDATES}."
        )
    return url_col, label_col


def _is_plausible_url(raw_url: str) -> bool:
    if len(raw_url) < 4 or len(raw_url) > 2048:
        return False
    if any(ch.isspace() for ch in raw_url):
        return False
    return "." in raw_url or ":" in raw_url


def load_and_clean_csv_dataset(
    csv_path: Path,
    malicious_classes: set[str],
    max_samples: int | None = None,
    seed: int = 42,
) -> tuple[list[str], list[int], list[str], CleaningReport]:
    report = CleaningReport()
    url_to_records: dict[str, set[str]] = defaultdict(set)

    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        url_col, label_col = _resolve_columns(reader.fieldnames)

        for row in reader:
            report.raw_rows += 1
            raw_url = (row.get(url_col) or "").strip()
            raw_label = (row.get(label_col) or "").strip().lower()

            if not raw_label or not _is_plausible_url(raw_url):
                report.skipped_empty_or_malformed += 1
                continue

            canonical_class = "benign" if raw_label in BENIGN_ALIASES else raw_label
            if canonical_class != "benign" and canonical_class not in malicious_classes:
                report.skipped_unselected_class += 1
                continue

            norm_url = normalize_url(raw_url)
            url_to_records[norm_url].add(canonical_class)

    cleaned_urls: list[str] = []
    binary_labels: list[int] = []
    subtype_labels: list[str] = []
    class_counter: Counter[str] = Counter()

    total_unique_entries = sum(len(v) for v in url_to_records.values())
    report.skipped_duplicates = max(
        0,
        report.raw_rows
        - report.skipped_empty_or_malformed
        - report.skipped_unselected_class
        - total_unique_entries,
    )

    for norm_url, classes in url_to_records.items():
        if "benign" in classes and len(classes) > 1:
            report.skipped_conflicting_labels += 1
            continue

        chosen_subtype = "benign" if "benign" in classes else sorted(classes)[0]
        cleaned_urls.append(norm_url)
        binary_labels.append(0 if chosen_subtype == "benign" else 1)
        subtype_labels.append(chosen_subtype)
        class_counter[chosen_subtype] += 1

    if max_samples and len(cleaned_urls) > max_samples:
        indices = np.arange(len(cleaned_urls))
        sampled_idx, _ = train_test_split(
            indices,
            train_size=max_samples,
            random_state=seed,
            stratify=subtype_labels,
        )
        cleaned_urls = [cleaned_urls[i] for i in sampled_idx]
        binary_labels = [binary_labels[i] for i in sampled_idx]
        subtype_labels = [subtype_labels[i] for i in sampled_idx]
        class_counter = Counter(subtype_labels)

    report.retained_rows = len(cleaned_urls)
    report.class_counts = dict(sorted(class_counter.items()))
    return cleaned_urls, binary_labels, subtype_labels, report


def _mutate_brand(brand: str, rng: random.Random) -> str:
    chars = list(brand)
    op = rng.choice(["swap", "replace", "duplicate", "drop"])
    idx = rng.randint(1, max(1, len(chars) - 2))
    if op == "swap" and idx + 1 < len(chars):
        chars[idx], chars[idx + 1] = chars[idx + 1], chars[idx]
    elif op == "replace":
        substitutes = {"o": "0", "l": "1", "i": "1", "e": "3", "a": "4", "s": "5"}
        chars[idx] = substitutes.get(chars[idx], rng.choice(string.ascii_lowercase))
    elif op == "duplicate":
        chars.insert(idx, chars[idx])
    elif op == "drop" and len(chars) > 5:
        chars.pop(idx)
    mutated = "".join(chars)
    return mutated if mutated != brand else f"{brand}s"


def generate_synthetic_dataset(
    n_samples: int = 6000, seed: int = 42
) -> tuple[list[str], list[int], list[str]]:
    rng = random.Random(seed)
    urls: list[str] = []
    labels: list[int] = []
    subtypes: list[str] = []

    benign_domains = [
        "google.com",
        "github.com",
        "microsoft.com",
        "apple.com",
        "amazon.com",
        "stackoverflow.com",
        "wikipedia.org",
        "nytimes.com",
        "bbc.co.uk",
        "linkedin.com",
        "stripe.com",
        "cloudflare.com",
        "mozilla.org",
        "python.org",
        "npmjs.com",
        "vercel.com",
        "render.com",
        "medium.com",
        "dropbox.com",
        "slack.com",
        "notion.so",
        "figma.com",
        "spotify.com",
        "adobe.com",
        "salesforce.com",
        "shopify.com",
        "atlassian.com",
    ]
    benign_subdomains = [
        "",
        "",
        "",
        "www.",
        "docs.",
        "blog.",
        "support.",
        "api.",
        "status.",
        "developer.",
    ]
    benign_paths = [
        "",
        "/about",
        "/pricing",
        "/blog/2026/release-notes",
        "/docs/getting-started",
        "/products/cloud-storage",
        "/en-us/help/contact",
        "/search?q=python+tutorial",
        "/users/profile/settings",
        "/news/technology/ai-systems",
        "/open-source/security",
    ]

    half = n_samples // 2
    for _ in range(half):
        domain = rng.choice(benign_domains)
        sub = rng.choice(benign_subdomains)
        path = rng.choice(benign_paths)
        scheme = "https" if rng.random() > 0.05 else "http"
        if rng.random() > 0.75:
            slug = "".join(rng.choices(string.ascii_lowercase + "-", k=rng.randint(8, 22))).strip(
                "-"
            )
            path = f"{path}/{slug}"
        urls.append(f"{scheme}://{sub}{domain}{path}")
        labels.append(0)
        subtypes.append("benign")

    sus_tlds = list(SUSPICIOUS_TLDS)
    for _ in range(half):
        archetype = rng.choice(
            ["typosquat", "deep_subdomain", "ip_host", "token_heavy", "at_redirect"]
        )
        brand = rng.choice(PROTECTED_BRANDS)
        token1 = rng.choice(SUSPICIOUS_TOKENS)
        token2 = rng.choice(SUSPICIOUS_TOKENS)
        scheme = "http" if rng.random() > 0.45 else "https"
        rand_hex = "".join(rng.choices("0123456789abcdef", k=rng.randint(10, 24)))

        if archetype == "typosquat":
            typo = _mutate_brand(brand, rng)
            tld = rng.choice(["com", "net", "org"] + sus_tlds[:8])
            url = f"{scheme}://{typo}-{token1}.{tld}/{token2}/session?id={rand_hex}"
        elif archetype == "deep_subdomain":
            tld = rng.choice(sus_tlds)
            noise_host = "".join(rng.choices(string.ascii_lowercase + string.digits, k=10))
            url = f"{scheme}://{brand}.{token1}.{token2}.{noise_host}.{tld}/auth?ref={rand_hex}"
        elif archetype == "ip_host":
            ip = f"{rng.randint(11, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
            url = f"http://{ip}/{brand}/{token1}.php?user=%40victim&token={rand_hex}"
        elif archetype == "token_heavy":
            tld = rng.choice(sus_tlds)
            url = (
                f"{scheme}://{token1}-{brand}-{token2}.{tld}/confirm/account?continue=%2F{rand_hex}"
            )
        else:
            legit = rng.choice(["google.com", "microsoft.com", "paypal.com"])
            tld = rng.choice(sus_tlds)
            url = f"http://{legit}@{token1}-{rand_hex[:8]}.{tld}/{token2}"

        urls.append(url)
        labels.append(1)
        subtypes.append("phishing")

    combined = list(zip(urls, labels, subtypes, strict=True))
    rng.shuffle(combined)
    shuffled_urls, shuffled_labels, shuffled_subtypes = zip(*combined, strict=True)
    return list(shuffled_urls), list(shuffled_labels), list(shuffled_subtypes)


def _print_evaluation_report(
    y_test: np.ndarray,
    y_pred: np.ndarray,
    y_proba: np.ndarray,
    subtypes_test: list[str],
    metrics: dict,
) -> None:
    tn, fp, fn, tp = confusion_matrix(y_test, y_pred, labels=[0, 1]).ravel()
    fpr = fp / max(fp + tn, 1)
    fnr = fn / max(fn + tp, 1)

    print("\n--- Classification & ROC-AUC Metrics ---")
    print(f"  Accuracy          : {metrics['accuracy']:.4f}")
    print(f"  Precision         : {metrics['precision']:.4f}")
    print(f"  Recall (TPR)      : {metrics['recall']:.4f}")
    print(f"  F1-Score          : {metrics['f1_score']:.4f}")
    print(f"  ROC-AUC           : {metrics['roc_auc']:.4f}")
    print(f"  False Positive Rt : {fpr:.4f} ({fp} benign flagged)")
    print(f"  False Negative Rt : {fnr:.4f} ({fn} malicious missed)")

    print("\n--- Confusion Matrix (Rows = Actual, Cols = Predicted) ---")
    print("                     Pred Benign (0)   Pred Malicious (1)")
    print(f"  Actual Benign (0)  {tn:>15,d}   {fp:>18,d}")
    print(f"  Actual Malic. (1)  {fn:>15,d}   {tp:>18,d}")

    print("\n--- Holdout Recall by Source Class ---")
    unique_subtypes = sorted(set(subtypes_test))
    subtype_arr = np.array(subtypes_test)
    for subtype in unique_subtypes:
        mask = subtype_arr == subtype
        total_sub = int(mask.sum())
        if subtype == "benign":
            correct = int((y_pred[mask] == 0).sum())
            label_desc = "Specificity (TNR)"
        else:
            correct = int((y_pred[mask] == 1).sum())
            label_desc = "Detection Recall "
        rate = correct / max(total_sub, 1)
        print(f"  {subtype:<14} {label_desc}: {rate:.4f} ({correct:,d} / {total_sub:,d})")


def train_and_export(
    data_path: Path | None = None,
    output_path: Path = DEFAULT_OUTPUT_PATH,
    malicious_classes: set[str] | None = None,
    max_samples: int | None = None,
) -> dict:
    target_malicious = malicious_classes or set(DEFAULT_MALICIOUS_CLASSES)
    cleaning_summary: dict | None = None

    if data_path and data_path.exists():
        print(f"Loading and cleaning Kaggle dataset from {data_path}...")
        urls, labels, subtypes, report = load_and_clean_csv_dataset(
            csv_path=data_path,
            malicious_classes=target_malicious,
            max_samples=max_samples,
        )
        cleaning_summary = {
            "raw_rows": report.raw_rows,
            "retained_rows": report.retained_rows,
            "skipped_empty_or_malformed": report.skipped_empty_or_malformed,
            "skipped_unselected_class": report.skipped_unselected_class,
            "skipped_duplicates": report.skipped_duplicates,
            "skipped_conflicting_labels": report.skipped_conflicting_labels,
            "class_counts": report.class_counts,
        }
        print("\n--- Dataset Cleaning Audit ---")
        for key, val in cleaning_summary.items():
            print(f"  {key:<28}: {val}")
    else:
        print("Generating 6,000-sample balanced synthetic dataset...")
        urls, labels, subtypes = generate_synthetic_dataset(n_samples=6000)

    print(f"\nExtracting {len(FEATURE_NAMES)} lexical features across {len(urls):,d} URLs...")
    X = np.vstack([extract_feature_vector(u) for u in urls])
    y = np.array(labels, dtype=np.int32)

    X_train, X_test, y_train, y_test, _, subtypes_test = train_test_split(
        X,
        y,
        subtypes,
        test_size=0.2,
        random_state=42,
        stratify=subtypes,
    )

    clf = RandomForestClassifier(
        n_estimators=100,
        max_depth=12,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)
    clf.n_jobs = 1

    y_pred = clf.predict(X_test)
    y_proba = clf.predict_proba(X_test)[:, 1]
    tn, fp, fn, tp = confusion_matrix(y_test, y_pred, labels=[0, 1]).ravel()

    metrics = {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, y_proba)), 4),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
    }
    if cleaning_summary:
        metrics["dataset_cleaning"] = cleaning_summary

    _print_evaluation_report(y_test, y_pred, y_proba, subtypes_test, metrics)

    benign_mask = y_train == 0
    benign_means = X_train[benign_mask].mean(axis=0).tolist()
    benign_stds = np.maximum(X_train[benign_mask].std(axis=0), 1e-4).tolist()

    output_path.parent.mkdir(parents=True, exist_ok=True)
    artifact = {
        "model": clf,
        "feature_names": FEATURE_NAMES,
        "benign_means": benign_means,
        "benign_stds": benign_stds,
        "metrics": metrics,
    }
    joblib.dump(artifact, output_path, compress=3)
    size_kb = os.path.getsize(output_path) / 1024

    print("\n--- Top Feature Importances ---")
    paired = sorted(
        zip(FEATURE_NAMES, clf.feature_importances_, strict=True), key=lambda x: x[1], reverse=True
    )
    for name, imp in paired[:10]:
        print(f"  {name:<26} {imp:.4f}")

    print(f"\nSaved model artifact to: {output_path} ({size_kb:.1f} KB)")
    return artifact


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train phishing detection Random Forest model.")
    parser.add_argument(
        "--data",
        type=Path,
        default=None,
        help="Path to Kaggle multi-class or binary URL CSV dataset.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_PATH,
        help="Output .joblib artifact path.",
    )
    parser.add_argument(
        "--malicious-classes",
        type=str,
        default="phishing,malware,defacement",
        help="Comma-separated positive class names from CSV (default: phishing,malware,defacement).",
    )
    parser.add_argument(
        "--max-samples",
        type=int,
        default=None,
        help="Optional stratified cap on total cleaned rows for fast training on large CSVs.",
    )
    args = parser.parse_args()

    selected_malicious = {c.strip().lower() for c in args.malicious_classes.split(",") if c.strip()}
    train_and_export(
        data_path=args.data,
        output_path=args.output,
        malicious_classes=selected_malicious,
        max_samples=args.max_samples,
    )

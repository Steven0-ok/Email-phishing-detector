"""
Layer 4: Fast (<10ms) Random Forest inference with per-prediction local
feature attribution for transparent Explainable AI (XAI) breakdown.
"""

from __future__ import annotations

import time
from pathlib import Path

import joblib
import numpy as np

from app.schemas import EvidenceItem, FeatureContribution, MLResult
from ml.feature_extractor import FEATURE_METADATA, FEATURE_NAMES, extract_feature_vector
from ml.train_model import train_and_export

_LABEL_MAP = {item["name"]: item["label"] for item in FEATURE_METADATA}


class PhishingMLPredictor:
    def __init__(self) -> None:
        self.model = None
        self.feature_names: list[str] = FEATURE_NAMES
        self.benign_means: np.ndarray | None = None
        self.benign_stds: np.ndarray | None = None
        self.metrics: dict = {}

    @property
    def is_loaded(self) -> bool:
        return self.model is not None

    def load(self, model_path: Path, auto_train: bool = True) -> None:
        """Load serialized joblib model once during FastAPI lifespan startup."""
        if not model_path.exists():
            if auto_train:
                artifact = train_and_export(output_path=model_path)
            else:
                raise FileNotFoundError(f"Model artifact not found at {model_path}")
        else:
            artifact = joblib.load(model_path)

        self.model = artifact["model"]
        if hasattr(self.model, "n_jobs"):
            self.model.n_jobs = 1
        self.feature_names = artifact["feature_names"]
        self.benign_means = np.array(artifact["benign_means"], dtype=np.float32)
        self.benign_stds = np.array(artifact["benign_stds"], dtype=np.float32)
        self.metrics = artifact.get("metrics", {})

    def predict(self, raw_url: str) -> tuple[int, EvidenceItem, MLResult]:
        """
        Run sub-10ms inference and compute feature-level contribution weights.
        Returns (ml_score_0_to_100, evidence_item, ml_result).
        """
        if not self.is_loaded:
            raise RuntimeError("ML model is not loaded in memory.")

        start = time.perf_counter()
        vec = extract_feature_vector(raw_url)
        proba = float(self.model.predict_proba(vec.reshape(1, -1))[0][1])
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

        ml_score = int(round(proba * 100))
        confidence_pct = round(max(proba, 1.0 - proba) * 100, 1)

        importances = self.model.feature_importances_
        z_scores = (vec - self.benign_means) / self.benign_stds
        protective_indices = {self.feature_names.index("is_https")}
        signed_impacts = np.zeros_like(importances)
        for idx, imp in enumerate(importances):
            z = -z_scores[idx] if idx in protective_indices else z_scores[idx]
            signed_impacts[idx] = imp * float(np.clip(z, -3.0, 3.0))

        total_abs = float(np.sum(np.abs(signed_impacts))) or 1.0
        ranked_indices = np.argsort(np.abs(signed_impacts))[::-1][:5]

        top_features: list[FeatureContribution] = []
        for idx in ranked_indices:
            name = self.feature_names[idx]
            impact = float(signed_impacts[idx])
            pct = round((abs(impact) / total_abs) * 100, 1)
            top_features.append(
                FeatureContribution(
                    feature=name,
                    label=_LABEL_MAP.get(name, name),
                    value=round(float(vec[idx]), 3),
                    direction="increases_risk" if impact >= 0 else "decreases_risk",
                    contribution_pct=pct,
                )
            )

        if ml_score >= 70:
            status = "fail"
            detail = f"Random Forest classifier flagged high phishing likelihood ({ml_score}% risk probability in {elapsed_ms}ms)."
        elif ml_score >= 35:
            status = "warn"
            detail = f"ML model detected anomalous lexical patterns ({ml_score}% phishing probability in {elapsed_ms}ms)."
        else:
            status = "pass"
            detail = f"Lexical signature aligns with legitimate URLs ({100 - ml_score}% benign probability in {elapsed_ms}ms)."

        evidence = EvidenceItem(
            layer="Layer 4: ML Classifier",
            title=f"Random Forest Risk Score: {ml_score}%",
            status=status,
            detail=detail,
            impact_score=ml_score,
        )

        ml_result = MLResult(
            phishing_probability=round(proba, 4),
            confidence_pct=confidence_pct,
            inference_ms=elapsed_ms,
            top_features=top_features,
        )
        return ml_score, evidence, ml_result


predictor = PhishingMLPredictor()

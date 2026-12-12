"""Centralized environment settings for the FastAPI backend."""

from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Explainable Phishing Link Detector API"
    app_version: str = "1.0.0"
    allowed_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    google_safe_browsing_api_key: str = ""
    virustotal_api_key: str = ""
    auto_train_if_missing: bool = True
    rate_limit_enabled: bool = True
    scan_rate_limit: str = "15/minute"
    extract_rate_limit: str = "20/minute"
    trust_proxy_headers: bool = True
    model_path: Path = (
        Path(__file__).resolve().parents[1] / "ml" / "artifacts" / "phishing_model.joblib"
    )

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origins_list(self) -> list[str]:
        origins = [o.strip() for o in self.allowed_origins.split(",") if o.strip()]
        return origins or ["http://localhost:5173"]


settings = Settings()

"""Configuration settings for Project Sentinel (100% Free-Tier friendly)."""

from __future__ import annotations

import os
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # AI Brain (Gemini Free Tier)
    gemini_api_key: str = ""
    gemini_model: str = "gemini-4-hydrogen"
    gemini_fast_model: str = "gemini-3.5-flash-lite"

    # Database & Realtime (Neon Serverless Postgres &/or Supabase Free Tier)
    neon_database_url: str = ""
    supabase_url: str = ""
    supabase_publishable_key: str = ""
    supabase_secret_key: str = ""

    # Security Integrations
    sentinel_webhook_secret: str = "sentinel-dev-secret"
    snyk_token: str = ""
    snyk_org_slug: str = "ce2303aravind-boop"
    snyk_org_id: str = ""
    snyk_api_base: str = "https://api.snyk.io"
    snyk_auto_scan_interval_seconds: int = 900
    crowdsec_cti_api_key: str = ""
    crowdsec_cti_url: str = "https://cti.api.crowdsec.net/v2/smoke"

    # Target Service
    target_app_url: str = "http://127.0.0.1:8001"
    target_app_host: str = "127.0.0.1"
    target_app_port: int = 8001
    sentinel_port: int = 8000
    cors_origins: list[str] = ["http://127.0.0.1:8000", "http://localhost:8000", "http://127.0.0.1:3000", "http://localhost:3000"]
    target_mode: str = "process"  # "process" or "docker"
    docker_container_name: str = "sentinel-target-app"
    auto_start_target: bool = True
    full_autopilot: bool = False

    # Detection & Verification Parameters
    poll_interval_seconds: float = 3.0
    verification_wait_seconds: float = 6.0
    cpu_threshold_percent: float = 80.0
    memory_threshold_percent: float = 85.0
    latency_threshold_ms: float = 1200.0
    error_rate_threshold: float = 0.25

    # Persistence
    sqlite_path: str = str(BASE_DIR / "sentinel.db")
    target_log_path: str = str(BASE_DIR / "target_app" / "target_app.log")


settings = Settings()

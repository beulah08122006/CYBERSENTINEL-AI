from functools import lru_cache
from pathlib import Path
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "CyberSentinel AI"
    APP_ENV: str = "development"
    DEBUG: bool = False
    DEMO_MODE: bool = True

    MYSQL_HOST: str = "127.0.0.1"
    MYSQL_PORT: int = 3306
    MYSQL_USER: str = "root"
    MYSQL_PASSWORD: str = "changeme"
    MYSQL_DATABASE: str = "cybersentinel_ai"
    DATABASE_URL: str = (
        "mysql+pymysql://root:changeme@127.0.0.1:3306/cybersentinel_ai?charset=utf8mb4"
    )

    JWT_SECRET_KEY: str = "cybersentinel-dev-secret-change-in-production-64-bytes-minimum-key"
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 480

    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.0-flash"
    LLM_PROVIDER: str = "gemini"
    LLM_TIMEOUT_SECONDS: int = 20
    LLM_MAX_RETRIES: int = 2

    # External Threat Intelligence Provider API Keys (optional, backend-only)
    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    OTX_API_KEY: str = ""
    GREYNOISE_API_KEY: str = ""
    PHISHTANK_API_KEY: str = ""
    NVD_API_KEY: str = ""
    TI_REQUEST_TIMEOUT_SECONDS: int = 10
    TI_CACHE_TTL_SECONDS: int = 1800

    # Event & Voice Retention
    VOICE_METADATA_RETENTION_DAYS: int = 30
    INVESTIGATION_MEMORY_RETENTION_DAYS: int = 90

    RATE_LIMIT_DEFAULT: str = "120/minute"
    RATE_LIMIT_AUTH: str = "20/minute"

    ML_MODELS_DIR: str = "app/ml/models"
    REPORTS_OUTPUT_DIR: str = "app/reports/generated"

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def base_dir(self) -> Path:
        return Path(__file__).resolve().parents[2]

    @property
    def ml_models_path(self) -> Path:
        p = Path(self.ML_MODELS_DIR)
        return p if p.is_absolute() else self.base_dir / p

    @property
    def reports_output_path(self) -> Path:
        p = Path(self.REPORTS_OUTPUT_DIR)
        return p if p.is_absolute() else self.base_dir / p


@lru_cache
def get_settings() -> Settings:
    return Settings()

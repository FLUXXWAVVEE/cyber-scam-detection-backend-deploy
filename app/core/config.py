import os
from typing import List, Optional
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field, field_validator, model_validator

class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore"
    )

    APP_NAME: str = Field(default="Cyber Scam Detection and Awareness Platform API")
    APP_VERSION: str = Field(default="1.0.0")
    ENVIRONMENT: str = Field(default="development")
    DEBUG: bool = Field(default=True)
    API_V1_PREFIX: str = Field(default="/api/v1")
    DATABASE_URL: Optional[str] = Field(default=None)
    
    @field_validator("DATABASE_URL", mode="before")
    @classmethod
    def normalize_db_url(cls, v: Optional[str]) -> Optional[str]:
        if v and v.startswith("postgresql://"):
            return v.replace("postgresql://", "postgresql+psycopg://", 1)
        return v

    ALLOW_SQLITE_DEV_FALLBACK: bool = Field(default=True)
    PERSIST_RAW_ANALYSIS_TEXT: bool = Field(default=False)

    # JWT Settings
    JWT_SECRET_KEY: Optional[str] = Field(default=None)
    JWT_ALGORITHM: str = Field(default="HS256")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=15)
    REFRESH_TOKEN_EXPIRE_DAYS: int = Field(default=7)

    # Proxy Rate-Limiter Settings
    TRUSTED_PROXIES: List[str] = Field(default=[])

    @model_validator(mode="after")
    def validate_jwt_secret(self) -> "Settings":
        v = self.JWT_SECRET_KEY
        if not v or v.strip() == "" or v == "your_jwt_secret_here" or len(v) < 32:
            raise ValueError(
                "Configuration Error: JWT_SECRET_KEY is missing, empty, set to a default placeholder, "
                "or less than 32 characters in length. A secure, custom key is required."
            )
        return self
    
    # CORS Origins configuration
    ALLOWED_ORIGINS: List[str] = Field(default=["http://localhost:3000", "http://127.0.0.1:3000"])

    # Screenshot upload boundaries
    MAX_UPLOAD_SIZE_BYTES: int = Field(default=5 * 1024 * 1024) # 5MB
    ALLOWED_IMAGE_MIME_TYPES: List[str] = Field(default=["image/png", "image/jpeg", "image/webp"])
    TEMP_UPLOAD_DIR: str = Field(default="temp_uploads")

    # Downstream timeout settings
    REQUEST_TIMEOUT_SECONDS: float = Field(default=10.0)

    # Logging levels
    LOG_LEVEL: str = Field(default="INFO")

    OCR_ENABLED: bool = Field(default=False)
    NLP_ENABLED: bool = Field(default=False)
    ML_ENABLED: bool = Field(default=False)
    THREAT_INTELLIGENCE_ENABLED: bool = Field(default=False)
    DATABASE_ENABLED: bool = Field(default=True)

    VIRUSTOTAL_API_KEY: Optional[str] = Field(default=None)
    GOOGLE_SAFE_BROWSING_API_KEY: Optional[str] = Field(default=None)
    ABUSEIPDB_API_KEY: Optional[str] = Field(default=None)

    VIRUSTOTAL_TIMEOUT: float = Field(default=3.0)
    VIRUSTOTAL_ENABLED: bool = Field(default=True)
    VIRUSTOTAL_CACHE_TTL: int = Field(default=3600)

    VIRUSTOTAL_THREAT_MAP_1_5: int = Field(default=30)
    VIRUSTOTAL_THREAT_MAP_6_15: int = Field(default=60)
    VIRUSTOTAL_THREAT_MAP_16_30: int = Field(default=85)
    VIRUSTOTAL_THREAT_MAP_30_PLUS: int = Field(default=100)


    # Risk level scoring boundaries (authoritative thresholds)
    RISK_THRESHOLD_MEDIUM: int = Field(default=40)
    RISK_THRESHOLD_HIGH: int = Field(default=75)

    # Risk Fusion Tunable Parameters
    RISK_BOOST_TWO_CONTRIBUTORS: int = Field(default=20)
    RISK_BOOST_THREE_CONTRIBUTORS: int = Field(default=35)
    RISK_CONTRIBUTOR_THRESHOLD: int = Field(default=20)
    DECISION_CUTOFF_SCORE: int = Field(default=40)
    DECISION_RULES_CUTOFF: int = Field(default=25)     # Minimum indicator score for rules-only classification
    DECISION_THREAT_CUTOFF: int = Field(default=40)    # Minimum threat score for threat-only classification

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT.lower() == "production"

# Create a frozen/singleton config instance
settings = Settings()

"""
Configuration management for Argus vulnerability scanner.
"""
from pydantic_settings import BaseSettings
from typing import List
import json


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # Database
    DATABASE_URL: str = "postgresql://localhost/argus"

    # Firebase
    FIREBASE_CREDENTIALS: str = "{}"

    # API Configuration
    ALLOWED_ORIGINS: str = "http://localhost:3000"
    MAX_CONCURRENT_SCANS: int = 5
    SCAN_TIMEOUT_SECONDS: int = 7200
    LOG_LEVEL: str = "INFO"

    # Security
    RATE_LIMIT_PER_MINUTE: int = 60

    # Application
    APP_NAME: str = "Argus Vulnerability Scanner"
    APP_VERSION: str = "1.0.0"
    API_PREFIX: str = "/api"

    @property
    def allowed_origins_list(self) -> List[str]:
        """Parse allowed origins from comma-separated string."""
        return [origin.strip() for origin in self.ALLOWED_ORIGINS.split(",")]

    @property
    def firebase_credentials_dict(self) -> dict:
        """Parse Firebase credentials from JSON string."""
        try:
            return json.loads(self.FIREBASE_CREDENTIALS)
        except json.JSONDecodeError:
            return {}

    class Config:
        env_file = ".env"
        case_sensitive = True


settings = Settings()
